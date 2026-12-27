using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;

namespace Tasselli.Workflows.EntityFrameworkCore;

// What the editor needs. Every write of a draft raises its revision, and names the revision it read, so what a person
// looked at is what gets published.
internal sealed partial class EfWorkflowManagement
{
    public IReadOnlyList<string> Kinds { get; } =
    [.. kinds.All.Select(kind => kind.Key)];

    public async Task<WorkflowKindInfo> KindAsync(
        string scope,
        string kind,
        string? variant,
        CancellationToken cancellationToken
    )
    {
        if (variant is not null && !WorkflowKeys.IsKey(variant))
        {
            throw new WorkflowException(WorkflowErrors.InvalidRequest);
        }
        await using DbContext context = await OpenAsync(
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        WorkflowKindModel mapped = Known(context, kind)
            ?? throw new WorkflowException(WorkflowErrors.NotFound);
        WorkflowCatalog catalog = await scopes
            .WholeAsync(
                mapped,
                scope,
                mapped.Variant is null ? null : variant,
                cancellationToken
            )
            .ConfigureAwait(false);
        return catalog.ToInfo();
    }

    public async Task<IReadOnlyList<WorkflowSummary>> ListAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await OpenAsync(
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        List<Stored> found = await Read(
                context,
                context.Set<WorkflowRecord>().Where(row => row.Scope == scope),
                texts: false
            )
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        // The database may have compared without looking at the case.
        ILookup<string, Stored> byKind = found
            .Where(row => row.Scope == scope)
            .ToLookup(row => row.Kind, StringComparer.Ordinal);
        return
        [
            .. Kinds
                .Where(kind => Known(context, kind) is not null)
                .SelectMany(kind =>
                    byKind[kind]
                        .OrderBy(row => row.Variant, StringComparer.Ordinal)
                )
                .Select(row => row.ToSummary()),
        ];
    }

    public async Task<WorkflowSummary?> FindAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await OpenAsync(
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        return (
            await StoredAsync(
                    context,
                    scope,
                    id,
                    texts: false,
                    cancellationToken
                )
                .ConfigureAwait(false)
        )?.ToSummary();
    }

    public async Task<WorkflowDetail> CreateAsync(
        string scope,
        string kind,
        string variant,
        CancellationToken cancellationToken
    )
    {
        if (!WorkflowKeys.IsKey(variant))
        {
            throw new WorkflowException(WorkflowErrors.InvalidRequest);
        }
        string hash = WorkflowRecord.Hash(scope, kind, variant);
        DbUpdateException? failure = null;
        await using (
            DbContext context = await OpenAsync(scope, cancellationToken)
                .ConfigureAwait(false)
        )
        {
            WorkflowKindModel mapped = Known(context, kind)
                ?? throw new WorkflowException(WorkflowErrors.NotFound);
            await RequireVariantAsync(mapped, scope, variant, cancellationToken)
                .ConfigureAwait(false);
            Stored? stored = await ByHashAsync(context, hash, cancellationToken)
                .ConfigureAwait(false);
            if (stored is null)
            {
                string shared = await SharedAsync(
                        context,
                        scope,
                        kind,
                        cancellationToken
                    )
                    .ConfigureAwait(false)
                    ?? throw new WorkflowException(
                        WorkflowErrors.NotConfigured
                    );
                await RequireRoomAsync(context, scope, kind, cancellationToken)
                    .ConfigureAwait(false);
                context.Add(
                    new WorkflowRecord
                    {
                        Id = Guid.NewGuid(),
                        KeyHash = hash,
                        Scope = scope,
                        Kind = kind,
                        Variant = variant,
                        Draft = shared,
                        Revision = 1,
                    }
                );
                try
                {
                    await context
                        .SaveChangesAsync(cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (DbUpdateException exception)
                {
                    // The unique key lets one of two people win, and the other gets the same workflow.
                    failure = exception;
                }
            }
        }
        await using DbContext reader = await OpenAsync(scope, cancellationToken)
            .ConfigureAwait(false);
        Stored? created = await ByHashAsync(reader, hash, cancellationToken)
            .ConfigureAwait(false);
        if (created is null && failure is not null)
        {
            System
                .Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(
                    failure
                )
                .Throw();
        }
        // Null when it was thrown away in the meantime.
        return await DetailAsync(
                reader,
                scope,
                created?.Id ?? Guid.Empty,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    public async Task<WorkflowDetail> GetAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await OpenAsync(
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        return await DetailAsync(context, scope, id, cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<WorkflowDetail> SaveDraftAsync(
        string scope,
        Guid id,
        int revision,
        JsonElement definition,
        CancellationToken cancellationToken
    )
    {
        string json = TextOf(definition);
        await using DbContext context = await OpenAsync(
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        Stored stored = await RequireAsync(
                context,
                scope,
                id,
                texts: false,
                cancellationToken
            )
            .ConfigureAwait(false);
        // Before the write, so that nothing is saved when the host cannot answer; and from what is written, so that the
        // revision in the answer is never the one of somebody else.
        WorkflowDetail detail = await DetailAsync(
                context,
                stored with
                {
                    Draft = json,
                    HasDraft = true,
                    Revision = revision + 1,
                },
                cancellationToken
            )
            .ConfigureAwait(false);
        int changed = await context
            .Set<WorkflowRecord>()
            .Where(row => row.Id == id && row.Revision == revision)
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.Draft, json)
                        .SetProperty(row => row.Revision, revision + 1),
                cancellationToken
            )
            .ConfigureAwait(false);
        if (changed == 1)
        {
            return detail;
        }
        Stored now = await RequireAsync(
                context,
                scope,
                id,
                texts: true,
                cancellationToken
            )
            .ConfigureAwait(false);
        // The same draft is there when the answer was lost and the call came again.
        return now.Revision == revision + 1 && now.Draft == json
            ? detail
            : throw new WorkflowException(WorkflowErrors.DraftChanged);
    }

    public async Task DiscardDraftAsync(
        string scope,
        Guid id,
        int revision,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await OpenAsync(
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        Stored stored = await RequireAsync(
                context,
                scope,
                id,
                texts: false,
                cancellationToken
            )
            .ConfigureAwait(false);
        if (stored.Revision == revision && !stored.HasDraft)
        {
            return;
        }
        IQueryable<WorkflowRecord> read = context
            .Set<WorkflowRecord>()
            .Where(row =>
                row.Id == id
                && row.Revision == revision
                && row.Version == stored.Version
            );
        // Without a draft and without a version nothing would be left to edit or to copy into.
        int changed =
            stored.Version == 0
                ? await read.ExecuteDeleteAsync(cancellationToken)
                    .ConfigureAwait(false)
                : await read.ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(row => row.Draft, (string?)null)
                                .SetProperty(row => row.Revision, revision + 1),
                        cancellationToken
                    )
                    .ConfigureAwait(false);
        if (changed != 1)
        {
            await RequireAsync(
                    context,
                    scope,
                    id,
                    texts: false,
                    cancellationToken
                )
                .ConfigureAwait(false);
            throw new WorkflowException(WorkflowErrors.DraftChanged);
        }
    }

    public async Task<WorkflowVersion> PublishAsync(
        string scope,
        Guid id,
        int revision,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await OpenAsync(
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        (
            Stored stored,
            WorkflowInForce? inForce,
            WorkflowVersion version,
            string json
        ) = await CheckedAsync(context, scope, id, revision, cancellationToken)
            .ConfigureAwait(false);
        if (
            !await PublishAsync(
                    context,
                    stored,
                    inForce,
                    version,
                    json,
                    seed: false,
                    cancellationToken
                )
                .ConfigureAwait(false)
        )
        {
            await RequireAsync(
                    context,
                    scope,
                    id,
                    texts: false,
                    cancellationToken
                )
                .ConfigureAwait(false);
            throw new WorkflowException(WorkflowErrors.DraftChanged);
        }
        return version;
    }

    public async Task<IReadOnlyList<WorkflowVersion>> VersionsAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await OpenAsync(
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        await RequireAsync(context, scope, id, texts: false, cancellationToken)
            .ConfigureAwait(false);
        var rows = await context
            .Set<WorkflowVersionRecord>()
            .AsNoTracking()
            .Where(row => row.WorkflowId == id)
            .OrderByDescending(row => row.Number)
            .Select(row => new { row.Number, row.PublishedUtcTicks })
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        return
        [
            .. rows.Select(row => new WorkflowVersion(
                row.Number,
                new DateTimeOffset(row.PublishedUtcTicks, TimeSpan.Zero)
            )),
        ];
    }

    public async Task<JsonElement> VersionAsync(
        string scope,
        Guid id,
        int number,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await OpenAsync(
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        await RequireAsync(context, scope, id, texts: false, cancellationToken)
            .ConfigureAwait(false);
        return Parse(
            await DefinitionAsync(context, id, number, cancellationToken)
                .ConfigureAwait(false)
                ?? throw new WorkflowException(WorkflowErrors.NotFound)
        );
    }

    // The draft that a publication names, with what it was compared with and the version it becomes.
    private async Task<(
        Stored Stored,
        WorkflowInForce? InForce,
        WorkflowVersion Version,
        string Json
    )> CheckedAsync(
        DbContext context,
        string scope,
        Guid id,
        int revision,
        CancellationToken cancellationToken
    )
    {
        Stored stored = await RequireAsync(
                context,
                scope,
                id,
                texts: true,
                cancellationToken
            )
            .ConfigureAwait(false);
        if (stored.Revision != revision || stored.Draft is not { } json)
        {
            throw new WorkflowException(WorkflowErrors.DraftChanged);
        }
        // The host is asked before anything is held. A revision has one draft, so this is what gets published.
        WorkflowInForce? inForce = await ValidateAsync(
                context,
                Find(context, stored.Kind),
                scope,
                stored.Variant,
                json,
                cancellationToken
            )
            .ConfigureAwait(false);
        return (
            stored,
            inForce,
            new WorkflowVersion(
                stored.Version + 1,
                clock.GetUtcNow().ToUniversalTime()
            ),
            json
        );
    }

    // Adds a version to a stored workflow. False when the row is no longer the one that was read.
    private async Task<bool> PublishAsync(
        DbContext context,
        Stored stored,
        WorkflowInForce? inForce,
        WorkflowVersion version,
        string json,
        bool seed,
        CancellationToken cancellationToken
    )
    {
        var versionId = Guid.NewGuid();
        bool again = false;
        return await context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                context.ChangeTracker.Clear();
                // Ours when the answer of the commit was lost.
                if (
                    again
                    && await context
                        .Set<WorkflowVersionRecord>()
                        .AnyAsync(row => row.Id == versionId, cancellationToken)
                        .ConfigureAwait(false)
                )
                {
                    return true;
                }
                again = true;
                await using IDbContextTransaction transaction = await context
                    .Database.BeginTransactionAsync(cancellationToken)
                    .ConfigureAwait(false);
                if (
                    !await AddVersionAsync(
                            context,
                            stored,
                            inForce,
                            version,
                            versionId,
                            json,
                            seed,
                            cancellationToken
                        )
                        .ConfigureAwait(false)
                )
                {
                    return false;
                }
                await transaction
                    .CommitAsync(cancellationToken)
                    .ConfigureAwait(false);
                return true;
            })
            .ConfigureAwait(false);
    }

    // In the transaction of the context. False when the row is no longer the one that was read.
    private async Task<bool> AddVersionAsync(
        DbContext context,
        Stored stored,
        WorkflowInForce? inForce,
        WorkflowVersion version,
        Guid versionId,
        string json,
        bool seed,
        CancellationToken cancellationToken
    )
    {
        if (
            !await TakeAsync(context, stored, inForce, seed, cancellationToken)
                .ConfigureAwait(false)
        )
        {
            return false;
        }
        context.Add(
            new WorkflowVersionRecord
            {
                Id = versionId,
                WorkflowId = stored.Id,
                Number = version.Number,
                Definition = json,
                PublishedUtcTicks = version.At.UtcTicks,
            }
        );
        await WorkflowChangeAudit
            .AppendAsync(
                _audit,
                context,
                seed ? "workflows.seeded" : "workflows.published",
                stored.Version == 0
                    ? AuditAction.Created
                    : AuditAction.Modified,
                new WorkflowRecord
                {
                    Id = stored.Id,
                    Scope = stored.Scope,
                    Kind = stored.Kind,
                    Variant = stored.Variant,
                },
                stored.Version,
                version.Number,
                json,
                cancellationToken
            )
            .ConfigureAwait(false);
        await context.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    // The states of the first version of a variant come from the workflow without variant, which must not publish another
    // one before the commit. False when it did before this.
    private static async Task<bool> HoldAsync(
        DbContext context,
        Stored stored,
        WorkflowInForce inForce,
        CancellationToken cancellationToken
    )
    {
        string shared = WorkflowRecord.Hash(stored.Scope, stored.Kind, "");
        return await context
                .Set<WorkflowRecord>()
                .Where(row =>
                    row.KeyHash == shared && row.Version == inForce.Number
                )
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(row => row.Version, inForce.Number),
                    cancellationToken
                )
                .ConfigureAwait(false) == 1;
    }

    // Of two publications one changes the row. A seed leaves the draft as it is.
    private static async Task<bool> TakeAsync(
        DbContext context,
        Stored stored,
        WorkflowInForce? inForce,
        bool seed,
        CancellationToken cancellationToken
    )
    {
        if (
            stored.Version == 0
            && inForce is not null
            && !await HoldAsync(context, stored, inForce, cancellationToken)
                .ConfigureAwait(false)
        )
        {
            return false;
        }
        int taken = await context
            .Set<WorkflowRecord>()
            .Where(row =>
                row.Id == stored.Id
                && row.Revision == stored.Revision
                && row.Version == stored.Version
            )
            .ExecuteUpdateAsync(
                update =>
                {
                    update.SetProperty(row => row.Version, stored.Version + 1);
                    if (!seed)
                    {
                        update
                            .SetProperty(row => row.Draft, (string?)null)
                            .SetProperty(
                                row => row.Revision,
                                stored.Revision + 1
                            );
                    }
                },
                cancellationToken
            )
            .ConfigureAwait(false);
        return taken == 1;
    }

    // Without IWorkflowVariants the host leaves the choice to whoever calls.
    private async Task RequireVariantAsync(
        WorkflowKindModel kind,
        string scope,
        string variant,
        CancellationToken cancellationToken
    )
    {
        if (
            kind.Variant is null
            || services.GetService<IWorkflowVariants>() is { } variants
                && !(
                    await variants
                        .ListAsync(kind.Kind.Key, scope, cancellationToken)
                        .ConfigureAwait(false)
                ).Any(option => option.Key == variant)
        )
        {
            throw new WorkflowException(WorkflowErrors.InvalidRequest);
        }
    }

    // The version in force of the workflow without variant.
    private static async Task<string?> SharedAsync(
        DbContext context,
        string scope,
        string kind,
        CancellationToken cancellationToken
    )
    {
        string hash = WorkflowRecord.Hash(scope, kind, "");
        return await context
            .Set<WorkflowRecord>()
            .Where(row => row.KeyHash == hash)
            .Join(
                context.Set<WorkflowVersionRecord>(),
                workflow => new { workflow.Id, Number = workflow.Version },
                version => new { Id = version.WorkflowId, version.Number },
                (_, version) => version.Definition
            )
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    private static Task<string?> DefinitionAsync(
        DbContext context,
        Guid id,
        int number,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<WorkflowVersionRecord>()
            .Where(row => row.WorkflowId == id && row.Number == number)
            .Select(row => row.Definition)
            .FirstOrDefaultAsync(cancellationToken);

    private async Task<WorkflowDetail> DetailAsync(
        DbContext context,
        string scope,
        Guid id,
        CancellationToken cancellationToken
    ) =>
        await DetailAsync(
                context,
                await RequireAsync(
                        context,
                        scope,
                        id,
                        texts: true,
                        cancellationToken
                    )
                    .ConfigureAwait(false),
                cancellationToken
            )
            .ConfigureAwait(false);

    private async Task<WorkflowDetail> DetailAsync(
        DbContext context,
        Stored stored,
        CancellationToken cancellationToken
    )
    {
        string? current =
            stored.Version == 0
                ? null
                : await DefinitionAsync(
                        context,
                        stored.Id,
                        stored.Version,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
        WorkflowCatalog catalog = await scopes
            .WholeAsync(
                Find(context, stored.Kind),
                stored.Scope,
                stored.Variant.Length == 0 ? null : stored.Variant,
                cancellationToken
            )
            .ConfigureAwait(false);
        WorkflowInForce? inForce = null;
        if (stored.Draft is not null)
        {
            try
            {
                inForce = await InForceAsync(
                        context,
                        stored.Scope,
                        stored.Kind,
                        stored.Variant,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            catch (WorkflowException exception)
                when (exception.Code == WorkflowErrors.Broken)
            {
                // The version in force cannot be read, and says so among its own problems.
            }
        }
        return new WorkflowDetail(stored.ToSummary())
        {
            Current = Content(current, catalog, null),
            Draft = Content(stored.Draft, catalog, inForce),
        };
    }

    private static WorkflowContent? Content(
        string? json,
        WorkflowCatalog catalog,
        WorkflowInForce? inForce
    ) =>
        json is null
            ? null
            : new WorkflowContent(
                Parse(json),
                Check(json, catalog, inForce).Problems
            );

    private static JsonElement Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }

    // The JSON as it was given. What could be stored and never be written again is refused here: another problem of a
    // draft can wait for its publication.
    private static string TextOf(JsonElement definition)
    {
        if (definition.ValueKind != JsonValueKind.Object)
        {
            throw Unreadable("The definition is a JSON object.");
        }
        try
        {
            string json = definition.GetRawText();
            if (Encoding.UTF8.GetByteCount(json) > WorkflowLimits.MaximumBytes)
            {
                throw new WorkflowException([
                    new WorkflowProblem(
                        WorkflowProblems.TooLarge,
                        "$",
                        "The definition is too large."
                    )
                    {
                        Max = WorkflowLimits.MaximumBytes,
                    },
                ]);
            }
            using var writer = new Utf8JsonWriter(
                Stream.Null,
                new JsonWriterOptions { MaxDepth = WorkflowKeys.MaximumDepth }
            );
            definition.WriteTo(writer);
            return json;
        }
        catch (InvalidOperationException)
        {
            throw Unreadable(
                "The JSON goes too deep, or has a text that is no valid Unicode."
            );
        }
    }

    private static WorkflowException Unreadable(string description) =>
        new([
            new WorkflowProblem(WorkflowProblems.Malformed, "$", description),
        ]);

    private WorkflowKindModel? Known(DbContext context, string kind) =>
        models.Of(context).Kinds.FirstOrDefault(item => item.Kind.Key == kind);

    private async Task<Stored> RequireAsync(
        DbContext context,
        string scope,
        Guid id,
        bool texts,
        CancellationToken cancellationToken
    ) =>
        await StoredAsync(context, scope, id, texts, cancellationToken)
            .ConfigureAwait(false)
        ?? throw new WorkflowException(WorkflowErrors.NotFound);

    // Null for the id of another scope, and for a kind that the code no longer has.
    private async Task<Stored?> StoredAsync(
        DbContext context,
        string scope,
        Guid id,
        bool texts,
        CancellationToken cancellationToken
    )
    {
        Stored? stored = await Read(
                context,
                context
                    .Set<WorkflowRecord>()
                    .Where(row => row.Id == id && row.Scope == scope),
                texts
            )
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);
        // The database may have compared without looking at the case.
        return
            stored is not null
            && stored.Scope == scope
            && Known(context, stored.Kind) is not null
            ? stored
            : null;
    }

    private static IQueryable<Stored> Read(
        DbContext context,
        IQueryable<WorkflowRecord> rows,
        bool texts
    ) =>
        rows.AsNoTracking()
            .Select(row => new Stored(
                row.Id,
                row.Scope,
                row.Kind,
                row.Variant,
                row.Version,
                context
                    .Set<WorkflowVersionRecord>()
                    .Where(version =>
                        version.WorkflowId == row.Id
                        && version.Number == row.Version
                    )
                    .Select(version => (long?)version.PublishedUtcTicks)
                    .FirstOrDefault(),
                row.Revision,
                row.Draft != null,
                texts ? row.Draft : null
            ));

    // A row without its definitions, but for the draft when the caller asked for it.
    private sealed record Stored(
        Guid Id,
        string Scope,
        string Kind,
        string Variant,
        int Version,
        long? PublishedUtcTicks,
        int Revision,
        bool HasDraft,
        string? Draft
    )
    {
        // One that is not stored yet.
        public static Stored New(
            Guid id,
            string scope,
            string kind,
            string variant
        ) =>
            new(
                id,
                scope,
                kind,
                variant,
                Version: 0,
                PublishedUtcTicks: null,
                Revision: 0,
                HasDraft: false,
                Draft: null
            );

        public WorkflowSummary ToSummary() =>
            new(Id, Kind)
            {
                Variant = Variant.Length == 0 ? null : Variant,
                Version = PublishedUtcTicks is { } ticks
                    ? new WorkflowVersion(
                        Version,
                        new DateTimeOffset(ticks, TimeSpan.Zero)
                    )
                    : null,
                Revision = Revision,
                HasDraft = HasDraft,
            };
    }
}
