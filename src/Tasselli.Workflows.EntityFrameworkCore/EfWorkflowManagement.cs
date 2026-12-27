using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Workflows.EntityFrameworkCore;

// The workflows of a scope, in contexts of its own. The drafts, the versions and what the editor offers are in
// EfWorkflowDrafts.cs, and what works in the transaction of the caller in EfWorkflowWriter.cs.
internal sealed partial class EfWorkflowManagement(
    ITenantDatabaseRouter router,
    IServiceProvider services,
    WorkflowKinds kinds,
    WorkflowModels models,
    WorkflowVersions versions,
    WorkflowScopes scopes,
    IOptions<WorkflowOptions> options,
    TimeProvider clock
) : IWorkflowManagement, IWorkflowWriter
{
    // Null without the audit trail.
    private const int Page = 500;
    private readonly IAuditTrail? _audit = services.GetService<IAuditTrail>();

    public async Task<bool> SeedAsync(
        string scope,
        string kind,
        string? variant,
        JsonElement definition,
        CancellationToken cancellationToken
    )
    {
        string name = SeededVariant(variant);
        bool? published;
        do
        {
            // Again when somebody created or threw away the draft of the variant in the meantime, or published the
            // workflow without variant.
            published = await TrySeedAsync(
                    scope,
                    kind,
                    name,
                    definition,
                    cancellationToken
                )
                .ConfigureAwait(false);
        } while (published is null);
        return published.Value;
    }

    public async Task RemoveScopeAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await OpenAsync(
                scope,
                cancellationToken
            )
            .ConfigureAwait(false);
        IExecutionStrategy strategy =
            context.Database.CreateExecutionStrategy();
        await strategy
            .ExecuteAsync(async () =>
            {
                context.ChangeTracker.Clear();
                await using IDbContextTransaction transaction = await context
                    .Database.BeginTransactionAsync(cancellationToken)
                    .ConfigureAwait(false);
                // Held first, so that a publication is over or waits, and the entry names the last version. The first
                // publication of a variant holds the workflow without variant and then its own: the same order here.
                IQueryable<WorkflowRecord> all = context
                    .Set<WorkflowRecord>()
                    .Where(row => row.Scope == scope);
                foreach (
                    IQueryable<WorkflowRecord> held in new[]
                    {
                        all.Where(row => row.Variant == ""),
                        all.Where(row => row.Variant != ""),
                    }
                )
                {
                    await held.ExecuteUpdateAsync(
                            update =>
                                update.SetProperty(
                                    row => row.Version,
                                    row => row.Version
                                ),
                            cancellationToken
                        )
                        .ConfigureAwait(false);
                }
                List<WorkflowRecord> found = await context
                    .Set<WorkflowRecord>()
                    .AsNoTracking()
                    .Where(row => row.Scope == scope)
                    .Select(row => new WorkflowRecord
                    {
                        Id = row.Id,
                        Scope = row.Scope,
                        Kind = row.Kind,
                        Variant = row.Variant,
                        Version = row.Version,
                    })
                    .ToListAsync(cancellationToken)
                    .ConfigureAwait(false);
                // The database may have compared without looking at the case.
                foreach (
                    WorkflowRecord[] rows in found
                        .Where(row => row.Scope == scope)
                        .Chunk(Page)
                )
                {
                    Guid[] ids = Array.ConvertAll(rows, row => row.Id);
                    await context
                        .Set<WorkflowRecord>()
                        .Where(row => ids.Contains(row.Id))
                        .ExecuteDeleteAsync(cancellationToken)
                        .ConfigureAwait(false);
                    await context
                        .Set<WorkflowVersionRecord>()
                        .Where(row => ids.Contains(row.WorkflowId))
                        .ExecuteDeleteAsync(cancellationToken)
                        .ConfigureAwait(false);
                    foreach (WorkflowRecord row in rows)
                    {
                        await WorkflowChangeAudit
                            .AppendAsync(
                                _audit,
                                context,
                                "workflows.removed",
                                AuditAction.Deleted,
                                row,
                                row.Version,
                                0,
                                definition: null,
                                cancellationToken
                            )
                            .ConfigureAwait(false);
                    }
                }
                await context
                    .SaveChangesAsync(cancellationToken)
                    .ConfigureAwait(false);
                await transaction
                    .CommitAsync(cancellationToken)
                    .ConfigureAwait(false);
            })
            .ConfigureAwait(false);
    }

    private async Task<bool?> TrySeedAsync(
        string scope,
        string kind,
        string variant,
        JsonElement definition,
        CancellationToken cancellationToken
    )
    {
        string hash = WorkflowRecord.Hash(scope, kind, variant);
        DbUpdateException failure;
        var id = Guid.NewGuid();
        await using (
            DbContext context = await OpenAsync(scope, cancellationToken)
                .ConfigureAwait(false)
        )
        {
            WorkflowKindModel mapped = Seeded(context, kind, variant);
            Stored? found = await ByHashAsync(context, hash, cancellationToken)
                .ConfigureAwait(false);
            if (found is { Version: > 0 })
            {
                return false;
            }
            string json = TextOf(definition);
            WorkflowInForce? inForce = await ValidateAsync(
                    context,
                    mapped,
                    scope,
                    variant,
                    json,
                    cancellationToken
                )
                .ConfigureAwait(false);
            var version = new WorkflowVersion(1, clock.GetUtcNow());
            if (found is not null)
            {
                // Somebody is drawing the first version. The draft stays, to be published after this one.
                return await PublishAsync(
                        context,
                        found,
                        inForce,
                        version,
                        json,
                        seed: true,
                        cancellationToken
                    )
                    .ConfigureAwait(false)
                    ? true
                    : null;
            }
            await RequireRoomAsync(context, scope, kind, cancellationToken)
                .ConfigureAwait(false);
            try
            {
                return await InsertAsync(
                        context,
                        Stored.New(id, scope, kind, variant),
                        inForce,
                        version,
                        json,
                        cancellationToken
                    )
                    .ConfigureAwait(false)
                    ? true
                    : null;
            }
            catch (DbUpdateException exception)
            {
                // The unique key lets one of two nodes win.
                failure = exception;
            }
        }
        await using DbContext reader = await OpenAsync(scope, cancellationToken)
            .ConfigureAwait(false);
        Stored? stored = await ByHashAsync(reader, hash, cancellationToken)
            .ConfigureAwait(false);
        if (stored is null)
        {
            System
                .Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(
                    failure
                )
                .Throw();
        }
        // Ours when the answer of the commit was lost and a retry met its own row.
        return stored!.Version == 0 ? null : stored.Id == id;
    }

    // The first version of a workflow that has no row yet. False when what it was compared with is no longer in force.
    private async Task<bool> InsertAsync(
        DbContext context,
        Stored seeded,
        WorkflowInForce? inForce,
        WorkflowVersion version,
        string json,
        CancellationToken cancellationToken
    )
    {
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
                        .Set<WorkflowRecord>()
                        .AnyAsync(row => row.Id == seeded.Id, cancellationToken)
                        .ConfigureAwait(false)
                )
                {
                    return true;
                }
                again = true;
                // With nothing to hold, the save has a transaction of its own.
                await using IDbContextTransaction? transaction = inForce is null
                    ? null
                    : await context
                        .Database.BeginTransactionAsync(cancellationToken)
                        .ConfigureAwait(false);
                if (
                    !await AddWorkflowAsync(
                            context,
                            seeded,
                            inForce,
                            version,
                            json,
                            cancellationToken
                        )
                        .ConfigureAwait(false)
                )
                {
                    return false;
                }
                if (transaction is not null)
                {
                    await transaction
                        .CommitAsync(cancellationToken)
                        .ConfigureAwait(false);
                }
                return true;
            })
            .ConfigureAwait(false);
    }

    // In the transaction of the context, unless there is nothing to hold. False when what it was compared with is no
    // longer in force.
    private async Task<bool> AddWorkflowAsync(
        DbContext context,
        Stored seeded,
        WorkflowInForce? inForce,
        WorkflowVersion version,
        string json,
        CancellationToken cancellationToken
    )
    {
        if (
            inForce is not null
            && !await HoldAsync(context, seeded, inForce, cancellationToken)
                .ConfigureAwait(false)
        )
        {
            return false;
        }
        var workflow = new WorkflowRecord
        {
            Id = seeded.Id,
            KeyHash = WorkflowRecord.Hash(
                seeded.Scope,
                seeded.Kind,
                seeded.Variant
            ),
            Scope = seeded.Scope,
            Kind = seeded.Kind,
            Variant = seeded.Variant,
            Version = version.Number,
        };
        context.Add(workflow);
        context.Add(
            new WorkflowVersionRecord
            {
                Id = Guid.NewGuid(),
                WorkflowId = seeded.Id,
                Number = version.Number,
                Definition = json,
                PublishedUtcTicks = version.At.UtcTicks,
            }
        );
        await WorkflowChangeAudit
            .AppendAsync(
                _audit,
                context,
                "workflows.seeded",
                AuditAction.Created,
                workflow,
                0,
                version.Number,
                json,
                cancellationToken
            )
            .ConfigureAwait(false);
        await context.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    // Empty for the workflow without variant.
    private static string SeededVariant(string? variant) =>
        string.IsNullOrEmpty(variant) || WorkflowKeys.IsKey(variant)
            ? variant ?? ""
            : throw new ArgumentException(
                "A variant with a workflow of its own has 1 to 64 letters, digits, '-' or '_'.",
                nameof(variant)
            );

    private WorkflowKindModel Seeded(
        DbContext context,
        string kind,
        string variant
    )
    {
        WorkflowKindModel mapped = Find(context, kind);
        return variant.Length > 0 && mapped.Variant is null
            ? throw new ArgumentException(
                "The workflow kind '" + kind + "' has no variants.",
                nameof(variant)
            )
            : mapped;
    }

    // The database of the scope. A scope without one is as unknown as a workflow that does not exist.
    private async Task<DbContext> OpenAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        if (!WorkflowVersions.IsScope(scope))
        {
            throw new WorkflowException(WorkflowErrors.NotFound);
        }
        TenantDatabase database = await router
            .ForScopeAsync(scope, cancellationToken)
            .ConfigureAwait(false)
            ?? throw new WorkflowException(WorkflowErrors.NotFound);
        return await router
            .OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    private WorkflowKindModel Find(DbContext context, string kind) =>
        models.Of(context).Kinds.FirstOrDefault(item => item.Kind.Key == kind)
        ?? throw new ArgumentException(
            "The workflow kind '"
                + kind
                + "' is not declared, or the database of the scope does not map it.",
            nameof(kind)
        );

    private static Task<Stored?> ByHashAsync(
        DbContext context,
        string hash,
        CancellationToken cancellationToken
    ) =>
        Read(
                context,
                context.Set<WorkflowRecord>().Where(row => row.KeyHash == hash),
                texts: false
            )
            .FirstOrDefaultAsync(cancellationToken);

    // What a new version has to keep the states of, because entities are in them: the version in force, which for the
    // first version of a variant is the one of the workflow without variant. Null when no entity has a state yet.
    private async Task<WorkflowInForce?> InForceAsync(
        DbContext context,
        string scope,
        string kind,
        string variant,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await versions
                .ReadAsync(context, scope, kind, variant, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (WorkflowException exception)
            when (exception.Code == WorkflowErrors.NotConfigured)
        {
            return null;
        }
    }

    // Throws the problems. Returns what the definition was compared with.
    private async Task<WorkflowInForce?> ValidateAsync(
        DbContext context,
        WorkflowKindModel kind,
        string scope,
        string variant,
        string json,
        CancellationToken cancellationToken
    )
    {
        WorkflowInForce? inForce = await InForceAsync(
                context,
                scope,
                kind.Kind.Key,
                variant,
                cancellationToken
            )
            .ConfigureAwait(false);
        WorkflowCatalog catalog = await scopes
            .WholeAsync(
                kind,
                scope,
                variant.Length == 0 ? null : variant,
                cancellationToken
            )
            .ConfigureAwait(false);
        WorkflowValidation validation = Check(json, catalog, inForce);
        return validation.Definition is null
            ? throw new WorkflowException(validation.Problems)
            : inForce;
    }

    private static WorkflowValidation Check(
        string json,
        WorkflowCatalog catalog,
        WorkflowInForce? inForce
    ) =>
        WorkflowValidator.Validate(
            json,
            catalog,
            inForce is null
                ? []
                : [.. inForce.Definition.States.Select(state => state.Key)],
            catalog.ToInfo().Roles
        );

    private async Task RequireRoomAsync(
        DbContext context,
        string scope,
        string kind,
        CancellationToken cancellationToken
    )
    {
        List<string> stored = await context
            .Set<WorkflowRecord>()
            .Where(row => row.Scope == scope && row.Kind == kind)
            .Select(row => row.Scope)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        // The database may have compared without looking at the case.
        if (
            stored.Count(item => item == scope)
            >= options.Value.MaximumWorkflows
        )
        {
            throw new WorkflowException(WorkflowErrors.LimitReached);
        }
    }
}
