using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Notifications;
using Tasselli.Tenancy;

namespace Tasselli.Workflows.EntityFrameworkCore;

// A version in force, with the variant it belongs to: empty for the workflow of all the others.
internal sealed record WorkflowInForce(
    string Variant,
    int Number,
    WorkflowDefinition Definition
);

// The states of a version in force that a filter chose.
internal sealed record WorkflowChoice(string Variant, List<string> States);

// Reads the versions in force through the context of the caller. The number is read at each call, so a publication
// needs no message to the other nodes. A move needs the whole definition, a filter only its states, which are kept
// apart: they stay when the definitions of a scope are larger than their cache.
internal sealed class WorkflowVersions(
    ITenantDatabaseRouter router,
    TimeProvider clock
)
{
    // In characters of JSON. A parsed definition takes up to 50 times as many bytes, so a full cache takes 200 MB.
    public const int MaximumWeight = 4 * 1024 * 1024;

    // In bytes of memory. Room for the 64 workflows of a scope at their largest, with thousands of retired states.
    public const int MaximumStatesWeight = 40 * 1024 * 1024;

    // Each definition has up to 256 KiB.
    private const int Page = 10;

    public WorkflowCache<WorkflowDefinition> Definitions { get; } =
        new(MaximumWeight, clock);

    public WorkflowCache<WorkflowState[]> States { get; } =
        new(MaximumStatesWeight, clock);

    // The context has to be the database of the scope, as for the writers of notifications and webhooks.
    public async Task RequireStoreAsync(
        DbContext db,
        string scope,
        CancellationToken cancellationToken
    )
    {
        if (!IsScope(scope))
        {
            throw new InvalidOperationException(
                "A workflow scope has 1 to 200 ASCII letters, digits, '.', '_', ':', '/' or '-', outside the reserved prefix."
            );
        }
        short? index = await router
            .IndexOfAsync(db, cancellationToken)
            .ConfigureAwait(false);
        TenantDatabase? database = await router
            .ForScopeAsync(scope, cancellationToken)
            .ConfigureAwait(false);
        if (index is null || database is null || database.Index != index)
        {
            throw new WorkflowException(WorkflowErrors.WrongStore);
        }
    }

    public static bool IsScope(string? scope) =>
        NotificationKeys.IsScope(scope)
        && !NotificationKeys.IsReservedScope(scope);

    // The workflow of the variant, or the one without variant.
    public async Task<WorkflowInForce> ReadAsync(
        DbContext db,
        string scope,
        string kind,
        string? variant,
        CancellationToken cancellationToken
    )
    {
        string shared = WorkflowRecord.Hash(scope, kind, "");
        string own = WorkflowKeys.IsKey(variant)
            ? WorkflowRecord.Hash(scope, kind, variant!)
            : shared;
        Stored[] found = await InForce(
                db,
                db.Set<WorkflowRecord>()
                    .Where(row => row.KeyHash == own || row.KeyHash == shared)
            )
            .ToArrayAsync(cancellationToken)
            .ConfigureAwait(false);
        Stored version = Array.Find(found, row => row.Variant.Length > 0)
            ?? found.FirstOrDefault()
            ?? throw new WorkflowException(WorkflowErrors.NotConfigured);
        if (Definitions.Find(version.Key, version.Id) is not { } definition)
        {
            Dictionary<Guid, string> texts = await TextsAsync(
                    db,
                    [version],
                    cancellationToken
                )
                .ConfigureAwait(false);
            string json = TextOf(texts, version);
            definition = WorkflowDefinition.Load(json);
            Definitions.Keep(version.Key, version.Id, definition, json.Length);
        }
        return new WorkflowInForce(version.Variant, version.Number, definition);
    }

    // The chosen states of every workflow in force of a kind in a scope.
    public async Task<IReadOnlyList<WorkflowChoice>> ChooseAsync(
        DbContext db,
        string scope,
        string kind,
        Func<WorkflowState, bool> states,
        CancellationToken cancellationToken
    )
    {
        Stored[] found = await InForce(
                db,
                db.Set<WorkflowRecord>()
                    .Where(row => row.Scope == scope && row.Kind == kind)
            )
            .ToArrayAsync(cancellationToken)
            .ConfigureAwait(false);
        // The database may have compared without looking at the case.
        found =
        [
            .. found
                .Where(row => row.Scope == scope)
                .OrderBy(row => row.Variant, StringComparer.Ordinal),
        ];
        if (found.Length == 0)
        {
            throw new WorkflowException(WorkflowErrors.NotConfigured);
        }
        WorkflowState[][] all = await StatesAsync(db, found, cancellationToken)
            .ConfigureAwait(false);
        return
        [
            .. found.Select(
                (version, index) =>
                    new WorkflowChoice(
                        version.Variant,
                        [.. all[index].Where(states).Select(state => state.Key)]
                    )
            ),
        ];
    }

    private static IQueryable<Stored> InForce(
        DbContext db,
        IQueryable<WorkflowRecord> workflows
    ) =>
        workflows
            .AsNoTracking()
            .Join(
                db.Set<WorkflowVersionRecord>().AsNoTracking(),
                workflow => new { workflow.Id, Number = workflow.Version },
                version => new { Id = version.WorkflowId, version.Number },
                (workflow, version) =>
                    new Stored(
                        workflow.Scope,
                        workflow.Variant,
                        workflow.Id,
                        version.Id,
                        version.Number
                    )
            );

    // It keeps no definition that it had to read: those of one scope would push out what the moves of the others need.
    private async Task<WorkflowState[][]> StatesAsync(
        DbContext db,
        Stored[] versions,
        CancellationToken cancellationToken
    )
    {
        var loaded = new WorkflowState[versions.Length][];
        var missing = new List<int>();
        for (int index = 0; index < versions.Length; index++)
        {
            Stored version = versions[index];
            if (States.Find(version.Key, version.Id) is { } states)
            {
                loaded[index] = states;
            }
            else if (
                Definitions.Find(version.Key, version.Id) is { } definition
            )
            {
                loaded[index] = Keep(version, definition);
            }
            else
            {
                missing.Add(index);
            }
        }
        foreach (int[] page in missing.Chunk(Page))
        {
            Dictionary<Guid, string> texts = await TextsAsync(
                    db,
                    Array.ConvertAll(page, index => versions[index]),
                    cancellationToken
                )
                .ConfigureAwait(false);
            foreach (int index in page)
            {
                loaded[index] = Keep(
                    versions[index],
                    WorkflowDefinition.Load(TextOf(texts, versions[index]))
                );
            }
        }
        return loaded;
    }

    private WorkflowState[] Keep(Stored version, WorkflowDefinition definition)
    {
        // A mark is one text for all the states that have it.
        var marks = new HashSet<string>(StringComparer.Ordinal);
        string Shared(string mark)
        {
            if (marks.TryGetValue(mark, out string? known))
            {
                return known;
            }
            marks.Add(mark);
            return mark;
        }
        WorkflowState[] states =
        [
            .. definition.States.Select(state =>
                state.ToState(null) with
                {
                    Marks = state.Marks.Select(Shared).ToArray(),
                }
            ),
        ];
        // An object with its references, and the texts at two bytes for each character.
        States.Keep(
            version.Key,
            version.Id,
            states,
            states.Sum(state =>
                140
                + 2 * (state.Key.Length + state.Label.Length)
                + 8 * state.Marks.Count
            )
        );
        return states;
    }

    private static Task<Dictionary<Guid, string>> TextsAsync(
        DbContext db,
        Stored[] versions,
        CancellationToken cancellationToken
    )
    {
        Guid[] ids = Array.ConvertAll(versions, version => version.Id);
        return db.Set<WorkflowVersionRecord>()
            .AsNoTracking()
            .Where(row => ids.Contains(row.Id))
            .Select(row => new { row.Id, row.Definition })
            .ToDictionaryAsync(
                row => row.Id,
                row => row.Definition,
                cancellationToken
            );
    }

    // Gone when the scope was removed in the meantime.
    private static string TextOf(
        Dictionary<Guid, string> texts,
        Stored version
    ) =>
        texts.GetValueOrDefault(version.Id)
        ?? throw new WorkflowException(WorkflowErrors.NotConfigured);

    private sealed record Stored(
        string Scope,
        string Variant,
        Guid Workflow,
        Guid Id,
        int Number
    )
    {
        public WorkflowCacheKey Key => new(Scope, Workflow);
    }
}
