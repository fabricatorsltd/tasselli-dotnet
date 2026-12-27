using System.Collections.Concurrent;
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

// Reads the versions in force through the context of the caller. The number is read at each call, so a publication
// needs no message to the other nodes. The parsed form is kept by the random id of the version, which never changes:
// the number comes back after a restore, and two databases have the same one.
internal sealed class WorkflowVersions(ITenantDatabaseRouter router)
{
    public const int MaximumCached = 1024;
    private const int Page = 50;

    private readonly ConcurrentDictionary<Guid, Cached> _cache = new();
    private readonly Lock _gate = new();
    private long _uses;

    public int Count => _cache.Count;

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
        return (
            await LoadAsync(db, [version], cancellationToken)
                .ConfigureAwait(false)
        )[0];
    }

    // Every workflow in force of a kind in a scope.
    public async Task<IReadOnlyList<WorkflowInForce>> ReadAllAsync(
        DbContext db,
        string scope,
        string kind,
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
        return found.Length == 0
            ? throw new WorkflowException(WorkflowErrors.NotConfigured)
            : await LoadAsync(db, found, cancellationToken)
                .ConfigureAwait(false);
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
                        version.Id,
                        version.Number
                    )
            );

    private async Task<WorkflowInForce[]> LoadAsync(
        DbContext db,
        Stored[] versions,
        CancellationToken cancellationToken
    )
    {
        var loaded = new WorkflowDefinition?[versions.Length];
        var missing = new List<int>();
        for (int index = 0; index < versions.Length; index++)
        {
            loaded[index] = Find(versions[index].Id);
            if (loaded[index] is null)
            {
                missing.Add(index);
            }
        }
        foreach (int[] page in missing.Chunk(Page))
        {
            Guid[] ids = Array.ConvertAll(page, index => versions[index].Id);
            Dictionary<Guid, string> texts =
                await db.Set<WorkflowVersionRecord>()
                    .AsNoTracking()
                    .Where(row => ids.Contains(row.Id))
                    .Select(row => new { row.Id, row.Definition })
                    .ToDictionaryAsync(
                        row => row.Id,
                        row => row.Definition,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            foreach (int index in page)
            {
                // Gone when the scope was removed in the meantime.
                loaded[index] = Keep(
                    versions[index].Id,
                    texts.GetValueOrDefault(versions[index].Id)
                        ?? throw new WorkflowException(
                            WorkflowErrors.NotConfigured
                        )
                );
            }
        }
        return
        [
            .. versions.Select(
                (version, index) =>
                    new WorkflowInForce(
                        version.Variant,
                        version.Number,
                        loaded[index]!
                    )
            ),
        ];
    }

    private WorkflowDefinition? Find(Guid id)
    {
        if (!_cache.TryGetValue(id, out Cached? cached))
        {
            return null;
        }
        cached.Used = Interlocked.Increment(ref _uses);
        return cached.Definition;
    }

    private WorkflowDefinition Keep(Guid id, string json)
    {
        var definition = WorkflowDefinition.Load(json);
        lock (_gate)
        {
            // An eighth at once, so that a full cache is not sorted again at every miss.
            if (_cache.Count >= MaximumCached)
            {
                foreach (
                    Guid old in _cache
                        .OrderBy(item => item.Value.Used)
                        .Take(MaximumCached / 8)
                        .Select(item => item.Key)
                        .ToList()
                )
                {
                    _cache.TryRemove(old, out _);
                }
            }
            _cache[id] = new Cached(definition)
            {
                Used = Interlocked.Increment(ref _uses),
            };
        }
        return definition;
    }

    private sealed record Stored(
        string Scope,
        string Variant,
        Guid Id,
        int Number
    );

    private sealed class Cached(WorkflowDefinition definition)
    {
        public WorkflowDefinition Definition { get; } = definition;

        public long Used { get; set; }
    }
}
