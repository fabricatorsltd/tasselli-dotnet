using System.Collections.Concurrent;
using System.Runtime.InteropServices;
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
// needs no message to the other nodes. The parsed form of the last version of a workflow is kept, and found again by
// the random id of the version, which never changes: the number comes back after a restore, and two databases have the
// same one.
internal sealed class WorkflowVersions(
    ITenantDatabaseRouter router,
    TimeProvider clock
)
{
    // In characters of JSON. A parsed definition takes up to 50 times as many bytes, so a full cache takes 200 MB.
    public const int MaximumWeight = 4 * 1024 * 1024;

    // A short definition weighs this much, so there are never more than 1,024.
    public const int MinimumWeight = 4 * 1024;

    // A scope with more gives way first when the cache is full.
    public const int ScopeWeight = MaximumWeight / 8;

    public static readonly TimeSpan Idle = TimeSpan.FromHours(1);

    // Each definition has up to 256 KiB.
    private const int Page = 10;

    private readonly ConcurrentDictionary<Key, Cached> _cache = new();
    private readonly Dictionary<string, int> _weights = new(
        StringComparer.Ordinal
    );
    private readonly Lock _gate = new();

    public int Count => _cache.Count;

    public int Weight
    {
        get
        {
            lock (_gate)
            {
                return _weights.Values.Sum();
            }
        }
    }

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
            await LoadAsync(
                    db,
                    [version],
                    (_, definition) =>
                        new WorkflowInForce(
                            version.Variant,
                            version.Number,
                            definition
                        ),
                    cancellationToken
                )
                .ConfigureAwait(false)
        )[0];
    }

    // The chosen states of every workflow in force of a kind in a scope. It keeps no definition, because together they
    // can be larger than the cache.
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
        return found.Length == 0
            ? throw new WorkflowException(WorkflowErrors.NotConfigured)
            : await LoadAsync(
                    db,
                    found,
                    (version, definition) =>
                        new WorkflowChoice(
                            version.Variant,
                            [
                                .. definition
                                    .States.Where(state =>
                                        states(state.ToState(null))
                                    )
                                    .Select(state => state.Key),
                            ]
                        ),
                    cancellationToken
                )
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
                        workflow.Id,
                        version.Id,
                        version.Number
                    )
            );

    private async Task<T[]> LoadAsync<T>(
        DbContext db,
        Stored[] versions,
        Func<Stored, WorkflowDefinition, T> read,
        CancellationToken cancellationToken
    )
    {
        var loaded = new T[versions.Length];
        var missing = new List<int>();
        for (int index = 0; index < versions.Length; index++)
        {
            if (Find(versions[index]) is { } definition)
            {
                loaded[index] = read(versions[index], definition);
            }
            else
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
                string json = texts.GetValueOrDefault(versions[index].Id)
                    ?? throw new WorkflowException(
                        WorkflowErrors.NotConfigured
                    );
                loaded[index] = read(
                    versions[index],
                    Keep(versions[index], json)
                );
            }
        }
        return loaded;
    }

    private WorkflowDefinition? Find(Stored version)
    {
        if (
            !_cache.TryGetValue(version.Key, out Cached? cached)
            || cached.Version != version.Id
        )
        {
            return null;
        }
        cached.Used = clock.GetUtcNow().UtcTicks;
        return cached.Definition;
    }

    private WorkflowDefinition Keep(Stored version, string json)
    {
        var definition = WorkflowDefinition.Load(json);
        long now = clock.GetUtcNow().UtcTicks;
        lock (_gate)
        {
            // The version that this one replaces.
            Remove(version.Key);
            foreach ((Key key, Cached cached) in _cache)
            {
                if (now - cached.Used >= Idle.Ticks)
                {
                    Remove(key);
                }
            }
            int weight = Math.Max(json.Length, MinimumWeight);
            int total = _weights.Values.Sum();
            while (total + weight > MaximumWeight)
            {
                total -= Remove(Oldest());
            }
            _cache[version.Key] = new Cached(version.Id, definition, weight)
            {
                Used = now,
            };
            CollectionsMarshal.GetValueRefOrAddDefault(
                _weights,
                version.Scope,
                out _
            ) += weight;
        }
        return definition;
    }

    // Of the scopes that hold more than their part, or of all.
    private Key Oldest()
    {
        KeyValuePair<Key, Cached>[] all = [.. _cache];
        KeyValuePair<Key, Cached>[] over =
        [
            .. all.Where(item => _weights[item.Key.Scope] > ScopeWeight),
        ];
        return (over.Length > 0 ? over : all)
            .MinBy(item => item.Value.Used)
            .Key;
    }

    private int Remove(Key key)
    {
        if (!_cache.TryRemove(key, out Cached? removed))
        {
            return 0;
        }
        int left = _weights[key.Scope] - removed.Weight;
        if (left > 0)
        {
            _weights[key.Scope] = left;
        }
        else
        {
            _weights.Remove(key.Scope);
        }
        return removed.Weight;
    }

    // With the scope, because a copied database has the same ids.
    private readonly record struct Key(string Scope, Guid Workflow);

    private sealed record Stored(
        string Scope,
        string Variant,
        Guid Workflow,
        Guid Id,
        int Number
    )
    {
        public Key Key => new(Scope, Workflow);
    }

    private sealed class Cached(
        Guid version,
        WorkflowDefinition definition,
        int weight
    )
    {
        public Guid Version { get; } = version;

        public WorkflowDefinition Definition { get; } = definition;

        public int Weight { get; } = weight;

        // In ticks, which are written whole while another call reads them.
        public long Used { get; set; }
    }
}
