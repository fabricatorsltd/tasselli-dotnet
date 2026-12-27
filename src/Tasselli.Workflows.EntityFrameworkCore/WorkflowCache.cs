using System.Collections.Concurrent;
using System.Runtime.InteropServices;

namespace Tasselli.Workflows.EntityFrameworkCore;

// With the scope, because a copied database has the same ids.
internal readonly record struct WorkflowCacheKey(string Scope, Guid Workflow);

// What was read from the last version of each workflow, up to a weight. It is found again by the random id of the
// version, which never changes: the number comes back after a restore, and two databases have the same one.
internal sealed class WorkflowCache<T>(int maximumWeight, TimeProvider clock)
    where T : class
{
    // A small value weighs this much, which bounds how many there are.
    public const int MinimumWeight = 4 * 1024;

    public static readonly TimeSpan Idle = TimeSpan.FromHours(1);

    private readonly ConcurrentDictionary<WorkflowCacheKey, Cached> _items =
        new();
    private readonly Dictionary<string, int> _scopes = new(
        StringComparer.Ordinal
    );
    private readonly Lock _gate = new();
    private int _weight;

    public int Count => _items.Count;

    public int Weight => Volatile.Read(ref _weight);

    public T? Find(WorkflowCacheKey key, Guid version)
    {
        if (
            !_items.TryGetValue(key, out Cached? cached)
            || cached.Version != version
        )
        {
            return null;
        }
        cached.Used = clock.GetUtcNow().UtcTicks;
        return cached.Value;
    }

    public void Keep(WorkflowCacheKey key, Guid version, T value, int weight)
    {
        weight = Math.Max(weight, MinimumWeight);
        long now = clock.GetUtcNow().UtcTicks;
        lock (_gate)
        {
            // The version that this one replaces.
            Remove(key);
            foreach ((WorkflowCacheKey other, Cached cached) in _items)
            {
                if (now - cached.Used >= Idle.Ticks)
                {
                    Remove(other);
                }
            }
            while (_weight + weight > maximumWeight && !_items.IsEmpty)
            {
                Remove(Oldest());
            }
            _items[key] = new Cached(version, value, weight) { Used = now };
            _weight += weight;
            CollectionsMarshal.GetValueRefOrAddDefault(
                _scopes,
                key.Scope,
                out _
            ) += weight;
        }
    }

    // Of the scopes that hold more than an eighth, or of all.
    private WorkflowCacheKey Oldest()
    {
        KeyValuePair<WorkflowCacheKey, Cached>[] all = [.. _items];
        KeyValuePair<WorkflowCacheKey, Cached>[] over =
        [
            .. all.Where(item => _scopes[item.Key.Scope] > maximumWeight / 8),
        ];
        return (over.Length > 0 ? over : all)
            .MinBy(item => item.Value.Used)
            .Key;
    }

    private void Remove(WorkflowCacheKey key)
    {
        if (!_items.TryRemove(key, out Cached? removed))
        {
            return;
        }
        _weight -= removed.Weight;
        int left = _scopes[key.Scope] - removed.Weight;
        if (left > 0)
        {
            _scopes[key.Scope] = left;
        }
        else
        {
            _scopes.Remove(key.Scope);
        }
    }

    private sealed class Cached(Guid version, T value, int weight)
    {
        public Guid Version { get; } = version;

        public T Value { get; } = value;

        public int Weight { get; } = weight;

        // In ticks, which are written whole while another call reads them.
        public long Used { get; set; }
    }
}
