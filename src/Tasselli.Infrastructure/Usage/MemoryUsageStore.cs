using Tasselli.Application.Usage;

namespace Tasselli.Infrastructure.Usage;

/// <summary>
/// The usage store in this process, with the contract of the EF store. Single
/// instance only and lost on restart.
/// </summary>
internal sealed class MemoryUsageStore : IUsageStore
{
    private const int CapDeletes = 32;

    private readonly Lock _lock = new();
    private readonly Dictionary<
        (string Subject, string Scope, UsageKind Kind, string Item),
        Entry
    > _rows = [];
    private readonly HashSet<string> _optOuts = new(StringComparer.Ordinal);

    public Task<IReadOnlyList<UsageRow>> ReadAsync(
        string subjectKey,
        string scopeKey,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<UsageRow>>([
                .. keys.Distinct()
                    .Select(key =>
                        _rows.TryGetValue(
                            (subjectKey, scopeKey, key.Kind, key.Id),
                            out Entry? entry
                        )
                            ? entry.Row
                            : null
                    )
                    .OfType<UsageRow>(),
            ]);
        }
    }

    public Task<bool> UpdateAsync(
        string subjectKey,
        string scopeKey,
        UsageKey key,
        long expectedCountedUtcTicks,
        UsageCount? count,
        long lastUsedUtcTicks,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            if (
                !_rows.TryGetValue(
                    (subjectKey, scopeKey, key.Kind, key.Id),
                    out Entry? entry
                )
                || entry.Row.CountedUtcTicks != expectedCountedUtcTicks
            )
            {
                return Task.FromResult(false);
            }
            entry.Row = count is null
                ? entry.Row with
                {
                    LastUsedUtcTicks = lastUsedUtcTicks,
                }
                : entry.Row with
                {
                    Score = count.Score,
                    Rank = count.Rank,
                    RankHalfLifeSeconds = count.RankHalfLifeSeconds,
                    CountedUtcTicks = count.CountedUtcTicks,
                    LastUsedUtcTicks = lastUsedUtcTicks,
                };
            return Task.FromResult(true);
        }
    }

    public Task<bool> InsertAsync(
        string subjectKey,
        string scopeKey,
        string tenantKey,
        UsageRow row,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            return Task.FromResult(
                _rows.TryAdd(
                    (subjectKey, scopeKey, row.Kind, row.ItemId),
                    new Entry(tenantKey, row)
                )
            );
        }
    }

    public Task<int> TrimAsync(
        string subjectKey,
        string scopeKey,
        int maximumEntries,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            var mine = _rows
                .Where(pair =>
                    pair.Key.Subject == subjectKey && pair.Key.Scope == scopeKey
                )
                .ToList();
            int excess = Math.Min(mine.Count - maximumEntries, CapDeletes);
            if (excess <= 0)
            {
                return Task.FromResult(0);
            }
            // The EF store's rule: of the lowest rows, only those with at
            // least maximumEntries rows above them in the eviction order.
            var ordered = mine.OrderBy(pair => pair.Value.Row.Rank)
                .ThenBy(pair => pair.Value.Row.LastUsedUtcTicks)
                .ThenBy(pair => pair.Key.Kind)
                .ThenBy(
                    pair => UsageItemKeys.Of(pair.Key.Item),
                    StringComparer.Ordinal
                )
                .ToList();
            int removed = 0;
            for (int index = 0; index < excess; index++)
            {
                if (ordered.Count - index - 1 >= maximumEntries)
                {
                    _rows.Remove(ordered[index].Key);
                    removed++;
                }
            }
            return Task.FromResult(removed);
        }
    }

    public Task<IReadOnlyList<UsageRow>> ListAsync(
        string subjectKey,
        string scopeKey,
        UsageKind? kind,
        UsageOrder order,
        int skip,
        int take,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            IEnumerable<UsageRow> rows = _rows
                .Where(pair =>
                    pair.Key.Subject == subjectKey
                    && pair.Key.Scope == scopeKey
                    && (kind is null || pair.Key.Kind == kind)
                )
                .Select(pair => pair.Value.Row);
            IOrderedEnumerable<UsageRow> ordered =
                order == UsageOrder.Rank
                    ? rows.OrderByDescending(row => row.Rank)
                    : rows.OrderByDescending(row => row.LastUsedUtcTicks)
                        .ThenByDescending(row => row.Rank);
            return Task.FromResult<IReadOnlyList<UsageRow>>([
                .. ordered
                    .ThenBy(row => row.Kind)
                    .ThenBy(
                        row => UsageItemKeys.Of(row.ItemId),
                        StringComparer.Ordinal
                    )
                    .Skip(skip)
                    .Take(take),
            ]);
        }
    }

    public Task RemoveAsync(
        string subjectKey,
        string scopeKey,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            foreach (UsageKey key in keys)
            {
                _rows.Remove((subjectKey, scopeKey, key.Kind, key.Id));
            }
        }
        return Task.CompletedTask;
    }

    public Task RemoveScopeAsync(
        string subjectKey,
        string scopeKey,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            RemoveWhere(key =>
                key.Subject == subjectKey && key.Scope == scopeKey
            );
        }
        return Task.CompletedTask;
    }

    public Task<int> RemoveSubjectAsync(
        string subjectKey,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            return Task.FromResult(
                RemoveWhere(key => key.Subject == subjectKey)
            );
        }
    }

    public Task<int> RemoveTenantAsync(
        string tenant,
        CancellationToken cancellationToken = default
    )
    {
        string tenantKey = UsageKeys.TenantKey(tenant);
        lock (_lock)
        {
            return Task.FromResult(
                RemoveWhere((_, entry) => entry.TenantKey == tenantKey)
            );
        }
    }

    public Task<int> RemoveItemAsync(
        string tenant,
        UsageKind kind,
        string itemId,
        CancellationToken cancellationToken = default
    )
    {
        string tenantKey = UsageKeys.TenantKey(tenant);
        lock (_lock)
        {
            return Task.FromResult(
                RemoveWhere(
                    (key, entry) =>
                        entry.TenantKey == tenantKey
                        && key.Kind == kind
                        && key.Item == itemId
                )
            );
        }
    }

    public Task<bool> GetOptOutAsync(
        string subjectKey,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            return Task.FromResult(_optOuts.Contains(subjectKey));
        }
    }

    public Task SetOptOutAsync(
        string subjectKey,
        bool optedOut,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            if (optedOut)
            {
                _optOuts.Add(subjectKey);
            }
            else
            {
                _optOuts.Remove(subjectKey);
            }
        }
        return Task.CompletedTask;
    }

    public Task<UsageSweepResult> SweepAsync(
        DateTimeOffset cutoff,
        int maximumBatches,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            int expired = RemoveWhere(
                (_, entry) => entry.Row.LastUsedUtcTicks <= cutoff.UtcTicks
            );
            int optedOut = RemoveWhere(key => _optOuts.Contains(key.Subject));
            return Task.FromResult(new UsageSweepResult(expired, optedOut));
        }
    }

    public Task<int> RebuildRanksAsync(
        int halfLifeSeconds,
        int maximumBatches,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            int updated = 0;
            foreach (Entry entry in _rows.Values)
            {
                if (entry.Row.RankHalfLifeSeconds == halfLifeSeconds)
                {
                    continue;
                }
                entry.Row = entry.Row with
                {
                    Rank = UsageFrecency.Rebuilt(entry.Row, halfLifeSeconds),
                    RankHalfLifeSeconds = halfLifeSeconds,
                };
                updated++;
            }
            return Task.FromResult(updated);
        }
    }

    // The rows of one subject, for tests.
    internal int Count(string subjectKey)
    {
        lock (_lock)
        {
            return _rows.Keys.Count(key => key.Subject == subjectKey);
        }
    }

    private int RemoveWhere(
        Func<
            (string Subject, string Scope, UsageKind Kind, string Item),
            bool
        > match
    ) => RemoveWhere((key, _) => match(key));

    private int RemoveWhere(
        Func<
            (string Subject, string Scope, UsageKind Kind, string Item),
            Entry,
            bool
        > match
    )
    {
        var doomed = _rows.Where(pair => match(pair.Key, pair.Value)).ToList();
        foreach (
            KeyValuePair<
                (string, string, UsageKind, string),
                Entry
            > pair in doomed
        )
        {
            _rows.Remove(pair.Key);
        }
        return doomed.Count;
    }

    private sealed class Entry(string tenantKey, UsageRow row)
    {
        public string TenantKey { get; } = tenantKey;

        public UsageRow Row { get; set; } = row;
    }
}
