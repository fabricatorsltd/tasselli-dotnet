using Tasselli.Application.Presence;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Infrastructure.Presence;

/// <summary>
/// The presence store in one process, with the contract of the EF store. For
/// a single instance only: entries never reach another process.
/// </summary>
public sealed class MemoryPresenceStore : IPresenceStore
{
    private readonly Lock _gate = new();
    private readonly Dictionary<
        (string Key, Guid Session, string Client),
        PresenceEntry
    > _rows = [];

    public Task<PresenceUpdateResult> UpdateAsync(
        string resourceKey,
        Guid sessionId,
        string clientId,
        string group,
        PresenceState state,
        DateTimeOffset now,
        DateTimeOffset expiresAt,
        DateTimeOffset seenAtOrBefore,
        CancellationToken cancellationToken = default
    )
    {
        lock (_gate)
        {
            if (
                !_rows.TryGetValue(
                    (resourceKey, sessionId, clientId),
                    out PresenceEntry? row
                )
                || row.ExpiresAt <= now
                || row.SeenAt > seenAtOrBefore
                || !string.Equals(row.Group, group, StringComparison.Ordinal)
            )
            {
                return Task.FromResult(PresenceUpdateResult.None);
            }
            _rows[(resourceKey, sessionId, clientId)] = row with
            {
                State = state,
                SeenAt = now,
                ExpiresAt = expiresAt,
            };
            return Task.FromResult(
                row.State == state
                    ? PresenceUpdateResult.Refreshed
                    : PresenceUpdateResult.Changed
            );
        }
    }

    public Task<IReadOnlyList<PresenceEntry>> ReadSubjectAsync(
        string resourceKey,
        AuthenticationSubject subject,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        lock (_gate)
        {
            return Task.FromResult<IReadOnlyList<PresenceEntry>>([
                .. _rows
                    .Where(row =>
                        row.Key.Key == resourceKey
                        && row.Value.Subject == subject
                        && row.Value.ExpiresAt > now
                    )
                    .Select(row => row.Value),
            ]);
        }
    }

    public Task<int> RegroupAsync(
        string resourceKey,
        AuthenticationSubject subject,
        string group,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        lock (_gate)
        {
            var moved = _rows
                .Where(row =>
                    row.Key.Key == resourceKey
                    && row.Value.Subject == subject
                    && row.Value.ExpiresAt > now
                    && !string.Equals(
                        row.Value.Group,
                        group,
                        StringComparison.Ordinal
                    )
                )
                .ToList();
            foreach (
                KeyValuePair<(string, Guid, string), PresenceEntry> row in moved
            )
            {
                _rows[row.Key] = row.Value with { Group = group };
            }
            return Task.FromResult(moved.Count);
        }
    }

    public Task<PresenceJoinResult> JoinAsync(
        string resourceKey,
        PresenceEntry entry,
        int maximumEntries,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(entry);
        lock (_gate)
        {
            (string, Guid, string) id = (
                resourceKey,
                entry.SessionId,
                entry.ClientId
            );
            if (
                _rows.TryGetValue(id, out PresenceEntry? row)
                && row.ExpiresAt > now
            )
            {
                return Task.FromResult(PresenceJoinResult.Coalesced);
            }
            if (
                _rows.Values.Count(other =>
                    other.SessionId == entry.SessionId && other.ExpiresAt > now
                ) >= maximumEntries
            )
            {
                return Task.FromResult(PresenceJoinResult.LimitReached);
            }
            _rows[id] = entry;
            return Task.FromResult(PresenceJoinResult.Joined);
        }
    }

    public Task<string?> RemoveAsync(
        string resourceKey,
        Guid sessionId,
        string clientId,
        CancellationToken cancellationToken = default
    )
    {
        lock (_gate)
        {
            return Task.FromResult(
                _rows.Remove(
                    (resourceKey, sessionId, clientId),
                    out PresenceEntry? row
                )
                    ? row.Group
                    : null
            );
        }
    }

    public Task<IReadOnlyList<PresenceEntry>> ReadAsync(
        string resourceKey,
        IReadOnlySet<string> visibleGroups,
        AuthenticationSubject? self,
        DateTimeOffset now,
        int limit,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(visibleGroups);
        lock (_gate)
        {
            return Task.FromResult<IReadOnlyList<PresenceEntry>>([
                .. _rows
                    .Where(row =>
                        row.Key.Key == resourceKey
                        && row.Value.ExpiresAt > now
                        && (
                            visibleGroups.Contains(row.Value.Group)
                            || self is not null && row.Value.Subject == self
                        )
                    )
                    .Select(row => row.Value)
                    .GroupBy(row => row.Subject)
                    .SelectMany(person =>
                        person
                            .OrderByDescending(row => row.State)
                            .ThenBy(row => row.SessionId)
                            .ThenBy(row => row.ClientId, StringComparer.Ordinal)
                            .Take(PresenceKeys.EntriesPerSubject)
                    )
                    .OrderBy(
                        row => row.Subject.Authority,
                        StringComparer.Ordinal
                    )
                    .ThenBy(row => row.Subject.UserId)
                    .ThenBy(row => row.SessionId)
                    .ThenBy(row => row.ClientId, StringComparer.Ordinal)
                    .Take(limit),
            ]);
        }
    }

    public Task<IReadOnlyList<PresenceGroupKey>> RemoveSessionAsync(
        AuthenticationSubject subject,
        Guid? sessionId,
        Guid? keepSessionId,
        CancellationToken cancellationToken = default
    ) =>
        RemoveWhere(row =>
            row.Subject == subject
            && (
                sessionId is { } session
                    ? row.SessionId == session
                    : row.SessionId != keepSessionId
            )
        );

    public Task<IReadOnlyList<PresenceGroupKey>> SweepAsync(
        DateTimeOffset now,
        int maximumPairs,
        CancellationToken cancellationToken = default
    )
    {
        lock (_gate)
        {
            HashSet<PresenceGroupKey> pairs =
            [
                .. _rows
                    .Where(row => row.Value.ExpiresAt <= now)
                    .Select(row => new PresenceGroupKey(
                        row.Key.Key,
                        row.Value.Group
                    ))
                    .Distinct()
                    .Take(maximumPairs),
            ];
            return RemoveWhere(
                (key, row) =>
                    row.ExpiresAt <= now && pairs.Contains(new(key, row.Group))
            );
        }
    }

    private Task<IReadOnlyList<PresenceGroupKey>> RemoveWhere(
        Func<PresenceEntry, bool> match
    ) => RemoveWhere((_, row) => match(row));

    private Task<IReadOnlyList<PresenceGroupKey>> RemoveWhere(
        Func<string, PresenceEntry, bool> match
    )
    {
        lock (_gate)
        {
            var removed = _rows
                .Where(row => match(row.Key.Key, row.Value))
                .ToList();
            foreach (
                KeyValuePair<
                    (string, Guid, string),
                    PresenceEntry
                > row in removed
            )
            {
                _rows.Remove(row.Key);
            }
            return Task.FromResult<IReadOnlyList<PresenceGroupKey>>([
                .. removed
                    .Select(row => new PresenceGroupKey(
                        row.Key.Key,
                        row.Value.Group
                    ))
                    .Distinct(),
            ]);
        }
    }
}
