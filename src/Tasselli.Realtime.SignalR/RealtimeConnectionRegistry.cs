using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Realtime.SignalR;

/// <summary>
/// The Tasselli session connections of this process, by session and subject.
/// Apply aborts every connection a SessionEnd names and keeps a tombstone for
/// the gap between a handshake's authentication and its registration. A
/// distributed ISessionEndChannel calls Apply on every hub process.
/// </summary>
public sealed class RealtimeConnectionRegistry
{
    private static readonly Meter Telemetry = new("Tasselli.Realtime");

    private static readonly Counter<long> Applied =
        Telemetry.CreateCounter<long>(
            "tasselli.realtime.session_ends",
            description: "Session ends applied to this process's registry."
        );

    private static readonly Counter<long> Aborted =
        Telemetry.CreateCounter<long>(
            "tasselli.realtime.connections_aborted",
            description: "Hub connections aborted because their session or API key ended."
        );

    private static readonly Counter<long> TombstoneHits =
        Telemetry.CreateCounter<long>(
            "tasselli.realtime.tombstone_hits",
            description: "Registering connections refused or authenticated again because of a tombstone."
        );

    private static readonly Counter<long> TombstonesDropped =
        Telemetry.CreateCounter<long>(
            "tasselli.realtime.tombstones_dropped",
            description: "Tombstones dropped at the capacity; the next window authenticates every registering connection again."
        );

    private static readonly Counter<long> Refused =
        Telemetry.CreateCounter<long>(
            "tasselli.realtime.connections_refused",
            description: "Hub connections closed as they connected because their session or person had too many."
        );

    private readonly Lock _gate = new();
    private readonly Dictionary<string, RealtimeConnection> _connections = new(
        StringComparer.Ordinal
    );
    private readonly Dictionary<
        string,
        HashSet<RealtimeConnection>
    > _bySession = new(StringComparer.Ordinal);
    private readonly Dictionary<
        string,
        HashSet<RealtimeConnection>
    > _bySubject = new(StringComparer.Ordinal);
    private readonly Queue<Tombstone> _tombstones = new();
    private readonly Dictionary<string, List<Tombstone>> _sessionTombstones =
        new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<Tombstone>> _subjectTombstones =
        new(StringComparer.Ordinal);
    private readonly TimeProvider _clock;
    private readonly TimeSpan _lifetime;
    private readonly int _capacity;
    private readonly int _perSession;
    private readonly int _perPerson;
    private DateTimeOffset _overflowUntil = DateTimeOffset.MinValue;

    /// <summary>The registered connections.</summary>
    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _connections.Count;
            }
        }
    }

    /// <summary>Tombstones live for the hub handshake timeout (15 seconds by default) plus 15 seconds.</summary>
    public RealtimeConnectionRegistry(
        IOptions<TasselliRealtimeOptions> options,
        IOptions<HubOptions> hubs,
        TimeProvider clock
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(hubs);
        ArgumentNullException.ThrowIfNull(clock);
        if (!options.Value.IsValid())
        {
            throw new OptionsValidationException(
                nameof(TasselliRealtimeOptions),
                typeof(TasselliRealtimeOptions),
                ["Invalid realtime configuration."]
            );
        }
        _clock = clock;
        _capacity = options.Value.TombstoneCapacity;
        _perSession = options.Value.MaximumConnectionsPerSession;
        _perPerson = options.Value.MaximumConnectionsPerPerson;
        _lifetime =
            (hubs.Value.HandshakeTimeout ?? TimeSpan.FromSeconds(15))
            + TimeSpan.FromSeconds(15);
    }

    /// <summary>
    /// Aborts every registered connection of end.SessionId (of end.Subject
    /// only), or every connection of end.Subject except end.KeepSessionId, and
    /// records a tombstone for connections still registering.
    /// </summary>
    public void Apply(SessionEnd end)
    {
        ArgumentNullException.ThrowIfNull(end);
        ArgumentNullException.ThrowIfNull(end.Subject);
        using Activity? activity = RealtimeActivities.Source.StartActivity(
            RealtimeActivities.SessionEnd
        );
        activity?.SetTag(
            "tasselli.realtime.raised",
            end.Reason == SessionEndReasons.Raised
        );
        string subject = SessionSubjectKeys.Of(end.Subject);
        string? session = end.SessionId?.ToString("N");
        string? keep = end.KeepSessionId?.ToString("N");
        List<RealtimeConnection> matched = [];
        lock (_gate)
        {
            DateTimeOffset now = _clock.GetUtcNow();
            Purge(now);
            Add(
                new(
                    subject,
                    session,
                    keep,
                    end.Reason == SessionEndReasons.Raised,
                    now + _lifetime
                ),
                now
            );
            if (session is not null)
            {
                if (
                    _bySession.TryGetValue(
                        session,
                        out HashSet<RealtimeConnection>? connections
                    )
                )
                {
                    matched.AddRange(
                        connections.Where(value => value.SubjectKey == subject)
                    );
                }
            }
            else if (
                _bySubject.TryGetValue(
                    subject,
                    out HashSet<RealtimeConnection>? connections
                )
            )
            {
                matched.AddRange(
                    connections.Where(value => value.SessionKey != keep)
                );
            }
        }
        Applied.Add(1);
        activity?.SetTag("tasselli.realtime.aborted", matched.Count);
        foreach (RealtimeConnection connection in matched)
        {
            Abort(connection);
        }
    }

    internal RegistrationOutcome Register(RealtimeConnection connection)
    {
        RegistrationOutcome outcome;
        lock (_gate)
        {
            DateTimeOffset now = _clock.GetUtcNow();
            Purge(now);
            RemoveLocked(connection.ConnectionId);
            bool full = FullLocked(connection);
            if (!full)
            {
                _connections[connection.ConnectionId] = connection;
                Index(_bySession, connection.SessionKey).Add(connection);
                foreach (string key in connection.AccountKeys)
                {
                    Index(_bySubject, key).Add(connection);
                }
            }
            // A session tombstone never compares instants: the end was taken
            // before its commit, and the handshake may have read the row
            // before that commit too.
            List<Tombstone>? sessions = _sessionTombstones.GetValueOrDefault(
                connection.SessionKey
            );
            // An impersonation also meets the ends of its staff account.
            Tombstone[] subjects =
            [
                .. connection.AccountKeys.SelectMany(key =>
                    _subjectTombstones.GetValueOrDefault(key) ?? []
                ),
            ];
            outcome =
                sessions?.Any(value =>
                    value.SubjectKey == connection.SubjectKey && !value.Recheck
                ) == true
                    ? RegistrationOutcome.Revoked
                : full ? RegistrationOutcome.LimitReached
                : subjects.Any(value =>
                    value.KeepSessionKey != connection.SessionKey
                )
                || now < _overflowUntil
                    ? RegistrationOutcome.Recheck
                // Only a raise: the session lives on, so a failed check is
                // not a revocation the client should stop on.
                : sessions?.Any(value =>
                    value.SubjectKey == connection.SubjectKey
                ) == true
                    ? RegistrationOutcome.RecheckRaised
                : RegistrationOutcome.Admitted;
        }
        if (outcome == RegistrationOutcome.LimitReached)
        {
            Refused.Add(1);
        }
        else if (outcome != RegistrationOutcome.Admitted)
        {
            TombstoneHits.Add(1);
        }
        return outcome;
    }

    internal void Remove(RealtimeConnection connection)
    {
        lock (_gate)
        {
            if (
                _connections.TryGetValue(
                    connection.ConnectionId,
                    out RealtimeConnection? current
                ) && ReferenceEquals(current, connection)
            )
            {
                RemoveLocked(connection.ConnectionId);
            }
        }
    }

    internal void Remove(string connectionId)
    {
        lock (_gate)
        {
            RemoveLocked(connectionId);
        }
    }

    internal bool Contains(RealtimeConnection connection)
    {
        lock (_gate)
        {
            return _connections.TryGetValue(
                    connection.ConnectionId,
                    out RealtimeConnection? current
                ) && ReferenceEquals(current, connection);
        }
    }

    internal RealtimeConnection[] Snapshot()
    {
        lock (_gate)
        {
            return [.. _connections.Values];
        }
    }

    internal static void Abort(RealtimeConnection connection)
    {
        connection.Abort();
        Aborted.Add(1);
    }

    internal static void Abort(RealtimeCredentialConnection connection)
    {
        connection.Abort();
        Aborted.Add(1);
    }

    private static HashSet<RealtimeConnection> Index(
        Dictionary<string, HashSet<RealtimeConnection>> index,
        string key
    )
    {
        if (!index.TryGetValue(key, out HashSet<RealtimeConnection>? set))
        {
            set = [];
            index[key] = set;
        }
        return set;
    }

    private static void Unindex(
        Dictionary<string, HashSet<RealtimeConnection>> index,
        string key,
        RealtimeConnection connection
    )
    {
        if (
            index.TryGetValue(key, out HashSet<RealtimeConnection>? set)
            && set.Remove(connection)
            && set.Count == 0
        )
        {
            index.Remove(key);
        }
    }

    private static void Forget(
        Dictionary<string, List<Tombstone>> index,
        string? key,
        Tombstone tombstone
    )
    {
        if (
            key is not null
            && index.TryGetValue(key, out List<Tombstone>? list)
            && list.Remove(tombstone)
            && list.Count == 0
        )
        {
            index.Remove(key);
        }
    }

    // The open connections only: a place is free again when its connection
    // closes, or when the hub finds it lost. The connections of a staff
    // member who impersonates a person are indexed under both and count for
    // the staff member.
    private bool FullLocked(RealtimeConnection connection)
    {
        string person = connection.PersonKey;
        return _bySession.TryGetValue(
                connection.SessionKey,
                out HashSet<RealtimeConnection>? session
            )
                && session.Count >= _perSession
            || _bySubject.TryGetValue(
                person,
                out HashSet<RealtimeConnection>? open
            )
                && open.Count >= _perPerson
                && open.Count(value => value.PersonKey == person) >= _perPerson;
    }

    private void RemoveLocked(string connectionId)
    {
        if (_connections.Remove(connectionId, out RealtimeConnection? removed))
        {
            Unindex(_bySession, removed.SessionKey, removed);
            foreach (string key in removed.AccountKeys)
            {
                Unindex(_bySubject, key, removed);
            }
        }
    }

    private void Add(Tombstone tombstone, DateTimeOffset now)
    {
        if (_tombstones.Count >= _capacity)
        {
            Drop(_tombstones.Dequeue());
            TombstonesDropped.Add(1);
            _overflowUntil = now + _lifetime;
        }
        _tombstones.Enqueue(tombstone);
        if (tombstone.SessionKey is { } session)
        {
            if (
                !_sessionTombstones.TryGetValue(
                    session,
                    out List<Tombstone>? list
                )
            )
            {
                list = [];
                _sessionTombstones[session] = list;
            }
            list.Add(tombstone);
        }
        else
        {
            if (
                !_subjectTombstones.TryGetValue(
                    tombstone.SubjectKey,
                    out List<Tombstone>? list
                )
            )
            {
                list = [];
                _subjectTombstones[tombstone.SubjectKey] = list;
            }
            list.Add(tombstone);
        }
    }

    // Every tombstone has the same lifetime, so the queue is in expiry order.
    private void Purge(DateTimeOffset now)
    {
        while (
            _tombstones.TryPeek(out Tombstone? oldest)
            && oldest.ExpiresAt <= now
        )
        {
            Drop(_tombstones.Dequeue());
        }
    }

    private void Drop(Tombstone tombstone)
    {
        Forget(_sessionTombstones, tombstone.SessionKey, tombstone);
        if (tombstone.SessionKey is null)
        {
            Forget(_subjectTombstones, tombstone.SubjectKey, tombstone);
        }
    }

    // Recheck: the session lives on (an enrollment raise) and only the
    // credentials issued before the end stopped working.
    private sealed record Tombstone(
        string SubjectKey,
        string? SessionKey,
        string? KeepSessionKey,
        bool Recheck,
        DateTimeOffset ExpiresAt
    );
}

internal enum RegistrationOutcome
{
    Admitted,
    Revoked,
    Recheck,
    RecheckRaised,
    LimitReached,
}
