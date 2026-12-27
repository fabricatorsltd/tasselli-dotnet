using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Presence;

/// <summary>A resource key and a presence group whose rows a delete removed.</summary>
public sealed record PresenceGroupKey(string ResourceKey, string Group)
{
    public override string ToString() => "[presence group key]";
}

/// <summary>What an update did: nothing, a refresh with the same state, or a state change.</summary>
public enum PresenceUpdateResult
{
    None = 0,
    Refreshed = 1,
    Changed = 2,
}

/// <summary>What a join did: inserted the entry, found it inserted by a concurrent beat, or refused it at the cap.</summary>
public enum PresenceJoinResult
{
    Joined = 0,
    Coalesced = 1,
    LimitReached = 2,
}

/// <summary>
/// The shared store of presence entries. A live entry has ExpiresAt after
/// now; every read and conditional write compares with the now it is given.
/// A host may supply its own shared store; the EF store and the memory store
/// ship with Tasselli.
/// </summary>
public interface IPresenceStore
{
    /// <summary>
    /// Refresh or change: on the live entry of the client, in the group and
    /// seen at or before seenAtOrBefore, set state, seen and expiry. Refreshed
    /// when the state was the same, Changed when it differed, None when no row
    /// matched.
    /// </summary>
    Task<PresenceUpdateResult> UpdateAsync(
        string resourceKey,
        Guid sessionId,
        string clientId,
        string group,
        PresenceState state,
        DateTimeOffset now,
        DateTimeOffset expiresAt,
        DateTimeOffset seenAtOrBefore,
        CancellationToken cancellationToken = default
    );

    /// <summary>The live entries of the subject on the resource, in every session and client.</summary>
    Task<IReadOnlyList<PresenceEntry>> ReadSubjectAsync(
        string resourceKey,
        AuthenticationSubject subject,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>Sets the group on every live entry of the subject on the resource in one statement; returns the rows changed.</summary>
    Task<int> RegroupAsync(
        string resourceKey,
        AuthenticationSubject subject,
        string group,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Inserts the entry unless the session holds maximumEntries live entries
    /// (LimitReached), replacing an expired row of the same client. When a
    /// concurrent beat of the same client inserted first, answers Coalesced.
    /// </summary>
    Task<PresenceJoinResult> JoinAsync(
        string resourceKey,
        PresenceEntry entry,
        int maximumEntries,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>Deletes the entry of the client in the session; returns the removed row's group, or null when none was removed.</summary>
    Task<string?> RemoveAsync(
        string resourceKey,
        Guid sessionId,
        string clientId,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// At most limit live entries of the resource whose group is visible, or
    /// whose subject is self when self is not null, ordered by authority, user
    /// id, session id and client id. Of one subject at most two entries,
    /// Editing first, so nobody fills the limit alone.
    /// </summary>
    Task<IReadOnlyList<PresenceEntry>> ReadAsync(
        string resourceKey,
        IReadOnlySet<string> visibleGroups,
        AuthenticationSubject? self,
        DateTimeOffset now,
        int limit,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Deletes the entries of one session of the subject or, without a session
    /// id, every entry of the subject except those of keepSessionId; returns
    /// the pairs whose deletes removed rows.
    /// </summary>
    Task<IReadOnlyList<PresenceGroupKey>> RemoveSessionAsync(
        AuthenticationSubject subject,
        Guid? sessionId,
        Guid? keepSessionId,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Deletes expired entries of up to maximumPairs (resource key, group)
    /// pairs; returns the pairs whose deletes removed rows.
    /// </summary>
    Task<IReadOnlyList<PresenceGroupKey>> SweepAsync(
        DateTimeOffset now,
        int maximumPairs,
        CancellationToken cancellationToken = default
    );
}
