namespace Fabricators.Application.Security;

/// <summary>
/// The refresh-token family store and the session counter it guards.
///
/// Both sit on one port because the revocation response is a single invariant:
/// killing a family without moving the counter leaves the access token issued
/// from it valid for the rest of its TTL, and this package ships no unit-of-work
/// abstraction that could make that atomic across two ports. That has a
/// consequence an adapter must accept rather than discover: the counter and the
/// session rows have to be reachable from one transaction, so keeping the
/// counter on the product's own user row puts that row in the same database as
/// the sessions. The store is also the counter's sole owner. If anything else
/// writes it, the value stamped into a token stops matching the value
/// revocation moves.
///
/// Three requirements no signature here can express:
///
/// - A token hash is globally unique. <see cref="TryRedeemAsync"/> resolves a
///   row by hash alone, so without a unique index an adapter can pick an
///   arbitrary row and revoke the wrong family.
/// - Consumed rows are retained until they expire. Replay detection is the
///   difference between a row that is absent and one that is present and used,
///   so an adapter that deletes on rotation turns every replay into a plain
///   rejection and silently disables family revocation. Pruning is a
///   maintenance concern outside this port and must not run inside that window.
/// - A revocation stamp fans across rows created at different instants, so it
///   must be the current instant. A row created later than the stamp, which
///   replica skew makes possible, is revoked at its own creation instant rather
///   than refused: see <see cref="RefreshSessionRecord.Revoke"/>. A revocation
///   may fail on nothing, least of all a clock.
///
/// Checking a presented token's session-version claim on the request path is
/// deliberately absent. That path must not reach a database per request, so it
/// needs a resolver in the kernel beside <c>IApiKeyResolver</c> and the snapshot
/// machinery that implies. Deferred, not overlooked.
/// </summary>
public interface IUserSessionStore
{
    /// <summary>
    /// Inserts a session row and reports whether it went in. Gated on two
    /// conditions, both evaluated with the insert in one transaction: the user's
    /// stored session version still equals
    /// <paramref name="expectedSessionVersion"/>, and the row's family carries
    /// no revoked row.
    ///
    /// The version gate is what makes a login lose a race it would otherwise
    /// win. The family gate cannot see that case: a login that read the counter
    /// before a "sign out everywhere" inserts a brand-new family, which by
    /// definition holds no revoked row, and a refresh token carries no version,
    /// so it rotates cleanly and re-establishes from the next refresh on exactly
    /// the session the revocation existed to end. Carrying the version the
    /// caller read forces that read to happen first and makes a stale value
    /// fatal.
    ///
    /// The family gate covers what the version gate cannot: a successor landing
    /// in a family whose revocation did not move the counter, because the
    /// counter had already moved.
    ///
    /// False means a concurrent revocation won. The caller must fail the
    /// operation; returning a token it could not persist hands out a credential
    /// no rotation will recognise.
    /// </summary>
    Task<bool> TryAddAsync(
        RefreshSessionRecord session,
        int expectedSessionVersion,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Resolves a presented token and consumes it in one step.
    ///
    /// One call rather than a lookup followed by a compare-and-set, because the
    /// decision is a state machine that every caller would otherwise re-derive
    /// from UsedUtc, RevokedUtc and ExpiresUtc. A caller that omits the revoked
    /// check rotates a dead row; a caller that treats every used row as a fresh
    /// replay lets one spent token drive the counter without limit. Those are
    /// the same defect, so the taxonomy belongs on the port and not in prose
    /// each consumer reads differently.
    ///
    /// The transition to consumed must be a compare-and-set over the whole
    /// redeemable condition and not over the used flag alone, so that a row
    /// revoked between resolution and update is never rotated.
    ///
    /// Rotation and the successor insert remain two calls, so a failure between
    /// them leaves a consumed row with no successor: the client retries with the
    /// token it still holds, is answered Replayed, and a transient fault is
    /// treated as theft. Merging them into one transaction would narrow that
    /// window without closing it, since a failure between commit and response
    /// produces the same retry. The remedy is a grace window in which the
    /// immediately preceding token re-rotates to the same successor; that is
    /// product policy and needs state this port does not model, so it is
    /// deferred rather than foreclosed. Adding a
    /// <see cref="RefreshRedemptionOutcome"/> member and an init-only property
    /// on <see cref="RefreshRedemption"/> both land in a MINOR bump without
    /// breaking an implementer. Until then a consumer answers a failed refresh
    /// by re-authenticating, and must not retry the presented token.
    /// </summary>
    Task<RefreshRedemption> TryRedeemAsync(
        string tokenHash,
        DateTimeOffset nowUtc,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Reads the user's current session version, the value an issuer stamps into
    /// an access token. A user with no recorded revocation is version 0.
    ///
    /// Read it before <see cref="TryAddAsync"/>, which takes the value read: a
    /// revocation landing between the two then fails the insert instead of
    /// persisting a session it was meant to prevent. The ordering is no longer a
    /// convention a caller can quietly get wrong, because the value has to be
    /// carried into the call.
    /// </summary>
    Task<int> GetSessionVersionAsync(string userId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Kills one family after a replay and returns the user's session version.
    /// This is the only revocation a token-driven path may reach.
    ///
    /// Idempotent by requirement: the counter moves if and only if at least one
    /// row transitions from unrevoked to revoked. That is one conditional
    /// UPDATE plus a bump on a non-zero affected count, never a liveness query
    /// followed by a write, which would reintroduce the race it is meant to
    /// close. A used row reads as a replay forever, so an unconditional bump
    /// would let a single spent token be replayed over and over to drive the
    /// counter up and lock the user out of every token they hold, without the
    /// attacker ever holding a valid credential.
    /// </summary>
    Task<int> RevokeFamilyAsync(
        string userId,
        Guid family,
        DateTimeOffset revokedUtc,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Kills every family the user holds and returns the new session version:
    /// the logout, role-change and entitlement-drop path, where no single family
    /// is named.
    ///
    /// Moves the counter unconditionally, unlike <see cref="RevokeFamilyAsync"/>,
    /// and must never be reached from a token-driven path. That is a requirement
    /// on the caller and not a property of this method. Wiring a replay to it,
    /// on the reasoning that a replay means the account is compromised, looks
    /// like the stricter choice and reinstates the unbounded lockout oracle
    /// verbatim, because one spent token then moves the counter on every
    /// presentation. Replays go to <see cref="RevokeFamilyAsync"/>.
    ///
    /// The unconditional bump is safe here precisely because the trigger is a
    /// deliberate owner or operator action, and it is necessary because a role
    /// change that finds no live session must still invalidate the access tokens
    /// already in flight.
    /// </summary>
    Task<int> RevokeAllAsync(
        string userId,
        DateTimeOffset revokedUtc,
        CancellationToken cancellationToken = default);
}
