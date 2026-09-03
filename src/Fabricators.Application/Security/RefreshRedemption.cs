namespace Fabricators.Application.Security;

/// <summary>
/// What happened when a presented refresh token was redeemed. Unknown, expired
/// and revoked tokens collapse into <see cref="Rejected"/> on purpose: the
/// response to all three is identical, and separating them would tell whoever
/// presented a guessed token whether it ever existed.
/// </summary>
public enum RefreshRedemptionOutcome
{
    /// <summary>Zero by design, so an unset value denies rather than admits.</summary>
    Rejected = 0,

    /// <summary>The row was already consumed. The caller revokes the family.</summary>
    Replayed = 1,

    /// <summary>The row was live and is now consumed. The caller may persist and return a successor.</summary>
    Rotated = 2,
}

/// <summary>
/// The result of one redemption. <see cref="Session"/> is carried only for
/// <see cref="RefreshRedemptionOutcome.Rotated"/> and
/// <see cref="RefreshRedemptionOutcome.Replayed"/>, where the caller needs the
/// user and the family to continue. A rejection carries nothing back, so a
/// caller cannot leak from it what it does not need to know.
///
/// It must be a detached snapshot. <see cref="RefreshSessionRecord.Revoke"/> and
/// <see cref="RefreshSessionRecord.TryMarkUsed"/> are public, so handing back
/// live store state would let a caller change what is persisted without going
/// through the port, and an adapter returning a tracked entity would behave
/// differently from one returning a projection while passing identical tests.
///
/// Bind its members by name rather than by positional deconstruction. Members
/// may be added: a grace window for a rotation whose successor never persisted
/// would carry that successor here.
/// </summary>
public sealed record RefreshRedemption(RefreshRedemptionOutcome Outcome, RefreshSessionRecord? Session);
