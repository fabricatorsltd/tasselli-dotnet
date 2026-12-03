using System.Collections.Immutable;

namespace Tasselli.Application.Notifications;

/// <summary>
/// One HMAC-SHA256 key of the one-click unsubscribe tokens: Id 1 to 255 and
/// at least 32 random bytes kept in the secret store.
/// </summary>
public sealed record NotificationUnsubscribeKey(
    byte Id,
    ImmutableArray<byte> Secret
)
{
    public const int MinimumSecretBytes = 32;

    public override string ToString() => "[notification unsubscribe key]";
}

/// <summary>What one unsubscribe request did; the route answers every outcome the same way.</summary>
public enum NotificationUnsubscribeOutcome
{
    /// <summary>The mail setting or the digest switch was turned off.</summary>
    Applied = 0,

    /// <summary>The target was already off, or its type is gone, mandatory or no longer sends mail.</summary>
    Unchanged = 1,

    /// <summary>The token was issued before a later choice of the subject, which stays.</summary>
    Superseded = 2,

    /// <summary>A malformed, unsigned, expired or unknown token, or a purged target.</summary>
    Refused = 3,
}

/// <summary>
/// Applies one-click unsubscribe tokens (RFC 8058). A token names a store
/// index and a target row, never a subject, scope or type, and only ever
/// turns mail off: one type's mail in one scope, or the digest of one scope.
/// </summary>
public interface INotificationUnsubscriber
{
    /// <summary>Verifies the token and applies its target; never throws for a bad token.</summary>
    Task<NotificationUnsubscribeOutcome> UnsubscribeAsync(
        string token,
        CancellationToken cancellationToken = default
    );
}
