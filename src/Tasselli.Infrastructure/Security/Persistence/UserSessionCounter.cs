namespace Fabricators.Infrastructure.Security.Persistence;

/// <summary>
/// The per-user session counter, stamped into an access token and moved by
/// revocation. It lives here rather than beside <c>RefreshSessionRecord</c> in
/// the application package because nothing crosses
/// <c>IUserSessionStore</c> carrying it: the port speaks in <see cref="int"/>,
/// so the row is this adapter's storage shape and not an application concept.
///
/// The store is its sole owner, as the port requires. Anything else writing it
/// breaks the only property that makes revocation work inside an access token's
/// TTL, because the value stamped into a token stops matching the value
/// revocation moves.
///
/// Keyed on the product's user id in its canonical string form, which is what
/// lets the foundation own the row without knowing the product's user entity.
/// </summary>
public sealed class UserSessionCounter
{
    private UserSessionCounter()
    {
    }

    public UserSessionCounter(string userId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(userId);
        if (userId.Length > 128)
        {
            throw new ArgumentException("User id cannot exceed 128 characters.", nameof(userId));
        }

        UserId = userId;
    }

    public string UserId { get; private set; } = string.Empty;

    /// <summary>
    /// Moved only by the store, and only through a set-based increment inside
    /// the transaction that revoked the rows. There is deliberately no in-memory
    /// mutator: a read-modify-write through the change tracker would lose a
    /// concurrent bump.
    /// </summary>
    public int Version { get; private set; }
}
