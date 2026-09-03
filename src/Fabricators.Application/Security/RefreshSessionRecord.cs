using System.Text.Json.Serialization;

namespace Fabricators.Application.Security;

/// <summary>
/// One row of a rotating refresh-token family. Only a digest of the token is
/// stored, so the database never holds a value that could be presented as a
/// credential. That the token itself is opaque and high-entropy is
/// <see cref="IRefreshTokenGenerator"/>'s guarantee and not this type's: a
/// digest cannot report what was hashed.
///
/// Rotation consumes the row. A row that is present and already used is the
/// replay signal, which is why consumed rows have to outlive their use.
/// </summary>
public sealed class RefreshSessionRecord
{
    private RefreshSessionRecord()
    {
    }

    public RefreshSessionRecord(
        string id,
        string userId,
        string tokenHash,
        Guid family,
        DateTimeOffset createdUtc,
        DateTimeOffset expiresUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        ArgumentException.ThrowIfNullOrWhiteSpace(userId);
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenHash);
        if (id.Length > 32)
        {
            // 32 is a Guid in "N" form, which is what the issuing side
            // generates; ApiKeyManager caps its key ids the same way.
            throw new ArgumentException("Session id cannot exceed 32 characters.", nameof(id));
        }

        if (userId.Length > 128)
        {
            throw new ArgumentException("User id cannot exceed 128 characters.", nameof(userId));
        }

        // Same digest shape as ApiKeyRecord. This constrains the stored value,
        // not the token behind it: SHA-256 of a JWT is a valid digest too, so
        // opacity cannot be enforced here and is IRefreshTokenGenerator's job.
        if (tokenHash.Length != 64
            || tokenHash.Any(static value => value is not (>= '0' and <= '9') and not (>= 'a' and <= 'f')))
        {
            throw new ArgumentException("Token hash must be a lowercase SHA-256 hex digest.", nameof(tokenHash));
        }

        if (family == Guid.Empty)
        {
            throw new ArgumentException("A session must belong to a family.", nameof(family));
        }

        if (expiresUtc <= createdUtc)
        {
            throw new ArgumentOutOfRangeException(nameof(expiresUtc), "Expiry must be after creation.");
        }

        Id = id;
        UserId = userId;
        TokenHash = tokenHash;
        Family = family;
        CreatedUtc = createdUtc;
        ExpiresUtc = expiresUtc;
    }

    public string Id { get; private set; } = string.Empty;

    public string UserId { get; private set; } = string.Empty;

    [JsonIgnore]
    public string TokenHash { get; private set; } = string.Empty;

    /// <summary>Shared by every rotation descending from one login.</summary>
    public Guid Family { get; private set; }

    public DateTimeOffset CreatedUtc { get; private set; }

    public DateTimeOffset ExpiresUtc { get; private set; }

    /// <summary>
    /// Set by the rotation that consumed this row. Non-null means a further
    /// redemption of the same token is a replay, which is a different outcome
    /// from a merely revoked or expired row.
    /// </summary>
    public DateTimeOffset? UsedUtc { get; private set; }

    public DateTimeOffset? RevokedUtc { get; private set; }

    /// <summary>
    /// Whether the row can still be consumed at <paramref name="nowUtc"/>. A
    /// clock reading earlier than the row's own creation makes it unredeemable,
    /// which under replica skew is the fail-closed answer and, more to the
    /// point, the same answer a set-based adapter gives.
    /// </summary>
    public bool IsRedeemable(DateTimeOffset nowUtc) =>
        UsedUtc is null
        && RevokedUtc is null
        && nowUtc >= CreatedUtc
        && ExpiresUtc > nowUtc;

    /// <summary>
    /// Consumes the row as part of a rotation. Returns false when the row was
    /// already used, revoked or expired, or when the clock presenting it trails
    /// its creation. All four are expected outcomes rather than programming
    /// errors, so none of them throws: a millisecond of skew must not turn a
    /// refresh into a server error on one replica and a rotation on another.
    /// The caller separates a replay from the rest by reading
    /// <see cref="UsedUtc"/>.
    /// </summary>
    public bool TryMarkUsed(DateTimeOffset usedUtc)
    {
        if (!IsRedeemable(usedUtc))
        {
            return false;
        }

        UsedUtc = usedUtc;
        return true;
    }

    /// <summary>
    /// Revokes the row. A stamp earlier than creation is raised to the creation
    /// instant rather than rejected: one revocation stamp fans across rows
    /// created at different instants, and a revocation that throws on a clock
    /// artifact fails open, which is the one way a revocation may not fail.
    /// </summary>
    public void Revoke(DateTimeOffset revokedUtc)
    {
        RevokedUtc = revokedUtc < CreatedUtc ? CreatedUtc : revokedUtc;
    }
}
