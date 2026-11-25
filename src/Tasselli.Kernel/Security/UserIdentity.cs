namespace Tasselli.Kernel.Security;

/// <summary>
/// The authenticated human principal behind a request. Sibling of
/// <see cref="ApiKeyIdentity"/>: it carries only what an authorization decision
/// needs at request time, so profile data (display name, email, tenancy) stays
/// with the product that owns the user model.
/// </summary>
/// <param name="UserId">
/// The product's immutable user id, never <see cref="Guid.Empty"/>. Every
/// reference to a user goes through it; on the wire (the
/// <see cref="TasselliClaimTypes.UserId"/> claim) it is the lowercase "D" text;
/// a token validator reads it back with TasselliUserIds.TryParse.
/// </param>
/// <param name="Roles">
/// Opaque role names. Tasselli never interprets them; the value set is
/// the product's, exactly as scopes are for a machine consumer.
/// </param>
/// <param name="SessionVersion">
/// The stored session counter this principal was resolved with. It is bumped on
/// logout, role change or entitlement drop, so a token whose claim lags the
/// stored value is rejected inside the access-token TTL instead of staying good
/// until it expires.
/// </param>
public sealed record UserIdentity(
    Guid UserId,
    IReadOnlyList<string> Roles,
    int SessionVersion);
