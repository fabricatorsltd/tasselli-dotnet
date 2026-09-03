namespace Fabricators.Kernel.Security;

/// <summary>
/// The authenticated human principal behind a request. Sibling of
/// <see cref="ApiKeyIdentity"/>: it carries only what an authorization decision
/// needs at request time, so profile data (display name, email, tenancy) stays
/// with the product that owns the user model.
/// </summary>
/// <param name="UserId">
/// The product's user key in its canonical string form. A string keeps the
/// primitive free of the product's key type: one product keys users by int,
/// another by Guid, and neither choice should reach this package.
/// </param>
/// <param name="Roles">
/// Opaque role names. The foundation never interprets them; the value set is
/// the product's, exactly as scopes are for a machine consumer.
/// </param>
/// <param name="SessionVersion">
/// The stored session counter this principal was resolved with. It is bumped on
/// logout, role change or entitlement drop, so a token whose claim lags the
/// stored value is rejected inside the access-token TTL instead of staying good
/// until it expires.
/// </param>
public sealed record UserIdentity(
    string UserId,
    IReadOnlyList<string> Roles,
    int SessionVersion);
