using System.Collections.Immutable;
using System.Text.Json;

namespace Fabricators.Application.Security.StrongAuthentication;

[Flags]
public enum LoginMethods
{
    None = 0,
    Password = 1,
    Passkey = 2,
    ExternalProvider = 4,
    EmailLink = 8,
}

[Flags]
public enum ReauthenticationMethods
{
    None = 0,
    Password = 1,
    ExternalProvider = 2,
}

public enum TenantMfaMode
{
    Optional = 0,
    RequiredForRoles = 1,
    RequiredForEveryone = 2,
}

/// <summary>Product facts about a subject: roles (at most 100, each 1 to 128 characters) and an optional product restriction.</summary>
public sealed record AuthenticationPrincipalFacts(
    AuthenticationSubject Subject,
    ImmutableArray<string> Roles
)
{
    public SessionRestrictionPolicy? Restriction { get; init; }
}

/// <summary>Product facts about the subject in one tenant. MfaEnforceFrom null means the tenant rule is in force now.</summary>
public sealed record AuthenticationTenantFacts(
    string TenantId,
    ImmutableArray<string> Roles
)
{
    public TenantMfaMode Mfa { get; init; }
    public DateTimeOffset? MfaEnforceFrom { get; init; }
}

public sealed record AuthenticationFacts(AuthenticationPrincipalFacts Principal)
{
    /// <summary>At most 100 tenants, for the authentication state only; enforcement reads GetTenantAsync.</summary>
    public ImmutableArray<AuthenticationTenantFacts> Tenants { get; init; } =
    [];

    public bool TenantsTruncated { get; init; }

    /// <summary>16 KB or less, passed through to the authentication state.</summary>
    public JsonElement? Product { get; init; }
}

/// <summary>
/// Product-owned facts behind the Foundation identity policy. Foundation
/// evaluates the MFA rules; roles, tenants and permissions stay product data.
/// Null from any method denies.
/// </summary>
public interface IAuthenticationFactsSource
{
    /// <summary>Called on every session request: roles and restriction only, so keep it to one cheap read.</summary>
    Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    );

    /// <summary>Full facts for the authentication state.</summary>
    Task<AuthenticationFacts?> GetAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    );

    /// <summary>One tenant for enforcement, never derived from the possibly truncated list. Null denies.</summary>
    Task<AuthenticationTenantFacts?> GetTenantAsync(
        AuthenticationSubject subject,
        string applicationId,
        string tenantId,
        CancellationToken cancellationToken
    );
}
