using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Application.Security.OpenIdConnect;

/// <summary>Server-only binding resolved from an admitted session and an existing provider link.</summary>
public sealed record OidcReauthenticationContext(
    AuthenticationSubject Subject,
    Guid SessionId,
    string SessionBindingHash,
    string Issuer,
    string ExternalSubject,
    string ActionBinding,
    TimeSpan MaximumAuthenticationAge
)
{
    public override string ToString() => "[OIDC reauthentication context]";
}

/// <summary>What a provider reauthentication proves about the provider's auth_time. Since 0.33.2.</summary>
public enum OidcReauthenticationFreshness
{
    /// <summary>The provider authenticated the user after the reauthentication began: a fresh login.</summary>
    FreshLogin,

    /// <summary>
    /// The provider's session authenticated the user within the provider's
    /// ReauthenticationMaximumSessionAge, possibly before the reauthentication
    /// began. Weaker than FreshLogin: for providers that cannot force a fresh
    /// login.
    /// </summary>
    RecentSession,
}

/// <summary>Delivered only after code-flow, expected-identity and fresh auth_time validation.</summary>
public sealed record ValidatedOidcReauthentication(
    OidcLoginIntent Intent,
    OidcExternalIdentity Identity,
    OidcReauthenticationContext Binding,
    DateTimeOffset AuthenticatedAt
)
{
    /// <summary>The rule the provider's auth_time passed; FreshLogin unless the provider opted in to RecentSession. Since 0.33.2.</summary>
    public OidcReauthenticationFreshness Freshness { get; init; }

    public override string ToString() => "[validated OIDC reauthentication]";
}

public interface IOidcReauthenticationAuthority
{
    /// <summary>
    /// Recheck current session/binding/epochs, enabled user, existing provider link
    /// and action admission. Called before redirect and again at callback.
    /// </summary>
    Task AuthorizeAsync(
        OidcReauthenticationContext context,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Atomically revalidate admission and persist one-use product completion/audit.
    /// Do not create/link an account, replace the session, or assume provider MFA.
    /// The validated record is server-only; never accept it from client JSON.
    /// </summary>
    Task CompleteAsync(
        ValidatedOidcReauthentication verification,
        CancellationToken cancellationToken
    );
}
