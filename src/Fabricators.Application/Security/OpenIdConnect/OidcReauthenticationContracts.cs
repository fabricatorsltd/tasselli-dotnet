using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Application.Security.OpenIdConnect;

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

/// <summary>Delivered only after code-flow, expected-identity and fresh auth_time validation.</summary>
public sealed record ValidatedOidcReauthentication(
    OidcLoginIntent Intent,
    OidcExternalIdentity Identity,
    OidcReauthenticationContext Binding,
    DateTimeOffset AuthenticatedAt
)
{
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
