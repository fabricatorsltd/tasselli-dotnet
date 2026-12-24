using System.Text.Json;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Application.Security.StrongAuthentication;

/// <summary>A new session and how its login was made, for IPostLoginHook.</summary>
public sealed record PostLoginContext(SessionState Session, LoginMethods Method)
{
    /// <summary>True when a second factor completed this login.</summary>
    public bool SecondFactor { get; init; }

    /// <summary>ExternalProvider logins: the identity the provider proved.</summary>
    public OidcExternalIdentity? ExternalIdentity { get; init; }

    /// <summary>EmailLink logins: the login typed to request the link. It proves no address.</summary>
    public string? EmailLinkLogin { get; init; }

    /// <summary>
    /// Client input from the login request. Untrusted: verify anything in it
    /// (an invite code against the subject's verified email) before acting on it.
    /// </summary>
    public JsonElement? ProductContext { get; init; }

    /// <summary>Impersonation start: the staff subject.</summary>
    public AuthenticationSubject? Actor { get; init; }

    public override string ToString() => "[post-login context]";
}

/// <summary>
/// Runs after every new session (all methods), never on a replayed request.
/// Best effort and at most once per session: an exception is counted and does
/// not fail the login. At most once holds only with a session store that sets
/// SessionGrant.Replayed when it answers a retried login from its receipt (the
/// EF store does); with a store that does not set SessionGrant.Replayed the hook runs again on a
/// replay. Make it idempotent by Session.Id; put durable work in an outbox
/// write.
/// </summary>
public interface IPostLoginHook
{
    Task OnLoginAsync(
        PostLoginContext context,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Scoped carrier of how the current login was made. Tasselli flows fill it;
/// a host that calls LoginWithInformationAsync itself may fill it first. Values
/// apply to the next session start in this scope only.
/// </summary>
public sealed class LoginFlowScope
{
    public LoginMethods Method { get; private set; }

    public bool SecondFactor { get; private set; }

    public OidcExternalIdentity? ExternalIdentity { get; private set; }

    public string? EmailLinkLogin { get; private set; }

    public JsonElement? ProductContext { get; private set; }

    public void Set(
        LoginMethods method,
        bool secondFactor = false,
        OidcExternalIdentity? externalIdentity = null,
        string? emailLinkLogin = null,
        JsonElement? productContext = null
    )
    {
        Method = method;
        SecondFactor = secondFactor;
        ExternalIdentity = externalIdentity;
        EmailLinkLogin = emailLinkLogin;
        ProductContext = productContext;
    }

    internal void Clear() => Set(LoginMethods.None);
}

/// <summary>What a SecurityEvent reports. Logins are not events (that is IPostLoginHook).</summary>
public enum SecurityEventKind
{
    PasswordSet,
    PasswordReset,
    PasswordChanged,
    PasswordImportedReplace,

    /// <summary>Staff issue only, never self-service requests.</summary>
    PasswordResetIssued,

    FactorEnrolled,
    FactorRemoved,
    RecoveryCodesRegenerated,
    FactorsReset,
    LoginProviderUnlinked,
    ImpersonationStarted,

    /// <summary>
    /// The impersonation session's own logout or revoke, a refresh or
    /// authentication that ends it (staff deactivated, authorizer refusal),
    /// and each impersonation a store cascade ended (staff revoke-all or
    /// revoke-others, staff password writes, a subject invalidation, the
    /// target revoking it) when the store reports it. Subject is the target,
    /// Actor the staff subject.
    /// </summary>
    ImpersonationEnded,

    /// <summary>A factor enrollment raised its Primary session to MultiFactor. Method is the enrolled factor.</summary>
    SessionAssuranceRaised,
}

/// <summary>A security-relevant write that committed. Carries no token, password or code.</summary>
public sealed record SecurityEvent(
    SecurityEventKind Kind,
    AuthenticationSubject Subject,
    DateTimeOffset OccurredAt
)
{
    public string? ActorKey { get; init; }

    public AuthenticationSubject? Actor { get; init; }

    /// <summary>Factor events.</summary>
    public StrongAuthenticationMethods Method { get; init; }

    /// <summary>Factor events: the change was made by a Recovery-assurance actor under a Recovery requirement, from MfaPolicy.AllowRecoveryFactorReplacement or a host authority that answers Recovery.</summary>
    public bool RecoveryReplacement { get; init; }

    /// <summary>LoginProviderUnlinked: the id of the provider the subject unlinked, as the link store keys it. Lets a product that keeps its own provider tokens revoke from an observer.</summary>
    public string? ProviderId { get; init; }
}

/// <summary>
/// After the write committed, in the request, awaited; at most once.
/// Exceptions are counted and swallowed. The authentication_audit row written
/// in the same transaction is the durable record.
/// </summary>
public interface ISecurityEventObserver
{
    Task OnEventAsync(
        SecurityEvent securityEvent,
        CancellationToken cancellationToken
    );
}
