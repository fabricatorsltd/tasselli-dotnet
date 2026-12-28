using Tasselli.Kernel.Common;

namespace Tasselli.Application.Security.OpenIdConnect;

public enum OidcProviderProfile
{
    Google,
    Apple,
    Microsoft,
}

public enum OidcLoginPurpose
{
    Login,
    Link,
    Reauthenticate,
}

/// <summary>
/// Trusted product context, created after CSRF and current linking authorization.
/// ContextId identifies product-owned pending login/client/user state, not an
/// arbitrary user identifier supplied by an anonymous browser.
/// </summary>
public sealed record OidcLoginContext(
    string ContextId,
    OidcLoginPurpose Purpose,
    string ReturnPath
)
{
    public OidcReauthenticationContext? Reauthentication { get; init; }

    public override string ToString() => "[OIDC login context]";
}

public sealed record OidcLoginIntent(
    string Id,
    string ProviderId,
    string BrowserBindingHash,
    OidcLoginContext Context,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt
)
{
    public override string ToString() => "[OIDC login intent]";
}

/// <summary>Contains validated identity claims, never provider tokens or MFA assurance.</summary>
public sealed record OidcExternalIdentity(
    string ProviderId,
    string Issuer,
    string Subject,
    string? Email,
    bool EmailVerified,
    DateTimeOffset VerifiedAt,
    DateTimeOffset? ProviderAuthenticatedAt
)
{
    /// <summary>
    /// Optional signed name claim; display data, never account authority.
    /// Google and Microsoft send it only when the profile scope is requested.
    /// </summary>
    public string? DisplayName { get; init; }

    /// <summary>
    /// Optional signed HTTPS picture claim, sent by Google only with the profile
    /// scope. Never fetched by Tasselli; products
    /// own rendering, image proxying and any outbound destination restrictions.
    /// </summary>
    public Uri? PictureUrl { get; init; }

    /// <summary>Optional signed xms_edov claim, null when absent; meaningful only for a Microsoft issuer, never account authority.</summary>
    public bool? EmailDomainOwnerVerified { get; init; }

    /// <summary>Optional signed is_private_email claim, null when absent; meaningful only for an Apple issuer, never account authority.</summary>
    public bool? IsPrivateEmail { get; init; }

    /// <summary>
    /// Set only for a runtime provider login (TasselliExternalLogin): the stable
    /// account namespace, whose LinkProviderId is ProviderId. Null for a fixed
    /// provider. Key the link by ProviderId (or this namespace), Issuer and
    /// Subject.
    /// </summary>
    public ExternalAccountNamespace? ExternalAccount { get; init; }

    public override string ToString() => "[OIDC external identity]";
}

/// <summary>
/// An OIDC login whose external identity no account is linked to: a 403
/// carrying a single-use registration handle the product redeems with
/// TasselliOidcRegistration.RedeemAsync. Register it with
/// <c>ErrorPolymorphism.Register</c> (AddTasselliIdentity and
/// AddTasselliIdentityOidcLogin do).
/// </summary>
public sealed record AccountNotLinkedError : Error
{
    public const string DefaultCode = "Authentication.AccountNotLinked";

    /// <summary>Single-use registration handle, usable only from the client context that started the login; null when none was issued.</summary>
    public string? Registration { get; }

    /// <summary>When the registration handle expires; null when none was issued.</summary>
    public DateTimeOffset? RegistrationExpiresAt { get; }

    public AccountNotLinkedError(
        string? registration,
        DateTimeOffset? registrationExpiresAt
    )
        : base(
            DefaultCode,
            "The external account is not linked.",
            ErrorType.Forbidden
        )
    {
        Registration = registration;
        RegistrationExpiresAt = registrationExpiresAt;
    }

    public override string ToString() => "[account not linked error]";
}

public sealed record ValidatedOidcLogin(
    OidcLoginIntent Intent,
    OidcExternalIdentity Identity
)
{
    public override string ToString() => "[validated OIDC login]";
}

/// <summary>
/// Product-owned durable, bounded store. Consumption checks the provider, binding,
/// creation/expiry and unused state atomically across all runtime instances.
/// Rejecting a mismatch must not consume an unrelated intent. TryConsumeAsync is
/// called again with now 30 seconds later when it finds no intent, for a node whose
/// clock is ahead: do not count attempts or record now in it. Expired intents
/// require pruning; no process-local production fallback is supplied.
/// </summary>
public interface IOidcLoginIntentStore
{
    Task CreateAsync(
        OidcLoginIntent intent,
        CancellationToken cancellationToken
    );

    Task<OidcLoginIntent?> TryConsumeAsync(
        string intentId,
        string providerId,
        string browserBindingHash,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Rechecks current product intent/user/linking admission, then atomically records
/// the result with product audit/idempotency. Email equality grants no account
/// linking or membership. Issue a local handoff/MFA step, never trust amr/acr as
/// local MFA or return provider credentials. Failure requires a fresh login intent.
/// </summary>
public interface IOidcLoginCompletion
{
    Task CompleteAsync(
        ValidatedOidcLogin login,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Resolves server-owned runtime credentials. Apple supplies a short-lived signed
/// client-secret JWT; other confidential clients supply their configured secret.
/// Secrets must not be returned through DTOs, logs or login-state properties.
/// </summary>
public interface IOidcClientSecretSource
{
    Task<string> GetAsync(
        string providerId,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// The secret of oauthClientId, an OAuth client of providerId
    /// other than OidcProvider.ClientId (an Apple bundle id). The default
    /// throws NotSupportedException, so no source silently returns the web
    /// client's secret for another client.
    /// </summary>
    Task<string> GetAsync(
        string providerId,
        string oauthClientId,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "This OIDC client secret source has no secret per client id."
        );
}
