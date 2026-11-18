namespace Fabricators.Application.Security.OpenIdConnect;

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
    /// <summary>Optional signed name claim; display data, never account authority.</summary>
    public string? DisplayName { get; init; }

    /// <summary>
    /// Optional signed HTTPS picture claim. Never fetched by Foundation; products
    /// own rendering, image proxying and any outbound destination restrictions.
    /// </summary>
    public Uri? PictureUrl { get; init; }

    /// <summary>Optional signed xms_edov claim, null when absent; meaningful only for a Microsoft issuer, never account authority.</summary>
    public bool? EmailDomainOwnerVerified { get; init; }

    /// <summary>Optional signed is_private_email claim, null when absent; meaningful only for an Apple issuer, never account authority.</summary>
    public bool? IsPrivateEmail { get; init; }

    public override string ToString() => "[OIDC external identity]";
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
/// Rejecting a mismatch must not consume an unrelated intent. Expired intents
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
}
