using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// Login through Tasselli for runtime external providers (any OIDC or OAuth
/// driver registered with AddTasselliExternalProviders), the twin of
/// TasselliOidcLogin. The product's begin route makes the context with
/// TasselliOidcLogin.CreateContext and passes it to
/// ExternalLoginBridge.BeginAsync; the callback, /auth/external/callback or the
/// provider's own one, stores the same login continuation, and POST
/// /login/browser/oidc/complete issues the session or the second-factor
/// prompt. The account is resolved through ILoginProviderLinks by the
/// provider's stable namespace, issuer and subject, never by email.
/// </summary>
public static class TasselliExternalLogin
{
    /// <summary>
    /// Call from a product IExternalLoginCompletion.AuthorizeAsync for Login
    /// contexts it does not handle itself. A context not made by
    /// TasselliOidcLogin.CreateContext throws Authentication.ExternalRejected;
    /// no provider identity exists yet, so nothing is audited.
    /// </summary>
    public static void AuthorizeLogin(OidcLoginContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!TasselliOidcLogin.IsLoginContext(context, out _))
        {
            throw TasselliOidcLogin.Rejected();
        }
    }

    /// <summary>
    /// Call from a product IExternalLoginCompletion.CompleteAsync for Login
    /// contexts it does not handle itself. Resolves the identity through
    /// ILoginProviderLinks and records the outcome in the continuation cookie,
    /// exactly as TasselliOidcLogin.CompleteLoginAsync; the bridge then
    /// redirects as usual. A context not made by CreateContext is audited as a
    /// rejected external login and throws.
    /// </summary>
    public static Task CompleteLoginAsync(
        HttpContext http,
        ValidatedExternalLogin login,
        CancellationToken ct = default
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(login);
        return TasselliOidcLogin.CompleteLoginAsync(
            http,
            login.Intent.Context,
            Identity(login),
            ct
        );
    }

    /// <summary>
    /// The validated runtime identity as the OidcExternalIdentity that
    /// ILoginProviderLinks, the login continuation and the post-login hook see:
    /// ProviderId is the namespace's LinkProviderId and ExternalAccount the
    /// namespace. Email, name and picture stay presentation data.
    /// </summary>
    public static OidcExternalIdentity Identity(ValidatedExternalLogin login)
    {
        ArgumentNullException.ThrowIfNull(login);
        ExternalLoginIdentity identity = login.Identity;
        var account = ExternalAccountNamespace.Of(
            identity.Protocol,
            login.Intent.Provider
        );
        return new(
            account.LinkProviderId,
            identity.Issuer,
            identity.Subject,
            identity.Email,
            identity.EmailVerified,
            login.VerifiedAt,
            identity.ProviderAuthenticatedAt
        )
        {
            DisplayName = identity.DisplayName,
            PictureUrl = identity.PictureUrl,
            EmailDomainOwnerVerified = identity.EmailDomainOwnerVerified,
            IsPrivateEmail = identity.IsPrivateEmail,
            ExternalAccount = account,
        };
    }
}

/// <summary>
/// Registered with TryAdd by AddTasselliIdentityExternalLogin: handles the
/// Login contexts made by TasselliOidcLogin.CreateContext and rejects every
/// other context (Link and Reauthenticate stay product-owned), as
/// TasselliOidcLoginCompletion does on the fixed path. Provider enablement and
/// revision are rechecked by the bridge before the intent is consumed; the
/// session itself is issued later by the finish route.
/// </summary>
public sealed class TasselliExternalLoginCompletion(IHttpContextAccessor http)
    : IExternalLoginCompletion
{
    public Task AuthorizeAsync(
        ExternalProviderBinding provider,
        OidcLoginContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(provider);
        TasselliExternalLogin.AuthorizeLogin(context);
        return Task.CompletedTask;
    }

    public Task CompleteAsync(
        ValidatedExternalLogin login,
        CancellationToken cancellationToken
    ) =>
        TasselliExternalLogin.CompleteLoginAsync(
            http.HttpContext
                ?? throw new InvalidOperationException(
                    "Tasselli external login completes only inside the callback request."
                ),
            login,
            cancellationToken
        );
}

public static partial class IdentityEndpoints
{
    /// <summary>
    /// AddTasselliIdentityOidcLogin, plus TasselliExternalLoginCompletion as
    /// IExternalLoginCompletion unless the host registered its own. Use with
    /// AddTasselliExternalProviders; the same ports are checked at start and
    /// the same finish route is mapped by MapTasselliLogin.
    /// </summary>
    public static IServiceCollection AddTasselliIdentityExternalLogin(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddTasselliIdentityOidcLogin();
        services.TryAddScoped<
            IExternalLoginCompletion,
            TasselliExternalLoginCompletion
        >();
        return services;
    }
}
