using System.Buffers;
using Fabricators.Application.Security.OpenIdConnect;
using Fabricators.Application.Security.Passwords;
using Fabricators.Application.Security.StrongAuthentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Fabricators.Authentication.AspNetCore;

/// <summary>
/// OIDC login through Foundation for browsers (6.6): the product's begin
/// route makes the context, the callback stores a login continuation bound
/// to the session client, and POST /login/browser/oidc/complete issues the
/// session or the second-factor prompt. Provider amr and acr never count as
/// local MFA.
/// </summary>
public static class FoundationOidcLogin
{
    internal const string Continuation = "continuation";
    internal const string NotLinked = "notLinked";
    private const string ContextPrefix = "foundation:";
    private static readonly TimeSpan OutcomeLifetime = TimeSpan.FromMinutes(5);
    private static readonly SearchValues<char> LowerHex = SearchValues.Create(
        "0123456789abcdef"
    );

    /// <summary>
    /// For the product's CSRF-protected begin POST (an XHR with
    /// X-Session-CSRF; a top-level form POST cannot send it): a Login context
    /// bound to the browser session client. Pass it to OidcLoginBridge.BeginAsync.
    /// </summary>
    public static OidcLoginContext CreateContext(
        HttpContext http,
        string returnPath
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        SessionClient client = SessionEndpoints.ClientForWrite(
            http,
            http.RequestServices.GetRequiredService<SessionHttpTransport>(),
            SessionProfile.Browser
        );
        RequireEnabled(http.RequestServices);
        return new(
            ContextPrefix + AuthenticationRules.Hash(client.Binding),
            OidcLoginPurpose.Login,
            returnPath
        );
    }

    /// <summary>
    /// Call from a product IOidcLoginCompletion for Login contexts it does not
    /// handle itself. Resolves the identity through ILoginProviderLinks and
    /// records the outcome in the continuation cookie; the bridge then
    /// redirects as usual. A context not made by CreateContext throws.
    /// </summary>
    public static async Task CompleteLoginAsync(
        HttpContext http,
        ValidatedOidcLogin login,
        CancellationToken ct = default
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(login);
        // The callback may be a cross-site form POST that carries no session
        // cookie: the client binding comes only from the context made at begin.
        if (
            login.Intent.Context.Purpose != OidcLoginPurpose.Login
            || !BindingHash(login.Intent.Context.ContextId, out string binding)
        )
        {
            throw Rejected();
        }
        IServiceProvider services = http.RequestServices;
        try
        {
            RequireEnabled(services);
        }
        catch (StrongAuthenticationException)
        {
            throw Rejected();
        }
        ILoginProviderLinks links = services.GetService<ILoginProviderLinks>()
            ?? throw new InvalidOperationException(
                "Foundation OIDC login needs an ILoginProviderLinks."
            );
        OidcExternalIdentity identity = login.Identity;
        AccountResolution? resolution = await links.ResolveAsync(identity, ct);
        DateTimeOffset now = services
            .GetRequiredService<TimeProvider>()
            .GetUtcNow();
        SessionHttpTransport transport =
            services.GetRequiredService<SessionHttpTransport>();
        if (resolution is null)
        {
            transport.WriteOidcOutcome(
                http,
                new(binding, NotLinked, null, now, now + OutcomeLifetime)
            );
            return;
        }
        if (
            !Enum.IsDefined(resolution.Status)
            || resolution.Subject.Authority
                != services
                    .GetRequiredService<IOptions<StrongAuthenticationOptions>>()
                    .Value.Authority
        )
        {
            throw new InvalidOperationException(
                "ILoginProviderLinks.ResolveAsync returned an invalid resolution."
            );
        }
        // The epoch is read before the continuation exists and checked again
        // at the finish, so a reset in between ends the login. A blocked
        // subject is told at the finish: after the factor when it has one.
        AuthenticationAccount account = await services
            .GetRequiredService<IStrongAuthenticationStore>()
            .ReadAsync(resolution.Subject, ct)
            ?? AuthenticationRules.Empty(resolution.Subject);
        string token = await services
            .GetRequiredService<LoginFlowService>()
            .StartDeferredAsync(
                resolution.Subject,
                LoginMethods.ExternalProvider,
                identity.VerifiedAt,
                new(
                    account.SecurityVersion,
                    account.SessionVersion,
                    account.CredentialVersion
                ),
                binding,
                identity,
                resolution,
                ct
            );
        transport.WriteOidcOutcome(
            http,
            new(binding, Continuation, token, now, now + OutcomeLifetime)
        );
    }

    internal static void RequireEnabled(IServiceProvider services)
    {
        if (
            (
                services
                    .GetRequiredService<IOptions<FoundationIdentityOptions>>()
                    .Value.LoginMethods & LoginMethods.ExternalProvider
            ) == 0
            || (
                services
                    .GetRequiredService<IOptions<StrongAuthenticationOptions>>()
                    .Value.Methods & StrongAuthenticationMethods.Primary
            ) == 0
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.MethodUnavailable"
            );
        }
    }

    private static bool BindingHash(string contextId, out string binding)
    {
        binding = "";
        if (
            contextId is not { Length: 75 }
            || !contextId.StartsWith(ContextPrefix, StringComparison.Ordinal)
            || contextId
                .AsSpan(ContextPrefix.Length)
                .ContainsAnyExcept(LowerHex)
        )
        {
            return false;
        }
        binding = contextId[ContextPrefix.Length..];
        return true;
    }

    // The bridge answers this as Authentication.ExternalRejected.
    private static InvalidOperationException Rejected() =>
        new("Authentication.ExternalRejected");
}

/// <summary>
/// Registered with TryAdd by AddFoundationIdentityOidcLogin: handles the
/// Login contexts made by FoundationOidcLogin.CreateContext and rejects every
/// other context (Link and Reauthenticate stay product-owned).
/// </summary>
public sealed class FoundationOidcLoginCompletion(IHttpContextAccessor http)
    : IOidcLoginCompletion
{
    public Task CompleteAsync(
        ValidatedOidcLogin login,
        CancellationToken cancellationToken
    ) =>
        FoundationOidcLogin.CompleteLoginAsync(
            http.HttpContext
                ?? throw new InvalidOperationException(
                    "Foundation OIDC login completes only inside the callback request."
                ),
            login,
            cancellationToken
        );
}

public static partial class IdentityEndpoints
{
    /// <summary>
    /// Registers FoundationOidcLoginCompletion as IOidcLoginCompletion unless
    /// the host registered its own, and lets MapFoundationLogin map POST
    /// /login/browser/oidc/complete. Requires AddFoundationIdentity, an
    /// ILoginProviderLinks with ResolveAsync and an ILoginContinuationStore,
    /// checked at start, and LoginMethods.ExternalProvider for logins. The
    /// product maps its begin route with FoundationOidcLogin.CreateContext
    /// and AddFoundationOidc.
    /// </summary>
    public static IServiceCollection AddFoundationIdentityOidcLogin(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddHttpContextAccessor();
        services.TryAddScoped<
            IOidcLoginCompletion,
            FoundationOidcLoginCompletion
        >();
        services.TryAddSingleton<OidcLoginRegistration>();
        services
            .AddOptions<FoundationIdentityOptions>()
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IdentityRegistration)),
                "Call AddFoundationIdentity with AddFoundationIdentityOidcLogin."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(ILoginProviderLinks)),
                "Foundation OIDC login needs an ILoginProviderLinks."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(ILoginContinuationStore)),
                "Foundation OIDC login needs an ILoginContinuationStore, for example AddFoundationLoginContinuationStore or AddFoundationPasswordStore."
            )
            .ValidateOnStart();
        return services;
    }

    private sealed class OidcLoginRegistration;
}
