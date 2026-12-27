using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// OIDC login through Tasselli for browsers (6.6): the product's begin
/// route makes the context, the callback stores a login continuation bound
/// to the session client, and POST /login/browser/oidc/complete issues the
/// session or the second-factor prompt. Provider amr and acr never count as
/// local MFA.
/// </summary>
public static class TasselliOidcLogin
{
    internal const string Continuation = "continuation";
    internal const string NotLinked = "notLinked";

    // Frozen pre-rename value: stored and in-flight data use it.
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
        await CompleteLoginAsync(
            http,
            login.Intent.Context,
            login.Identity,
            ct
        );
    }

    // The fixed and the runtime callback: the same resolution, audit and
    // continuation for a validated identity.
    internal static async Task CompleteLoginAsync(
        HttpContext http,
        OidcLoginContext context,
        OidcExternalIdentity identity,
        CancellationToken ct
    )
    {
        // The callback may be a cross-site form POST that carries no session
        // cookie: the client binding comes only from the context made at begin.
        if (!IsLoginContext(context, out string binding))
        {
            await RecordRejectedAsync(http.RequestServices, ct);
            throw Rejected();
        }
        IServiceProvider services = http.RequestServices;
        try
        {
            RequireEnabled(services);
        }
        catch (StrongAuthenticationException)
        {
            await RecordRejectedAsync(services, ct);
            throw Rejected();
        }
        ILoginProviderLinks links = services.GetService<ILoginProviderLinks>()
            ?? throw new InvalidOperationException(
                "Tasselli OIDC login needs an ILoginProviderLinks."
            );
        AccountResolution? resolution = await links.ResolveAsync(identity, ct);
        if (resolution is null)
        {
            // No session for this identity: recorded as a rejected login,
            // whether or not the product then registers it.
            await RecordRejectedAsync(services, ct);
            // A verified email that is a decoy login changes nothing for the
            // caller: the same handle and outcome as any unlinked identity.
            DecoyGate gate = Gate(services);
            if (
                identity.EmailVerified
                && PasswordCredentialService.Login(identity.Email)
                    is { } mailbox
                && gate.TryMatchLogin(mailbox, out Guid mailEntry)
            )
            {
                gate.Report(
                    new(
                        AuthenticationAttemptMethod.ExternalProvider,
                        AuthenticationAttemptOutcome.Rejected,
                        services.GetRequiredService<TimeProvider>().GetUtcNow()
                    )
                    {
                        Decoy = true,
                        DecoyEntryId = mailEntry,
                    }
                );
            }
            // Never linked by email: the product registers the identity
            // through the handle the finish route answers, then links it.
            (string handle, DateTimeOffset expires) = await services
                .GetRequiredService<LoginFlowService>()
                .StartRegistrationAsync(identity, binding, ct);
            DateTimeOffset now = services
                .GetRequiredService<TimeProvider>()
                .GetUtcNow();
            services
                .GetRequiredService<SessionHttpTransport>()
                .WriteOidcOutcome(
                    http,
                    new(binding, NotLinked, handle, now, now + OutcomeLifetime)
                    {
                        RegistrationExpiresAt = expires,
                    }
                );
            return;
        }
        await ContinueAsync(http, binding, identity, resolution, ct);
    }

    // The linked path of the callback and of a registration: a deferred
    // continuation bound to the client, finished by the finish route.
    internal static async Task ContinueAsync(
        HttpContext http,
        string binding,
        OidcExternalIdentity identity,
        AccountResolution resolution,
        CancellationToken ct
    )
    {
        IServiceProvider services = http.RequestServices;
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
        // Callback, native and registration all end here. A decoy has no
        // link, so a resolver that returns one is refused as any rejected
        // login, with the same row.
        DecoyGate gate = Gate(services);
        if (gate.TryMatchSubject(resolution.Subject, out Guid entryId))
        {
            gate.Report(
                new(
                    AuthenticationAttemptMethod.ExternalProvider,
                    AuthenticationAttemptOutcome.Rejected,
                    services.GetRequiredService<TimeProvider>().GetUtcNow()
                )
                {
                    Subject = resolution.Subject,
                    Decoy = true,
                    DecoyEntryId = entryId,
                }
            );
            await RecordRejectedAsync(services, ct);
            throw Rejected();
        }
        // The callback is a request of the user's browser, so it is the
        // primary step of the Login point (the provider's own address never
        // counts): the source blocks and the Anonymous point first, as every
        // route does, then the Login point with the subject. The bridge
        // answers every failure as a rejected login, so a Deny for a subject
        // without a factor and an unreadable policy both end the callback
        // there; a subject with a factor goes on, and the finish route
        // answers its Deny after the factor.
        await AnonymousAccess.RequireLoginAsync(
            http,
            "Authentication.ExternalRejected"
        );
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
        // Names the subject for the provider token sinks of this request.
        // Another subject named earlier in the request leaves the tokens
        // with none and never fails the login.
        if (
            services.GetService<ProviderTokenSubject>() is { } tokenSubject
            && !tokenSubject.TrySet(resolution.Subject)
        )
        {
            services
                .GetService<ILoggerFactory>()
                ?.CreateLogger("Tasselli.Authentication.ProviderGrants")
                .LogWarning(
                    "The login of provider {ProviderId} resolved a subject other than the one this request named for its provider tokens, so they name no subject.",
                    identity.ProviderId
                );
        }
        DateTimeOffset now = services
            .GetRequiredService<TimeProvider>()
            .GetUtcNow();
        services
            .GetRequiredService<SessionHttpTransport>()
            .WriteOidcOutcome(
                http,
                new(binding, Continuation, token, now, now + OutcomeLifetime)
            );
    }

    internal static void RequireEnabled(IServiceProvider services)
    {
        if (
            (
                services
                    .GetRequiredService<IOptions<TasselliIdentityOptions>>()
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

    // One Authentication.ExternalLoginRejected row for a provider identity
    // the bridge validated and Tasselli refused; no account is known.
    internal static async Task RecordRejectedAsync(
        IServiceProvider services,
        CancellationToken ct
    )
    {
        if (
            services.GetService<IStrongAuthenticationStore>() is { } store
            && services.GetService<IOptions<StrongAuthenticationOptions>>()
                is { Value.Authority: { Length: > 0 } authority }
        )
        {
            await store.RecordLoginFailureAsync(
                authority,
                null,
                "Authentication.ExternalLoginRejected",
                services.GetRequiredService<TimeProvider>().GetUtcNow(),
                ct
            );
        }
    }

    // A Login context made by CreateContext; its binding is the client hash.
    internal static bool IsLoginContext(
        OidcLoginContext context,
        out string binding
    )
    {
        binding = "";
        return context.Purpose == OidcLoginPurpose.Login
            && context.Reauthentication is null
            && BindingHash(context.ContextId, out binding);
    }

    // The bridge answers this as Authentication.ExternalRejected.
    internal static InvalidOperationException Rejected() =>
        new("Authentication.ExternalRejected");

    // The host's gate, or the disabled one when no detection is registered.
    private static DecoyGate Gate(IServiceProvider services) =>
        services.GetService<DecoyGate>() ?? DecoyGate.Disabled;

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
}

/// <summary>
/// Registration after a Tasselli OIDC login whose identity no account is
/// linked to. The finish route answers 403 Authentication.AccountNotLinked
/// with a registration handle (an AccountNotLinkedError). The product's own
/// CSRF-protected route, called by the same browser, redeems the handle once
/// with RedeemAsync, creates the account, links the identity so that
/// ILoginProviderLinks.ResolveAsync finds it, and calls ContinueLoginAsync;
/// the browser then posts /login/browser/oidc/complete and Tasselli starts
/// the session or asks for the second factor. Tasselli never links by
/// email.
/// </summary>
public static class TasselliOidcRegistration
{
    /// <summary>
    /// Reads a registration and leaves its handle usable. It refuses what RedeemAsync
    /// refuses, with the same codes. The answer can be out of date at the confirm.
    /// </summary>
    public static async Task<OidcRegistrationPreview> PeekAsync(
        HttpContext http,
        string handle,
        CancellationToken ct = default
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        IServiceProvider services = http.RequestServices;
        SessionClient client = RequireClient(http);
        await AnonymousAccess.RequireRegistrationAsync(http);
        (OidcExternalIdentity identity, DateTimeOffset expiresAt) =
            await services
                .GetRequiredService<LoginFlowService>()
                .PeekRegistrationAsync(handle, client, ct);
        await RequireActiveAsync(services, identity, ct);
        return new(identity, expiresAt);
    }

    /// <summary>
    /// Consumes the handle and returns the identity the provider asserted. A
    /// handle that is unknown, already redeemed, expired, or issued to another
    /// client context or application throws Authentication.InvalidProof; a
    /// handle tried from another client context stays redeemable by its own.
    /// With AddTasselliAccess, a policy that lets nobody sign in from this
    /// address also throws Authentication.InvalidProof, and one that cannot
    /// be read Authentication.AccessPolicyUnavailable; both leave the handle
    /// usable.
    /// </summary>
    public static async Task<RedeemedOidcRegistration> RedeemAsync(
        HttpContext http,
        string handle,
        CancellationToken ct = default
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        IServiceProvider services = http.RequestServices;
        SessionClient client = RequireClient(http);
        // Before the handle is spent and the product creates an account that
        // could not sign in from here.
        await AnonymousAccess.RequireRegistrationAsync(http);
        OidcExternalIdentity identity = await services
            .GetRequiredService<LoginFlowService>()
            .RedeemRegistrationAsync(handle, client, ct);
        await RequireActiveAsync(services, identity, ct);
        return new(identity, AuthenticationRules.Hash(client.Binding));
    }

    /// <summary>
    /// After the product linked the identity: resolves it again through
    /// ILoginProviderLinks and records the login for the finish route, in the
    /// client context that redeemed the handle. Each registration continues
    /// once; an identity that is still not linked throws
    /// Authentication.AccountNotLinked with no new handle.
    /// </summary>
    public static async Task ContinueLoginAsync(
        HttpContext http,
        RedeemedOidcRegistration registration,
        CancellationToken ct = default
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(registration);
        IServiceProvider services = http.RequestServices;
        SessionClient client = RequireClient(http);
        string binding = AuthenticationRules.Hash(client.Binding);
        if (
            !CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(registration.BindingHash),
                Encoding.ASCII.GetBytes(binding)
            ) || !registration.TryUse()
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidProof"
            );
        }
        ILoginProviderLinks links = services.GetService<ILoginProviderLinks>()
            ?? throw new InvalidOperationException(
                "Tasselli OIDC login needs an ILoginProviderLinks."
            );
        AccountResolution? resolution = await links.ResolveAsync(
            registration.Identity,
            ct
        );
        if (resolution is null)
        {
            await TasselliOidcLogin.RecordRejectedAsync(services, ct);
            throw new StrongAuthenticationException(
                AccountNotLinkedError.DefaultCode
            );
        }
        await TasselliOidcLogin.ContinueAsync(
            http,
            binding,
            registration.Identity,
            resolution,
            ct
        );
        await BindProviderGrantsAsync(
            services,
            registration.Identity,
            resolution.Subject
        );
    }

    // A write of a browser client, while external sign-in is enabled.
    private static SessionClient RequireClient(HttpContext http)
    {
        IServiceProvider services = http.RequestServices;
        SessionClient client = SessionEndpoints.ClientForWrite(
            http,
            services.GetRequiredService<SessionHttpTransport>(),
            SessionProfile.Browser
        );
        TasselliOidcLogin.RequireEnabled(services);
        return client;
    }

    // A runtime provider disabled since the callback registers nothing.
    private static async Task RequireActiveAsync(
        IServiceProvider services,
        OidcExternalIdentity identity,
        CancellationToken ct
    )
    {
        if (
            identity.ExternalAccount is { } account
            && !await LoginFlowService.IsActiveAsync(
                services.GetService<IExternalAccountAdmission>(),
                account,
                ct
            )
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.MethodUnavailable"
            );
        }
    }

    // The tokens of this login were stored unbound, before the registration
    // gave the identity a subject; bind them now so the pruner does not
    // revoke a grant of a person who finished. A failure leaves the rows
    // unbound, which the pruner revokes after UnboundLifetime: safe, never a
    // failed login.
    private static async Task BindProviderGrantsAsync(
        IServiceProvider services,
        OidcExternalIdentity identity,
        AuthenticationSubject subject
    )
    {
        if (services.GetService<IProviderGrantStore>() is not { } grants)
        {
            return;
        }
        try
        {
            // The login committed: an aborted request must not leave the rows
            // unbound for the pruner to revoke.
            await grants.BindAsync(
                ProviderAccountKey.Of(identity),
                subject,
                CancellationToken.None
            );
        }
        catch (Exception error)
        {
            services
                .GetService<ILoggerFactory>()
                ?.CreateLogger("Tasselli.Authentication.ProviderGrants")
                .LogError(
                    "Binding the provider grants of a registered identity failed ({ErrorType}).",
                    error.GetType().Name
                );
        }
    }
}

/// <summary>
/// What the provider asserted, for a check before the sign-up. It proves nothing at the confirm.
/// </summary>
public sealed class OidcRegistrationPreview
{
    public string ProviderId { get; }

    public string Issuer { get; }

    public string Subject { get; }

    public ExternalAccountNamespace? ExternalAccount { get; }

    public string? Email { get; }

    /// <summary>False also when the provider does not say.</summary>
    public bool EmailVerified { get; }

    public bool? EmailDomainOwnerVerified { get; }

    public bool? IsPrivateEmail { get; }

    public string? DisplayName { get; }

    public Uri? PictureUrl { get; }

    public DateTimeOffset ExpiresAt { get; }

    internal OidcRegistrationPreview(
        OidcExternalIdentity identity,
        DateTimeOffset expiresAt
    )
    {
        ProviderId = identity.ProviderId;
        Issuer = identity.Issuer;
        Subject = identity.Subject;
        ExternalAccount = identity.ExternalAccount;
        Email = identity.Email;
        EmailVerified = identity.EmailVerified;
        EmailDomainOwnerVerified = identity.EmailDomainOwnerVerified;
        IsPrivateEmail = identity.IsPrivateEmail;
        DisplayName = identity.DisplayName;
        PictureUrl = identity.PictureUrl;
        ExpiresAt = expiresAt;
    }

    public override string ToString() => "[OIDC registration preview]";
}

/// <summary>A redeemed OIDC registration: the identity exactly as the provider asserted it; its email proves nothing unless EmailVerified is true.</summary>
public sealed class RedeemedOidcRegistration
{
    private int _used;

    public OidcExternalIdentity Identity { get; }

    internal string BindingHash { get; }

    internal RedeemedOidcRegistration(
        OidcExternalIdentity identity,
        string bindingHash
    )
    {
        Identity = identity;
        BindingHash = bindingHash;
    }

    public override string ToString() => "[redeemed OIDC registration]";

    internal bool TryUse() => Interlocked.Exchange(ref _used, 1) == 0;
}

/// <summary>
/// Registered with TryAdd by AddTasselliIdentityOidcLogin: handles the
/// Login contexts made by TasselliOidcLogin.CreateContext and rejects every
/// other context (Link and Reauthenticate stay product-owned).
/// </summary>
public sealed class TasselliOidcLoginCompletion(IHttpContextAccessor http)
    : IOidcLoginCompletion
{
    public Task CompleteAsync(
        ValidatedOidcLogin login,
        CancellationToken cancellationToken
    ) =>
        TasselliOidcLogin.CompleteLoginAsync(
            http.HttpContext
                ?? throw new InvalidOperationException(
                    "Tasselli OIDC login completes only inside the callback request."
                ),
            login,
            cancellationToken
        );
}

public static partial class IdentityEndpoints
{
    /// <summary>
    /// Registers TasselliOidcLoginCompletion as IOidcLoginCompletion unless
    /// the host registered its own, and lets MapTasselliLogin map POST
    /// /login/browser/oidc/complete. Requires AddTasselliIdentity, an
    /// ILoginProviderLinks with ResolveAsync and an ILoginContinuationStore,
    /// checked at start, and LoginMethods.ExternalProvider for logins. The
    /// product maps its begin route with TasselliOidcLogin.CreateContext
    /// and AddTasselliOidc.
    /// </summary>
    public static IServiceCollection AddTasselliIdentityOidcLogin(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ErrorPolymorphism.Register(typeof(AccountNotLinkedError));
        services.AddHttpContextAccessor();
        services.TryAddScoped<
            IOidcLoginCompletion,
            TasselliOidcLoginCompletion
        >();
        services.TryAddSingleton<OidcLoginRegistration>();
        services
            .AddOptions<TasselliIdentityOptions>()
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IdentityRegistration)),
                "Call AddTasselliIdentity with AddTasselliIdentityOidcLogin."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(ILoginProviderLinks)),
                "Tasselli OIDC login needs an ILoginProviderLinks."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(ILoginContinuationStore)),
                "Tasselli OIDC login needs an ILoginContinuationStore, for example AddTasselliLoginContinuationStore or AddTasselliPasswordStore."
            )
            .ValidateOnStart();
        return services;
    }

    private sealed class OidcLoginRegistration;
}
