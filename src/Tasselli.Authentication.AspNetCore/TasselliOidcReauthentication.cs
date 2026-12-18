using System.Collections.Concurrent;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using ReauthenticationHandoff = Tasselli.Authentication.AspNetCore.SessionHttpTransport.ReauthenticationHandoff;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// Registered with TryAdd by AddTasselliIdentityOidcReauthentication: handles
/// the Reauthenticate contexts made by POST
/// /reauthentication/external/{providerId}/begin and rejects every other
/// context. The callback records a single-use handoff bound to the session
/// that began it; POST /reauthentication/external/complete, or the native
/// completion in its own request, turns it into a Primary step-up proof.
/// Provider amr and acr never count as local MFA.
/// </summary>
public sealed class TasselliOidcReauthenticationAuthority(
    IHttpContextAccessor http
) : IOidcReauthenticationAuthority
{
    public Task AuthorizeAsync(
        OidcReauthenticationContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        return Observed(async () =>
            _ = await TasselliOidcReauthentication.AuthorizeAsync(
                Services(),
                context,
                cancellationToken
            )
        );
    }

    public Task CompleteAsync(
        ValidatedOidcReauthentication verification,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(verification);
        return Observed(() =>
            TasselliOidcReauthentication.CompleteAsync(
                http.HttpContext
                    ?? throw new InvalidOperationException(
                        "Tasselli provider reauthentication completes only inside the callback request."
                    ),
                verification,
                cancellationToken
            )
        );
    }

    // The native bridge answers every failure as a rejected token; the native
    // completion route keeps the first failure that is not a refusal of the
    // provider answer, so a link-port refusal or a store failure is not
    // reported as one.
    private async Task Observed(Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (Exception error)
            when (error
                    is not OperationCanceledException
                        and not InvalidOperationException
                        {
                            Message: TasselliOidcReauthentication.Rejected,
                        }
                && http.HttpContext?.Items[typeof(NativeHandoffSink)]
                    is NativeHandoffSink sink
            )
        {
            sink.Failure ??= ExceptionDispatchInfo.Capture(error);
            throw;
        }
    }

    private IServiceProvider Services() =>
        http.HttpContext?.RequestServices
        ?? throw new InvalidOperationException(
            "Tasselli provider reauthentication runs only inside a request."
        );
}

/// <summary>Starts a native provider reauthentication, for example OidcLoginBridge.BeginNativeAsync with the OidcProvider of providerId; clientBinding is derived by Tasselli from the native session.</summary>
public delegate Task<OidcNativeChallenge> OidcNativeReauthenticationBegin(
    HttpContext http,
    string providerId,
    string clientId,
    OidcLoginContext context,
    string clientBinding
);

/// <summary>Completes a native provider reauthentication, for example OidcLoginBridge.CompleteNativeAsync with the OidcProvider of providerId and the same clientBinding as the begin.</summary>
public delegate Task OidcNativeReauthenticationComplete(
    HttpContext http,
    string providerId,
    string clientId,
    OidcNativeTokenExchange exchange,
    string clientBinding
);

public static partial class IdentityEndpoints
{
    /// <summary>
    /// Built-in reauthentication through the OIDC providers registered with
    /// SupportsReauthentication, for browser sessions. Registers
    /// TasselliOidcReauthenticationAuthority as IOidcReauthenticationAuthority
    /// unless the host registered its own, and lets MapTasselliIdentity map
    /// POST /reauthentication/external/{providerId}/begin and POST
    /// /reauthentication/external/complete. challenge starts the provider
    /// redirect, for example OidcLoginBridge.BeginAsync with the OidcProvider
    /// of providerId. Requires AddTasselliIdentity, an ILoginProviderLinks
    /// that implements FindLinkAsync, an IOneTimeIntentStore and an
    /// IAuthenticationAttemptLimiter, checked at start.
    /// </summary>
    public static IServiceCollection AddTasselliIdentityOidcReauthentication(
        this IServiceCollection services,
        Func<HttpContext, string, OidcLoginContext, Task> challenge
    )
    {
        ArgumentNullException.ThrowIfNull(challenge);
        return services.AddOidcReauthentication(new(challenge, null, null));
    }

    /// <summary>
    /// AddTasselliIdentityOidcReauthentication for browser and native
    /// sessions: native sessions begin through beginNative and complete
    /// through POST /reauthentication/external/{providerId}/native/complete,
    /// which calls completeNative and answers the proof.
    /// </summary>
    public static IServiceCollection AddTasselliIdentityOidcReauthentication(
        this IServiceCollection services,
        Func<HttpContext, string, OidcLoginContext, Task> challenge,
        OidcNativeReauthenticationBegin beginNative,
        OidcNativeReauthenticationComplete completeNative
    )
    {
        ArgumentNullException.ThrowIfNull(challenge);
        ArgumentNullException.ThrowIfNull(beginNative);
        ArgumentNullException.ThrowIfNull(completeNative);
        return services.AddOidcReauthentication(
            new(challenge, beginNative, completeNative)
        );
    }

    private static IServiceCollection AddOidcReauthentication(
        this IServiceCollection services,
        OidcReauthenticationRegistration registration
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddHttpContextAccessor();
        services.TryAddScoped<
            IOidcReauthenticationAuthority,
            TasselliOidcReauthenticationAuthority
        >();
        services.TryAddSingleton(registration);
        services
            .AddOptions<TasselliIdentityOptions>()
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IdentityRegistration)),
                "Call AddTasselliIdentity with AddTasselliIdentityOidcReauthentication."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(ILoginProviderLinks)),
                "Tasselli provider reauthentication needs an ILoginProviderLinks."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IOneTimeIntentStore))
                    && registered.IsService(
                        typeof(IAuthenticationAttemptLimiter)
                    ),
                "Tasselli provider reauthentication needs an IOneTimeIntentStore and an IAuthenticationAttemptLimiter, for example AddTasselliOneTimeIntentStore and AddTasselliPasswordStore."
            )
            .Validate<IServiceProvider>(
                (_, provider) =>
                    TasselliOidcReauthentication.LinksSupported(provider),
                "Tasselli provider reauthentication needs an ILoginProviderLinks that implements FindLinkAsync."
            )
            .Validate<IServiceProvider>(
                (options, provider) =>
                    provider.GetService<IReauthenticationProviderCatalog>()
                        is not { } catalog
                    || catalog.RecentSessionMaximumAges.Values.All(age =>
                        age <= options.StepUpMaximumAge
                    ),
                "ReauthenticationMaximumSessionAge must not exceed StepUpMaximumAge."
            )
            .ValidateOnStart();
        return services;
    }
}

internal static partial class TasselliOidcReauthentication
{
    internal const string Purpose = "oidc.reauthentication";
    internal const string Unavailable =
        "Authentication.ReauthenticationUnavailable";
    internal const string Rejected = "Authentication.ReauthenticationRejected";

    private const string ContextPrefix = "tasselli.reauthentication:";
    private static readonly TimeSpan HandoffLifetime = TimeSpan.FromMinutes(5);
    private static readonly ConcurrentDictionary<Type, bool> Implemented =
        new();

    // POST /reauthentication/external/{providerId}/begin on a browser
    // session. Returns the provider's authorization URL.
    internal static async Task<string> BeginAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        string providerId,
        string returnPath
    )
    {
        OidcLoginContext context = await ContextAsync(
            http,
            feature,
            providerId,
            returnPath
        );
        await BridgeAsync(() =>
            http
                .RequestServices.GetRequiredService<OidcReauthenticationRegistration>()
                .Challenge(http, providerId, context)
        );
        // The challenge is a 302 to the provider, which the begin XHR cannot
        // follow as a top-level navigation: answer its location as JSON and
        // keep the Set-Cookie headers.
        if (
            http.Response.StatusCode != StatusCodes.Status302Found
            || http.Response.Headers.Location.ToString()
                is not { Length: > 0 } location
        )
        {
            throw new InvalidOperationException(
                "The provider reauthentication challenge did not redirect."
            );
        }
        http.Response.Headers.Remove("Location");
        http.Response.StatusCode = StatusCodes.Status200OK;
        return location;
    }

    // The same begin on a native session: the challenge (id and nonce) for
    // the provider SDK, bound to this native session's client.
    internal static async Task<OidcNativeChallenge> BeginNativeAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        string providerId,
        string clientId
    )
    {
        OidcNativeReauthenticationBegin begin =
            http.RequestServices.GetRequiredService<OidcReauthenticationRegistration>().BeginNative
            ?? throw Refused(Unavailable);
        OidcLoginContext context = await ContextAsync(
            http,
            feature,
            providerId,
            "/"
        );
        OidcNativeChallenge? challenge = null;
        await BridgeAsync(async () =>
            challenge = await begin(
                http,
                providerId,
                clientId,
                context,
                NativeBinding(feature)
            )
        );
        return challenge
            ?? throw new InvalidOperationException(
                "The native provider reauthentication returned no challenge."
            );
    }

    // POST /reauthentication/external/{providerId}/native/complete: the
    // bridge validates the SDK token and consumes the challenge of this
    // native client; the authority's handoff is redeemed in the same
    // token-authenticated request, so no proof travels through a redirect.
    internal static async Task<AuthenticationTicket> CompleteNativeAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        string providerId,
        string clientId,
        OidcNativeTokenExchange exchange,
        StrongAuthenticationService proofs,
        bool accountChange
    )
    {
        OidcNativeReauthenticationComplete complete =
            http.RequestServices.GetRequiredService<OidcReauthenticationRegistration>().CompleteNative
            ?? throw Refused(Unavailable);
        AuthenticationPolicyEvaluator evaluator = await RequireEligibleAsync(
            http.RequestServices,
            feature,
            providerId,
            http.RequestAborted
        );
        // A token that fails validation leaves the challenge unconsumed, so
        // each attempt takes the begin's limits.
        await AcquireAsync(
            http.RequestServices,
            http,
            feature.Identity.Session.Authentication.Subject,
            evaluator.Now
        );
        var sink = new NativeHandoffSink();
        http.Items[typeof(NativeHandoffSink)] = sink;
        try
        {
            await BridgeAsync(() =>
                complete(
                    http,
                    providerId,
                    clientId,
                    exchange,
                    NativeBinding(feature)
                )
            );
        }
        catch (Exception) when (sink.Failure is not null)
        {
            sink.Failure.Throw();
            throw;
        }
        finally
        {
            http.Items.Remove(typeof(NativeHandoffSink));
        }
        return await RedeemAsync(
            http,
            feature,
            proofs,
            sink.Handoff,
            accountChange
        );
    }

    // At begin through the bridge and again at the callback: the session's
    // subject, the account versions captured at begin and the freshness
    // window. Returns the account read for the check.
    internal static async Task<AuthenticationAccount> AuthorizeAsync(
        IServiceProvider services,
        OidcReauthenticationContext context,
        CancellationToken ct
    )
    {
        AuthenticationPolicyEvaluator evaluator =
            services.GetRequiredService<AuthenticationPolicyEvaluator>();
        if (
            context.Subject is null
            || context.Subject.Authority != evaluator.Authority
            || context.MaximumAuthenticationAge
                > evaluator.Options.StepUpMaximumAge
        )
        {
            throw new InvalidOperationException(Rejected);
        }
        AuthenticationAccount account = await services
            .GetRequiredService<IStrongAuthenticationStore>()
            .ReadAsync(context.Subject, ct)
            ?? AuthenticationRules.Empty(context.Subject);
        // The binding is a plain SHA-256 of known fields, not a MAC: it does
        // not prove who made the context (the server-side intent store does),
        // it pins the session, the link and the account versions read at
        // begin, so a reset, a factor change or a revoke-all since then fails
        // here.
        if (
            !Same(
                context.ActionBinding,
                ActionBinding(
                    context.Subject,
                    context.SessionId,
                    context.SessionBindingHash,
                    context.Issuer,
                    context.ExternalSubject,
                    account
                )
            )
        )
        {
            throw new InvalidOperationException(Rejected);
        }
        return account;
    }

    // The callback, after the bridge validated the code flow, the expected
    // issuer and subject and the fresh auth_time: rechecks the link and
    // records the single-use handoff for the session that began.
    internal static async Task CompleteAsync(
        HttpContext http,
        ValidatedOidcReauthentication verification,
        CancellationToken ct
    )
    {
        IServiceProvider services = http.RequestServices;
        OidcReauthenticationContext binding = verification.Binding;
        string providerId = verification.Intent.ProviderId;
        if (
            verification.Intent.Context.Purpose
                != OidcLoginPurpose.Reauthenticate
            || verification.Intent.Context.ContextId
                != ContextPrefix + providerId
            || verification.Intent.Context.Reauthentication != binding
            || verification.Identity.ProviderId != providerId
            || verification.Identity.Issuer != binding.Issuer
            || verification.Identity.Subject != binding.ExternalSubject
            || services.GetService<IReauthenticationProviderCatalog>()
                is not { } catalog
            || !catalog.ProviderIds.Contains(providerId, StringComparer.Ordinal)
        )
        {
            throw new InvalidOperationException(Rejected);
        }
        AuthenticationAccount account = await AuthorizeAsync(
            services,
            binding,
            ct
        );
        // The link may have been removed or replaced since begin.
        LoginProviderLink? link = await LinkAsync(
            services,
            binding.Subject,
            providerId,
            ct
        );
        if (
            link is null
            || link.Issuer != binding.Issuer
            || link.ExternalSubject != binding.ExternalSubject
        )
        {
            throw new InvalidOperationException(Rejected);
        }
        DateTimeOffset now = services
            .GetRequiredService<TimeProvider>()
            .GetUtcNow();
        string secret = AuthenticationRules.Token();
        var handoff = new ReauthenticationHandoff(
            Guid.NewGuid(),
            secret,
            providerId,
            binding.Subject.Authority,
            binding.Subject.UserId,
            binding.SessionId,
            binding.SessionBindingHash,
            verification.AuthenticatedAt,
            account.SecurityVersion,
            account.SessionVersion,
            account.CredentialVersion,
            now,
            now + HandoffLifetime
        )
        {
            RecentProviderSession =
                verification.Freshness
                == OidcReauthenticationFreshness.RecentSession,
        };
        await services
            .GetRequiredService<IOneTimeIntentStore>()
            .AddAsync(
                new(
                    handoff.IntentId,
                    Purpose,
                    binding.Subject,
                    account.CredentialVersion,
                    TokenHash(secret),
                    now,
                    handoff.ExpiresAt
                ),
                ct
            );
        if (http.Items[typeof(NativeHandoffSink)] is NativeHandoffSink sink)
        {
            sink.Handoff = handoff;
            return;
        }
        services
            .GetRequiredService<SessionHttpTransport>()
            .WriteReauthentication(http, handoff);
    }

    // POST /reauthentication/external/complete on a browser session: the
    // handoff cookie the callback set.
    internal static Task<AuthenticationTicket> RedeemAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        StrongAuthenticationService proofs,
        bool accountChange
    )
    {
        SessionHttpTransport transport =
            http.RequestServices.GetRequiredService<SessionHttpTransport>();
        ReauthenticationHandoff? handoff = transport.ReadReauthentication(http);
        transport.ClearReauthentication(http);
        return RedeemAsync(http, feature, proofs, handoff, accountChange);
    }

    internal static StrongAuthenticationException Refused(string code) =>
        new(code)
        {
            MappedError = Error.Forbidden(
                code,
                code == Unavailable
                    ? "Reauthentication with this provider is not available."
                    : "The provider reauthentication was rejected."
            ),
        };

    // Start-time check: the registered port overrides FindLinkAsync.
    internal static bool LinksSupported(IServiceProvider provider)
    {
        using IServiceScope scope = provider.CreateScope();
        return scope.ServiceProvider.GetService<ILoginProviderLinks>()
                is not { } links
            || SupportsFindLink(links);
    }

    internal static bool SupportsFindLink(ILoginProviderLinks links) =>
        Implemented.GetOrAdd(links.GetType(), static type =>
        {
            InterfaceMapping map = type.GetInterfaceMap(
                typeof(ILoginProviderLinks)
            );
            int index = Array.FindIndex(map.InterfaceMethods, method =>
                method.Name == nameof(ILoginProviderLinks.FindLinkAsync)
            );
            return map.TargetMethods[index].DeclaringType
                != typeof(ILoginProviderLinks);
        });

    // A local path, query included, as OidcLoginBridge requires of a
    // reauthentication's return path; checked here too so a host challenge
    // cannot redirect elsewhere.
    internal static bool LocalPath(string? path) =>
        OidcReturnPaths.IsLocal(path, allowQuery: true);

    // The context comes only from the live session and the subject's stored
    // link, never from the request body.
    private static async Task<OidcLoginContext> ContextAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        string providerId,
        string returnPath
    )
    {
        IServiceProvider services = http.RequestServices;
        SessionState session = feature.Identity.Session;
        AuthenticationSubject subject = session.Authentication.Subject;
        AuthenticationPolicyEvaluator evaluator = await RequireEligibleAsync(
            services,
            feature,
            providerId,
            http.RequestAborted
        );
        await AcquireAsync(services, http, subject, evaluator.Now);
        AuthenticationAccount account = await services
            .GetRequiredService<IStrongAuthenticationStore>()
            .ReadAsync(subject, http.RequestAborted)
            ?? AuthenticationRules.Empty(subject);
        if (
            account.SecurityVersion != session.Authentication.SecurityVersion
            || account.SessionVersion != session.Authentication.SessionVersion
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidSession"
            );
        }
        LoginProviderLink link = await LinkAsync(
            services,
            subject,
            providerId,
            http.RequestAborted
        ) ?? throw Refused(Unavailable);
        string bindingHash = AuthenticationRules.Hash(feature.Client.Binding);
        return new OidcLoginContext(
            ContextPrefix + providerId,
            OidcLoginPurpose.Reauthenticate,
            returnPath
        )
        {
            Reauthentication = new(
                subject,
                session.Id,
                bindingHash,
                link.Issuer,
                link.ExternalSubject,
                ActionBinding(
                    subject,
                    session.Id,
                    bindingHash,
                    link.Issuer,
                    link.ExternalSubject,
                    account
                ),
                evaluator.Options.StepUpMaximumAge
            ),
        };
    }

    // The bridge refuses with these messages; anything else is a host fault
    // and reaches the exception handler.
    private static async Task BridgeAsync(Func<Task> call)
    {
        try
        {
            await call();
        }
        catch (InvalidOperationException error)
            when (error.Message
                    is Unavailable
                        or Rejected
                        or "Authentication.ExternalRejected"
            )
        {
            throw Refused(
                error.Message == Unavailable ? Unavailable : Rejected
            );
        }
    }

    // The bridge's per-client native secret, derived from the session's own
    // client binding so the session secret itself is never handed out.
    private static string NativeBinding(SessionHttpIdentityFeature feature) =>
        AuthenticationRules.Hash(
            "oidc-reauthentication-native:" + feature.Client.Binding
        );

    // The handoff of this session and client, consumed once, becomes a
    // Primary step-up proof whose authentication time is the provider's
    // auth_time; with accountChange, a Primary account change proof.
    private static async Task<AuthenticationTicket> RedeemAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        StrongAuthenticationService proofs,
        ReauthenticationHandoff? handoff,
        bool accountChange
    )
    {
        IServiceProvider services = http.RequestServices;
        SessionState session = feature.Identity.Session;
        SessionAuthentication login = session.Authentication;
        if (
            handoff is null
            || handoff.SessionId != session.Id
            || handoff.Authority != login.Subject.Authority
            || handoff.UserId != login.Subject.UserId
            || !Same(
                handoff.BindingHash,
                AuthenticationRules.Hash(feature.Client.Binding)
            )
            || handoff.SecurityVersion != login.SecurityVersion
            || handoff.SessionVersion != login.SessionVersion
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidProof"
            );
        }
        AuthenticationPolicyEvaluator evaluator = await RequireEligibleAsync(
            services,
            feature,
            handoff.ProviderId,
            http.RequestAborted
        );
        if (
            !await services
                .GetRequiredService<IOneTimeIntentStore>()
                .TryConsumeAsync(
                    handoff.IntentId,
                    TokenHash(handoff.Secret),
                    Purpose,
                    handoff.CredentialVersion,
                    evaluator.Now,
                    http.RequestAborted
                )
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidProof"
            );
        }
        // The epochs captured at begin: a change since then fails the proof.
        return await services
            .GetRequiredService<AuthenticationActorScope>()
            .RunAsAsync(
                TasselliAssurance.SessionActor(feature, http) with
                {
                    Assurance = AuthenticationAssurance.Primary,
                    AuthenticatedAt = handoff.AuthenticatedAt,
                },
                () =>
                    proofs.CompletePrimaryStepUpAsync(
                        handoff.CredentialVersion,
                        handoff.SessionVersion,
                        handoff.RecentProviderSession,
                        accountChange,
                        http.RequestAborted
                    )
            );
    }

    // The /state rules for listing a provider, plus a session that is not an
    // impersonation; native sessions only with the native delegates.
    private static async Task<AuthenticationPolicyEvaluator> RequireEligibleAsync(
        IServiceProvider services,
        SessionHttpIdentityFeature feature,
        string providerId,
        CancellationToken ct
    )
    {
        SessionState session = feature.Identity.Session;
        SessionAuthentication login = session.Authentication;
        if (session.Actor is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.StepUp
            );
        }
        AuthenticationPolicyEvaluator evaluator =
            services.GetRequiredService<AuthenticationPolicyEvaluator>();
        if (
            feature.Client.Profile == SessionProfile.Native
                && services
                    .GetRequiredService<OidcReauthenticationRegistration>()
                    .BeginNative
                    is null
            || login.Assurance == AuthenticationAssurance.Recovery
            || !AuthenticationRules.Meets(
                login.Assurance,
                AuthenticationAssurance.Primary
            )
            || (
                evaluator.Options.ReauthenticationMethods
                & ReauthenticationMethods.ExternalProvider
            ) == 0
            || services.GetService<IReauthenticationProviderCatalog>()
                is not { } catalog
            || !catalog.ProviderIds.Contains(providerId, StringComparer.Ordinal)
        )
        {
            throw Refused(Unavailable);
        }
        AuthenticationRequirements requirements =
            await evaluator.RequirementsAsync(
                login.Subject,
                false,
                login.Assurance,
                TasselliAssurance.NativeClientId(feature.Client),
                ct
            ) ?? throw AuthenticationPolicyEvaluator.Denied();
        if (
            requirements.StepUpAssurance != AuthenticationAssurance.Primary
            || (
                requirements.StepUpMethods & StrongAuthenticationMethods.Primary
            ) == 0
        )
        {
            throw Refused(Unavailable);
        }
        return evaluator;
    }

    // The password reauthentication limits, in their own buckets.
    private static async Task AcquireAsync(
        IServiceProvider services,
        HttpContext http,
        AuthenticationSubject subject,
        DateTimeOffset now
    )
    {
        PasswordCredentialOptions options = services
            .GetRequiredService<IOptions<PasswordCredentialOptions>>()
            .Value;
        List<ActionLimitKey> keys =
        [
            .. options.ReauthSubjectLimits.Select(limit =>
                PasswordCredentialService.Key(
                    "external.reauth",
                    AuthenticationRules.SubjectKey(subject),
                    limit
                )
            ),
        ];
        if (
            PasswordCredentialService.Network(http.GetClientIpPartition()) is
            { } network
        )
        {
            keys.Add(
                PasswordCredentialService.Key(
                    "external.network",
                    AuthenticationRules.Hash(network),
                    options.NetworkLimit
                )
            );
        }
        Result admitted = await services
            .GetRequiredService<IAuthenticationAttemptLimiter>()
            .TryAcquireAsync(keys, now, http.RequestAborted);
        if (admitted.IsFailure)
        {
            throw new StrongAuthenticationException(
                "Authentication.AttemptsExceeded"
            )
            {
                RetryAfterSeconds = PasswordCredentialService.RetryAfter(
                    admitted.Error
                ),
            };
        }
    }

    private static async Task<LoginProviderLink?> LinkAsync(
        IServiceProvider services,
        AuthenticationSubject subject,
        string providerId,
        CancellationToken ct
    )
    {
        ILoginProviderLinks links =
            services.GetRequiredService<ILoginProviderLinks>();
        LoginProviderLink? link;
        try
        {
            link = SupportsFindLink(links)
                ? await links.FindLinkAsync(subject, providerId, ct)
                : throw new NotSupportedException();
        }
        // Start refuses such a port; this covers one registered later or
        // one that refuses at run time.
        catch (NotSupportedException)
        {
            LogLinksUnsupported(
                services
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger(typeof(TasselliOidcReauthentication))
            );
            throw Refused(Unavailable);
        }
        // A link stored with Google's bare issuer compares as the https one
        // the token validation keeps.
        return link is { Issuer.Length: > 0, ExternalSubject.Length: > 0 }
            ? link with
            {
                Issuer = OidcIssuers.Canonical(link.Issuer),
            }
            : null;
    }

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Provider reauthentication refused: the ILoginProviderLinks port does not implement FindLinkAsync."
    )]
    private static partial void LogLinksUnsupported(ILogger logger);

    // Commits the begin's session, client, link and account versions; the
    // context is stored server-side, so this is what the callback rechecks.
    private static string ActionBinding(
        AuthenticationSubject subject,
        Guid sessionId,
        string bindingHash,
        string issuer,
        string externalSubject,
        AuthenticationAccount account
    ) =>
        AuthenticationRules.Hash(
            JsonSerializer.Serialize(
                new
                {
                    flow = "tasselli.oidc.reauthentication.v1",
                    subject = AuthenticationRules.SubjectKey(subject),
                    sessionId,
                    bindingHash,
                    issuer,
                    externalSubject,
                    account.SecurityVersion,
                    account.SessionVersion,
                    account.CredentialVersion,
                }
            )
        );

    private static string TokenHash(string secret) =>
        AuthenticationRules.Hash("oidc-reauthentication:" + secret);

    private static bool Same(string? left, string right) =>
        left is not null
        && CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(left),
            Encoding.UTF8.GetBytes(right)
        );
}

internal sealed record OidcReauthenticationRegistration(
    Func<HttpContext, string, OidcLoginContext, Task> Challenge,
    OidcNativeReauthenticationBegin? BeginNative,
    OidcNativeReauthenticationComplete? CompleteNative
);

// Set by the native completion route: the authority hands the handoff over
// in the same token-authenticated request instead of a cookie.
internal sealed class NativeHandoffSink
{
    internal SessionHttpTransport.ReauthenticationHandoff? Handoff { get; set; }

    internal ExceptionDispatchInfo? Failure { get; set; }
}
