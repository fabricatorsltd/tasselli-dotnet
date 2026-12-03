using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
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
/// that began it; POST /reauthentication/external/complete turns it into a
/// Primary step-up proof. Provider amr and acr never count as local MFA.
/// </summary>
public sealed class TasselliOidcReauthenticationAuthority(
    IHttpContextAccessor http
) : IOidcReauthenticationAuthority
{
    public async Task AuthorizeAsync(
        OidcReauthenticationContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        _ = await TasselliOidcReauthentication.AuthorizeAsync(
            Services(),
            context,
            cancellationToken
        );
    }

    public Task CompleteAsync(
        ValidatedOidcReauthentication verification,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(verification);
        return TasselliOidcReauthentication.CompleteAsync(
            http.HttpContext
                ?? throw new InvalidOperationException(
                    "Tasselli provider reauthentication completes only inside the callback request."
                ),
            verification,
            cancellationToken
        );
    }

    private IServiceProvider Services() =>
        http.HttpContext?.RequestServices
        ?? throw new InvalidOperationException(
            "Tasselli provider reauthentication runs only inside a request."
        );
}

public static partial class IdentityEndpoints
{
    /// <summary>
    /// Built-in reauthentication through the OIDC providers registered with
    /// SupportsReauthentication. Registers TasselliOidcReauthenticationAuthority
    /// as IOidcReauthenticationAuthority unless the host registered its own,
    /// and lets MapTasselliIdentity map POST
    /// /reauthentication/external/{providerId}/begin and POST
    /// /reauthentication/external/complete. challenge starts the provider
    /// redirect, for example OidcLoginBridge.BeginAsync with the OidcProvider
    /// of providerId. Requires AddTasselliIdentity, an ILoginProviderLinks
    /// with FindLinkAsync, an IOneTimeIntentStore and an
    /// IAuthenticationAttemptLimiter, checked at start.
    /// </summary>
    public static IServiceCollection AddTasselliIdentityOidcReauthentication(
        this IServiceCollection services,
        Func<HttpContext, string, OidcLoginContext, Task> challenge
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(challenge);
        services.AddHttpContextAccessor();
        services.TryAddScoped<
            IOidcReauthenticationAuthority,
            TasselliOidcReauthenticationAuthority
        >();
        services.TryAddSingleton(
            new OidcReauthenticationRegistration(challenge)
        );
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
            .ValidateOnStart();
        return services;
    }
}

internal static class TasselliOidcReauthentication
{
    internal const string Purpose = "oidc.reauthentication";
    internal const string Unavailable =
        "Authentication.ReauthenticationUnavailable";
    internal const string Rejected = "Authentication.ReauthenticationRejected";

    private const string ContextPrefix = "tasselli.reauthentication:";
    private static readonly TimeSpan HandoffLifetime = TimeSpan.FromMinutes(5);

    // POST /reauthentication/external/{providerId}/begin: the context comes
    // only from the live session and the subject's stored link, never from
    // the body, which carries the return path alone. Returns the provider's
    // authorization URL.
    internal static async Task<string> BeginAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        string providerId,
        string returnPath
    )
    {
        IServiceProvider services = http.RequestServices;
        OidcReauthenticationRegistration registration =
            services.GetRequiredService<OidcReauthenticationRegistration>();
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
        var binding = new OidcReauthenticationContext(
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
        );
        var context = new OidcLoginContext(
            ContextPrefix + providerId,
            OidcLoginPurpose.Reauthenticate,
            returnPath
        )
        {
            Reauthentication = binding,
        };
        try
        {
            await registration.Challenge(http, providerId, context);
        }
        // The bridge refuses with these messages; anything else is a host
        // fault and reaches the exception handler.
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
        // A cross-origin XHR cannot follow the 302 challenge: answer its
        // location as JSON and keep the Set-Cookie headers.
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
        // A context Tasselli did not make, or one whose account changed
        // since begin (a reset, a factor change, a revoke-all), fails here.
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
        );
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
        services
            .GetRequiredService<SessionHttpTransport>()
            .WriteReauthentication(http, handoff);
    }

    // POST /reauthentication/external/complete: the handoff of this session
    // and client, consumed once, becomes a Primary step-up proof whose
    // authentication time is the provider's auth_time.
    internal static async Task<AuthenticationTicket> RedeemAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        StrongAuthenticationService proofs
    )
    {
        IServiceProvider services = http.RequestServices;
        SessionHttpTransport transport =
            services.GetRequiredService<SessionHttpTransport>();
        ReauthenticationHandoff? handoff = transport.ReadReauthentication(http);
        transport.ClearReauthentication(http);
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
                        http.RequestAborted
                    )
            );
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

    // The /state rules for listing a provider, plus a browser session that is
    // not an impersonation.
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
            feature.Client.Profile != SessionProfile.Browser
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
        LoginProviderLink? link = await links.FindLinkAsync(
            subject,
            providerId,
            ct
        );
        return link is { Issuer.Length: > 0, ExternalSubject.Length: > 0 }
            ? link
            : null;
    }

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
    Func<HttpContext, string, OidcLoginContext, Task> Challenge
);
