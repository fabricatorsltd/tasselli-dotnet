using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Diagnostics.Metrics;
using System.Net.Mail;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.OpenIdConnect;

/// <summary>
/// Connects the mailbox of a signed-in person by consent, or a shared one they
/// have rights on. The host maps two POST routes, one that calls BeginAsync and
/// one that calls FinishAsync, and decides in the first who may connect which
/// mailbox. AddTasselliMailboxConsent registers it, one per scope.
/// </summary>
public sealed class MailboxConsentFlow
{
    private const string Action = "tasselli.mailbox-connect";
    private const string Purpose = "mailbox.consent";
    private const string StepUpRequired = "Authentication.StepUpRequired";

    // As long as the state and the cookie of the finish together.
    private static readonly TimeSpan IntentLifetime = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan FinishBudget = TimeSpan.FromMinutes(1);

    private readonly IServiceProvider _services;
    private readonly MailboxProviders _providers;
    private readonly MailboxConsentCookie _cookie;
    private readonly IStrongAuthenticationAuthority _authority;
    private readonly IOneTimeIntentStore _intents;
    private readonly TimeProvider _clock;

    internal MailboxConsentFlow(IServiceProvider services)
    {
        _services = services;
        _providers = services.GetRequiredService<MailboxProviders>();
        _cookie = services.GetRequiredService<MailboxConsentCookie>();
        _authority =
            services.GetRequiredService<IStrongAuthenticationAuthority>();
        _intents = services.GetRequiredService<IOneTimeIntentStore>();
        _clock = services.GetRequiredService<TimeProvider>();
    }

    /// <summary>
    /// Starts the consent for the mailbox of request and answers 200 with {
    /// "authorizationUrl": "..." }, the address the page goes to. Call it from
    /// a POST with a JSON body, after the host has checked that the person may
    /// connect this mailbox. The person needs a recent sign-in by the step-up
    /// policy of the host: the sign-in itself, an elevation window, or a proof
    /// that RequireTasselliAssurance accepted on this route.
    /// AcceptTasselliStepUp alone is not enough. Throws
    /// StrongAuthenticationException when nobody is signed in, the sign-in is
    /// too old or too weak, or the session is an impersonation;
    /// ArgumentException for a request that is not valid, or that wants to read
    /// or a shared mailbox at Google; and InvalidOperationException for a
    /// request that does not come from the site of the provider. The person
    /// comes back to ReturnPath with ?mailbox=finish, denied or failed.
    /// </summary>
    public async Task BeginAsync(
        HttpContext http,
        MailboxConsentRequest request
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(request);
        if (
            !request.IsValid()
            || _providers.Find(request.ProviderId) is not { } provider
        )
        {
            throw new ArgumentException("Invalid mailbox consent request.");
        }
        // Throws for what this provider does not offer, before anything of the
        // flow exists.
        _ = MailboxScopes.For(
            provider.Profile,
            request.Capabilities,
            request.LargeMessages,
            request.SharedMailbox is not null
        );
        OidcLoginBridge.SecureResponse(http);
        RequirePost(http, [provider]);
        AuthenticationActor actor = await ActorAsync(http.RequestAborted);
        RefuseImpersonation(actor);
        await RequireRecentAsync(http, actor);

        DateTimeOffset now = _clock.GetUtcNow().ToUniversalTime();
        var state = new MailboxConsentState(
            Guid.NewGuid(),
            Random(),
            provider.Id,
            OidcLoginBridge.PublicOrigin(http, provider).AbsoluteUri,
            request.ConnectionId,
            request.DatabaseIndex,
            request.ConnectionRevision,
            request.Capabilities,
            request.LargeMessages
                && request.Capabilities.HasFlag(MailCapability.Send),
            actor.Subject!.Authority,
            actor.Subject.UserId,
            Session(actor),
            Random(),
            request.ReturnPath,
            now
        )
        {
            SharedMailbox = OneSpelling(request.SharedMailbox),
        };
        await _intents.AddAsync(
            new(
                state.Id,
                Purpose,
                actor.Subject,
                actor.SecurityVersion ?? 0,
                Hash(state.Secret),
                now,
                now + IntentLifetime
            ),
            http.RequestAborted
        );
        // Set here, or the handler keeps the address of this request.
        var properties = new AuthenticationProperties { RedirectUri = "/" };
        state.Write(properties);
        // A parameter is not part of the state, so the address stays out.
        properties.SetParameter(
            MailboxConsentScheme.LoginHint,
            request.LoginHint
        );
        await http.ChallengeAsync(provider.Scheme, properties);
        // The page calls with fetch, which cannot follow a redirect to the
        // provider: its address goes in the answer, the cookies stay.
        if (
            http.Response.StatusCode != StatusCodes.Status302Found
            || http.Response.Headers.Location.ToString()
                is not { Length: > 0 } location
        )
        {
            throw new InvalidOperationException(
                "The mailbox consent challenge did not redirect."
            );
        }
        http.Response.Headers.Remove("Location");
        http.Response.StatusCode = StatusCodes.Status200OK;
        MailboxConsentTelemetry.Count(provider.Id, "begun");
        await http.Response.WriteAsJsonAsync(
            new { authorizationUrl = location },
            http.RequestAborted
        );
    }

    /// <summary>
    /// Finishes the consent the person came back from. Call it from a POST with
    /// a JSON body, as soon as the page finds ?mailbox=finish and has renewed
    /// its session. Answers 200 with { "mailbox": "..." }: connected;
    /// missing-permission, when the person left out a permission;
    /// other-account, when the mailbox has a consent of another account;
    /// other-mailbox, when it has one of the same account for another mailbox,
    /// shared or their own; no-access, when the person cannot open the shared
    /// mailbox; try-again, when access to this account is being ended, for up
    /// to two minutes, or Microsoft did not answer about the account or the
    /// shared mailbox; repeated, when this flow was already finished or there
    /// is none, as after a reload: read the mailbox again for some seconds; or
    /// failed. Throws StrongAuthenticationException when nobody is signed in or
    /// the session is an impersonation, and InvalidOperationException for a
    /// request from another site. cancellationToken stops only the checks: once
    /// the flow is taken, it goes on for up to a minute without the browser.
    /// </summary>
    public async Task FinishAsync(
        HttpContext http,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        OidcLoginBridge.SecureResponse(http);
        RequirePost(http, _providers.Providers);
        // Without a session the cookie stays: the page can renew it and post
        // again.
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        // From here the cookie goes whatever happens, also when the host
        // clears the response to answer an exception.
        http.Response.OnStarting(() =>
        {
            _cookie.Delete(http);
            return Task.CompletedTask;
        });
        RefuseImpersonation(actor);
        string? provider = null;
        string outcome = MailboxConsentOutcomes.Repeated;
        if (MailboxConsentCookie.IsPresent(http))
        {
            (provider, outcome) = await FinishAsync(
                http,
                actor,
                cancellationToken
            );
        }
        MailboxConsentTelemetry.Count(provider, outcome);
        await http.Response.WriteAsJsonAsync(
            new { mailbox = outcome },
            CancellationToken.None
        );
    }

    private async Task<(string? Provider, string Outcome)> FinishAsync(
        HttpContext http,
        AuthenticationActor actor,
        CancellationToken cancellationToken
    )
    {
        if (
            _cookie.Read(http) is not { } returned
            || _providers.Find(returned.State.ProviderId) is not { } provider
        )
        {
            return (null, Failed(null, "cookie", "unreadable"));
        }
        MailboxConsentState state = returned.State;
        if (
            !Serves(http, provider)
            || state.Origin
                != OidcLoginBridge.PublicOrigin(http, provider).AbsoluteUri
        )
        {
            return (provider.Id, Failed(provider.Id, "origin", "changed"));
        }
        if (actor.Subject != state.Subject() || Session(actor) != state.Session)
        {
            return (provider.Id, Failed(provider.Id, "session", "changed"));
        }
        cancellationToken.ThrowIfCancellationRequested();
        // A browser that goes away stops nothing from here on: the code can be
        // used once, and what it gave has to be saved.
        using var budget = new CancellationTokenSource(FinishBudget, _clock);
        var step = new Step();
        try
        {
            if (
                !await _intents.TryConsumeAsync(
                    state.Id,
                    Hash(state.Secret),
                    Purpose,
                    actor.SecurityVersion ?? 0,
                    _clock.GetUtcNow(),
                    budget.Token
                )
            )
            {
                return (
                    provider.Id,
                    await _intents.FindAsync(state.Id, budget.Token)
                        is { ConsumedAt: not null }
                        ? MailboxConsentOutcomes.Repeated
                        : Failed(provider.Id, "flow", "expired or revoked")
                );
            }
            return (
                provider.Id,
                await ConnectAsync(provider, returned, step, budget.Token)
            );
        }
        catch (MailboxConsentConflictException)
        {
            return (provider.Id, MailboxConsentOutcomes.TryAgain);
        }
        catch (Exception error)
        {
            // The type alone: a message can name an address or a token.
            return (
                provider.Id,
                Failed(provider.Id, step.Name, error.GetType().Name)
            );
        }
    }

    // The row is consumed, so this runs once for each flow. A token that is
    // not saved is dropped and not revoked: at Google a revocation would end
    // the other consents of the account too.
    private async Task<string> ConnectAsync(
        OidcProvider provider,
        MailboxConsentReturn returned,
        Step step,
        CancellationToken cancellationToken
    )
    {
        MailboxConsentState state = returned.State;
        step.Name = "secret";
        string secret = await ProviderTokenRevocation.FixedSecretAsync(
            _services.GetService<IOidcClientSecretSource>(),
            provider.Id,
            provider.ClientId,
            provider.ClientId,
            cancellationToken
        );
        step.Name = "code";
        MailboxTokenAnswer answer = await _services
            .GetRequiredService<MailboxTokenEndpoint>()
            .PostAsync(
                provider,
                provider.MicrosoftTenantId ?? "",
                [
                    new("grant_type", "authorization_code"),
                    new("code", returned.Code),
                    new("code_verifier", returned.Verifier),
                    new(
                        "redirect_uri",
                        MailboxConsentScheme.Callback(state, provider)
                    ),
                ],
                secret,
                cancellationToken
            );
        if (
            answer.RevealAccessToken() is not { } accessToken
            || answer.RevealIdToken() is not { } idToken
        )
        {
            return Failed(
                provider.Id,
                step.Name,
                answer.Error ?? "without tokens"
            );
        }
        step.Name = "id-token";
        (ClaimsPrincipal principal, string issuer) = await _services
            .GetRequiredService<OidcNativeTokenValidator>()
            .ValidateRedeemedAsync(
                provider,
                provider.ClientId,
                idToken,
                state.Nonce,
                nonceRequired: true,
                cancellationToken
            );
        ProviderAccountKey account = Account(provider, principal, issuer);
        ImmutableArray<string> scopes = MailboxScopes.For(
            provider.Profile,
            state.Capabilities,
            state.LargeMessages,
            state.SharedMailbox is not null
        );
        if (!Grants(provider.Profile, scopes, answer.Scopes))
        {
            return MailboxConsentOutcomes.MissingPermission;
        }
        if (answer.RevealRefreshToken() is not { } refreshToken)
        {
            return Failed(provider.Id, step.Name, "without a refresh token");
        }

        step.Name = "account";
        IMailboxGrantStore grants =
            _services.GetRequiredService<IMailboxGrantStore>();
        ISecretProtector protector =
            _services.GetRequiredService<ISecretProtector>();
        SecretProtectionScope seal = MailboxGrantSeal.Grant(
            state.ConnectionId,
            state.DatabaseIndex
        );
        MailboxGrant? before = await grants.FindAsync(
            state.ConnectionId,
            state.DatabaseIndex,
            cancellationToken
        );
        // A consent that ended counts too. One without a payload is that of an
        // erased person, and one that cannot be read refuses: nobody can say
        // whose it was.
        if (before is not null)
        {
            if (
                !before.IsValid()
                || !before.IsFor(state.ConnectionId, state.DatabaseIndex)
            )
            {
                return Failed(provider.Id, step.Name, "another row");
            }
            if (before.ProtectedPayload is { } payload)
            {
                if (
                    MailboxGrantSeal.Open(protector, seal, payload)
                    is not { } stored
                )
                {
                    return Failed(provider.Id, step.Name, "unreadable");
                }
                if (!stored.IsSameAccount(account))
                {
                    return MailboxConsentOutcomes.OtherAccount;
                }
                // The host's cursors, folders and queued mail belong to the
                // mailbox it had.
                if (!stored.IsSameMailbox(state.SharedMailbox))
                {
                    return MailboxConsentOutcomes.OtherMailbox;
                }
            }
        }

        step.Name = "address";
        bool google = provider.Profile == OidcProviderProfile.Google;
        int? status = 200;
        string? address = null;
        if (google)
        {
            address = Address(principal);
        }
        else
        {
            try
            {
                (status, address) = await MailboxProfile.AddressAsync(
                    _services.GetRequiredService<FixedRevocationTransport>(),
                    accessToken,
                    account.Subject,
                    cancellationToken
                );
            }
            catch (Exception error)
                when (error
                        is HttpRequestException
                            or OperationCanceledException
                    && !cancellationToken.IsCancellationRequested
                )
            {
                status = null;
            }
        }
        if (status != 200)
        {
            return Unanswered(provider, step, status);
        }
        if (state.SharedMailbox is { } shared)
        {
            if (address is null)
            {
                return Failed(provider.Id, step.Name, "missing");
            }
            if (
                await RefuseAccessAsync(
                    provider,
                    state,
                    shared,
                    accessToken,
                    step,
                    cancellationToken
                ) is
                { } refused
            )
            {
                return refused;
            }
            address = shared;
        }
        if (
            !MailAddress.TryCreate(address, out MailAddress? parsed)
            || parsed.Address != address
        )
        {
            return Failed(provider.Id, step.Name, "missing");
        }

        step.Name = "completion";
        DateTimeOffset now = _clock.GetUtcNow().ToUniversalTime();
        var grant = new MailboxGrant(
            state.ConnectionId,
            state.DatabaseIndex,
            // Above every version this connection ever had, also before a
            // disconnect, so a renewal in progress never matches it.
            Math.Max(now.UtcTicks, (before?.Version ?? 0) + 1),
            provider.Id,
            InboxRealtimeGroups.SubjectKey(state.Subject()),
            state.Capabilities,
            state.LargeMessages,
            now,
            null,
            MailboxGrantSeal.Protect(
                protector,
                seal,
                new(
                    account,
                    provider.ClientId,
                    scopes,
                    refreshToken,
                    state.SharedMailbox
                )
            )
        );
        var consent = new MailboxConsent(
            state.ConnectionId,
            state.DatabaseIndex,
            state.ConnectionRevision,
            state.Subject(),
            account,
            google ? MailProvider.Gmail : MailProvider.MicrosoftGraph,
            google ? address : state.SharedMailbox ?? account.Subject,
            address,
            state.Capabilities,
            state.StartedAt,
            grant
        );
        if (!consent.IsValid())
        {
            return Failed(provider.Id, step.Name, "invalid");
        }
        await _services
            .GetRequiredService<IMailboxConsentCompletion>()
            .CompleteAsync(consent, cancellationToken);

        // A completion that forgot the grant would leave a mailbox that never
        // sends. A renewal can already have raised the version.
        step.Name = "stored grant";
        return
            await grants.FindAsync(
                state.ConnectionId,
                state.DatabaseIndex,
                cancellationToken
            )
                is { EndedAt: null } after
            && after.IsFor(state.ConnectionId, state.DatabaseIndex)
            && after.Version >= grant.Version
            ? MailboxConsentOutcomes.Connected
            : Failed(provider.Id, step.Name, "missing");
    }

    // Cursors and keys of the reader compare the mailbox exactly.
    [SuppressMessage(
        "Globalization",
        "CA1308:Normalize strings to uppercase",
        Justification = "An address is written in lowercase."
    )]
    private static string? OneSpelling(string? address) =>
        address?.ToLowerInvariant();

    // Microsoft said neither yes nor no.
    private string Unanswered(OidcProvider provider, Step step, int? status)
    {
        string failed = Failed(
            provider.Id,
            step.Name,
            status is { } code ? $"HTTP {code}" : "no answer"
        );
        return status is null or 408 or 429 or >= 500
            ? MailboxConsentOutcomes.TryAgain
            : failed;
    }

    // Null when the person can open the shared mailbox, or when nothing asked
    // for would let the token try.
    private async Task<string?> RefuseAccessAsync(
        OidcProvider provider,
        MailboxConsentState state,
        string sharedMailbox,
        string accessToken,
        Step step,
        CancellationToken cancellationToken
    )
    {
        if (
            !state.LargeMessages
            && !MailboxCapabilities.NeedReading(state.Capabilities)
        )
        {
            return null;
        }
        step.Name = "access";
        int? status = await SharedMailboxAccess.StatusAsync(
            _services.GetRequiredService<FixedRevocationTransport>(),
            accessToken,
            sharedMailbox,
            cancellationToken
        );
        return status switch
        {
            200 => null,
            403 or 404 => MailboxConsentOutcomes.NoAccess,
            _ => Unanswered(provider, step, status),
        };
    }

    // The issuer with the directory and the oid for Microsoft, whose sub is
    // another one for each client; the https issuer and sub for Google.
    private static ProviderAccountKey Account(
        OidcProvider provider,
        ClaimsPrincipal principal,
        string issuer
    )
    {
        if (provider.Profile == OidcProviderProfile.Google)
        {
            return new(
                provider.Id,
                OidcIssuers.Canonical(issuer),
                Claim(principal, "sub") ?? throw MailboxConsentScheme.Rejected()
            );
        }
        MicrosoftOidcValidation.ValidateTenantIssuer(
            provider,
            issuer,
            Claim(principal, "tid") ?? ""
        );
        return
            Claim(principal, "oid") is { } id
            && Guid.TryParseExact(id, "D", out Guid parsed)
            && parsed != Guid.Empty
            ? new(provider.Id, issuer, id)
            : throw MailboxConsentScheme.Rejected();
    }

    private static string? Address(ClaimsPrincipal principal) =>
        bool.TryParse(Claim(principal, "email_verified"), out bool verified)
        && verified
            ? Claim(principal, "email")
            : null;

    private static string? Claim(ClaimsPrincipal principal, string type)
    {
        Claim[] claims = [.. principal.FindAll(type)];
        return claims.Length switch
        {
            0 => null,
            1 => claims[0].Value,
            _ => throw MailboxConsentScheme.Rejected(),
        };
    }

    // Only the scopes of the mailbox: Microsoft leaves offline_access out of
    // its answer and Google gives email another name, and the tokens prove
    // those. No scope in the answer means all of them (RFC 6749, 5.1).
    private static bool Grants(
        OidcProviderProfile profile,
        IEnumerable<string> asked,
        IEnumerable<string>? granted
    )
    {
        if (granted is null)
        {
            return true;
        }
        IEnumerable<string> needed = asked.Where(scope =>
            scope is not ("openid" or "profile" or "email" or "offline_access")
        );
        if (profile == OidcProviderProfile.Google)
        {
            return needed.All(scope =>
                granted.Contains(scope, StringComparer.Ordinal)
            );
        }
        const string graph = "https://graph.microsoft.com/";
        var given = granted
            .Select(scope =>
                scope.StartsWith(graph, StringComparison.OrdinalIgnoreCase)
                    ? scope[graph.Length..]
                    : scope
            )
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        return needed.All(given.Contains);
    }

    private static void RequirePost(
        HttpContext http,
        IEnumerable<OidcProvider> providers
    )
    {
        if (
            !HttpMethods.IsPost(http.Request.Method)
            || !http.Request.HasJsonContentType()
            || http.Request.Headers.Origin.Count != 1
            || !providers.Any(provider => Serves(http, provider))
        )
        {
            throw MailboxConsentScheme.Rejected();
        }
    }

    // The request came from a page of the site it was sent to, and that is one
    // of the provider's: the rules of OidcLoginBridge.PublicOrigin, as a
    // question.
    private static bool Serves(HttpContext http, OidcProvider provider) =>
        http.Request.IsHttps
        && (http.Request.PathBase.Value ?? "") == provider.PublicPathBase
        && provider
            .AdditionalPublicOrigins.Prepend(provider.PublicOrigin)
            .Any(origin =>
                string.Equals(
                    http.Request.Host.Value,
                    origin.Authority,
                    StringComparison.OrdinalIgnoreCase
                )
                && http.Request.Headers.Origin.ToString()
                    == origin.GetLeftPart(UriPartial.Authority)
            );

    private async Task<AuthenticationActor> ActorAsync(
        CancellationToken cancellationToken
    )
    {
        AuthenticationActor actor;
        try
        {
            actor = await _authority.GetActorAsync(cancellationToken);
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.AccessDenied")
        {
            // What the authority of Tasselli says without a session.
            throw SignInRequired();
        }
        return
            NotificationKeys.IsSubject(actor.Subject)
            && !string.IsNullOrWhiteSpace(actor.SessionBinding)
            ? actor
            : throw SignInRequired();
    }

    // Staff inside the session of someone would attach a mailbox they control
    // to that person.
    private static void RefuseImpersonation(AuthenticationActor actor)
    {
        if (actor.Impersonator is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(Action);
        }
    }

    // StrongAuthenticationService.RequireCurrentAssuranceAsync, which this
    // package cannot call: the sign-in and the elevation window are judged each
    // on its own, by the step-up policy of the host.
    private async Task RequireRecentAsync(
        HttpContext http,
        AuthenticationActor actor
    )
    {
        // The assurance wrapper of the route has asked that very question, and
        // only it knows of a proof sent with this request.
        if (http.Features.Get<IAssuranceVerifiedFeature>() is not null)
        {
            return;
        }
        AuthenticationPolicy policy = await _authority.AuthorizeAsync(
            actor,
            actor.Subject,
            AuthenticationOperation.StepUp,
            http.RequestAborted
        );
        TimeSpan age = policy.MaximumAuthenticationAge;
        if (
            age <= TimeSpan.Zero
            || age > TimeSpan.FromDays(1)
            || !Enum.IsDefined(policy.RequiredAssurance)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidPolicy"
            );
        }
        DateTimeOffset now = _clock.GetUtcNow();
        bool Recent(DateTimeOffset at) => at <= now && now - at <= age;
        bool recent = actor.AuthenticatedAt is { } at && Recent(at);
        if (
            recent && Meets(actor.Assurance, policy.RequiredAssurance)
            || actor.Elevation is { } elevation
                && Recent(elevation.AuthenticatedAt)
                && now < elevation.ExpiresAt
                && elevation.Method != StrongAuthenticationMethods.None
                && (policy.Methods & elevation.Method) == elevation.Method
                && elevation.Assurance
                    is not (
                        AuthenticationAssurance.None
                        or AuthenticationAssurance.Recovery
                    )
                && Meets(elevation.Assurance, policy.RequiredAssurance)
                && elevation.SecurityVersion == actor.SecurityVersion
        )
        {
            return;
        }
        throw new StrongAuthenticationException(
            recent || await CanStepUpAsync(actor, policy, http.RequestAborted)
                ? StepUpRequired
                : "Authentication.ReauthenticationRequired"
        );
    }

    // A step-up helps only someone with a factor the policy takes; the others
    // give their password or sign in again. Without the store nobody knows.
    private async Task<bool> CanStepUpAsync(
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        CancellationToken cancellationToken
    )
    {
        if (_services.GetService<IStrongAuthenticationStore>() is not { } store)
        {
            return true;
        }
        AuthenticationAccount? account = await store.ReadAsync(
            actor.Subject!,
            cancellationToken
        );
        StrongAuthenticationMethods held = StrongAuthenticationMethods.None;
        if (account?.Totp is not null)
        {
            held |= StrongAuthenticationMethods.Totp;
        }
        if (account?.Passkeys.IsEmpty == false)
        {
            held |= StrongAuthenticationMethods.Passkey;
        }
        return policy.AllowStepUpFromExistingSession
            && (policy.Methods & held) != StrongAuthenticationMethods.None;
    }

    // As AuthenticationRules.Meets.
    private static bool Meets(
        AuthenticationAssurance actual,
        AuthenticationAssurance required
    ) =>
        required == AuthenticationAssurance.None
        || actual >= required
            && (
                actual != AuthenticationAssurance.Recovery
                || required == AuthenticationAssurance.Recovery
            );

    // The binding names the browser, which can hold another session later.
    private static string Session(AuthenticationActor actor) =>
        Hash(actor.SessionBinding + "\0" + actor.SessionId?.ToString("D"));

    private static string Random() =>
        Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

    private static string Hash(string value) =>
        Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(value))
        );

    private string Failed(string? providerId, string step, string reason)
    {
        MailboxConsentTelemetry.Failed(_services, providerId, step, reason);
        return MailboxConsentOutcomes.Failed;
    }

    private static StrongAuthenticationException SignInRequired() =>
        new("Authentication.Unauthorized")
        {
            MappedError = Kernel.Common.Error.Unauthorized(
                "Authentication.Unauthorized",
                "Sign in to connect a mailbox."
            ),
        };

    // Where a finish stands, for the log of one that throws.
    private sealed class Step
    {
        public string Name { get; set; } = "flow";
    }
}

// The words the page reads: the first three from the query, the rest from the
// answer of the finish.
internal static class MailboxConsentOutcomes
{
    internal const string Finish = "finish";
    internal const string Denied = "denied";
    internal const string Failed = "failed";
    internal const string Connected = "connected";
    internal const string MissingPermission = "missing-permission";
    internal const string OtherAccount = "other-account";
    internal const string OtherMailbox = "other-mailbox";
    internal const string NoAccess = "no-access";
    internal const string TryAgain = "try-again";
    internal const string Repeated = "repeated";

    // Counted only: a callback of another browser gets a refusal.
    internal const string Rejected = "rejected";
}

internal static partial class MailboxConsentTelemetry
{
    private static readonly Counter<long> Flows =
        MailTelemetry.Meter.CreateCounter<long>(
            "tasselli.mail.mailbox.flows",
            description: "Flows that connect a mailbox, by provider and outcome."
        );

    internal static void Count(string? providerId, string outcome) =>
        Flows.Add(
            1,
            new KeyValuePair<string, object?>(
                "provider",
                providerId ?? "unknown"
            ),
            new KeyValuePair<string, object?>("outcome", outcome)
        );

    internal static void Failed(
        IServiceProvider services,
        string? providerId,
        string step,
        string reason
    )
    {
        if (
            services
                .GetService<ILoggerFactory>()
                ?.CreateLogger<MailboxConsentFlow>() is
            { } logger
        )
        {
            LogFailed(logger, providerId ?? "unknown", step, reason);
        }
    }

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "A mailbox at {ProviderId} was not connected: {Step}, {Reason}."
    )]
    private static partial void LogFailed(
        ILogger logger,
        string providerId,
        string step,
        string reason
    );
}
