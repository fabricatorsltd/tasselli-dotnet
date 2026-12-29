using System.Collections.Immutable;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.OpenIdConnect;

// Connects an account of a signed-in person by consent, for one feature: the
// public flow of the feature holds it and checks its own request.
internal sealed class ConsentFlow<TState, TGrant>
    where TState : ConsentState
    where TGrant : class, IConsentGrant
{
    private const string StepUpRequired = "Authentication.StepUpRequired";

    // As long as the state and the cookie of the finish together.
    private static readonly TimeSpan IntentLifetime = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan FinishBudget = TimeSpan.FromMinutes(1);

    private readonly IServiceProvider _services;
    private readonly ConsentFeature<TState, TGrant> _feature;
    private readonly ConsentNames _names;
    private readonly ConsentProviders _providers;
    private readonly ConsentCookie<TState> _cookie;
    private readonly IStrongAuthenticationAuthority _authority;
    private readonly IOneTimeIntentStore _intents;
    private readonly TimeProvider _clock;

    internal ConsentFlow(
        ConsentFeature<TState, TGrant> feature,
        ConsentProviders providers,
        IServiceProvider services
    )
    {
        _feature = feature;
        _names = feature.Names;
        _providers = providers;
        _services = services;
        _cookie = services.GetRequiredService<ConsentCookie<TState>>();
        _authority =
            services.GetRequiredService<IStrongAuthenticationAuthority>();
        _intents = services.GetRequiredService<IOneTimeIntentStore>();
        _clock = services.GetRequiredService<TimeProvider>();
    }

    // Null for an id that is none of this feature.
    internal OidcProvider? Provider(string id) => _providers.Find(id);

    // The feature has checked its request and built the state from it.
    internal async Task BeginAsync(
        HttpContext http,
        OidcProvider provider,
        TState request,
        string? loginHint
    )
    {
        // Throws for what this provider does not offer, before anything of the
        // flow exists.
        _ = _feature.Scopes(provider, request);
        OidcLoginBridge.SecureResponse(http);
        RequirePost(http, [provider]);
        AuthenticationActor actor = await ActorAsync(http.RequestAborted);
        RefuseImpersonation(actor);
        await RequireRecentAsync(http, actor);

        DateTimeOffset now = _clock.GetUtcNow().ToUniversalTime();
        TState state = request with
        {
            Id = Guid.NewGuid(),
            Secret = Random(),
            ProviderId = provider.Id,
            Origin = OidcLoginBridge.PublicOrigin(http, provider).AbsoluteUri,
            Authority = actor.Subject!.Authority,
            UserId = actor.Subject.UserId,
            Session = Session(actor),
            Nonce = Random(),
            StartedAt = now,
        };
        await _intents.AddAsync(
            new(
                state.Id,
                _names.IntentPurpose,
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
        ConsentRules.Write(_names, properties, state);
        // A parameter is not part of the state, so the address stays out.
        properties.SetParameter(ConsentRules.LoginHint, loginHint);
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
                $"The {_names.Word} consent challenge did not redirect."
            );
        }
        http.Response.Headers.Remove("Location");
        http.Response.StatusCode = StatusCodes.Status200OK;
        _feature.Metrics.Flow(provider.Id, "begun");
        await http.Response.WriteAsJsonAsync(
            new { authorizationUrl = location },
            http.RequestAborted
        );
    }

    internal async Task FinishAsync(
        HttpContext http,
        CancellationToken cancellationToken
    )
    {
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
        string outcome = ConsentOutcomes.Repeated;
        if (_cookie.IsPresent(http))
        {
            (provider, outcome) = await FinishAsync(
                http,
                actor,
                cancellationToken
            );
        }
        _feature.Metrics.Flow(provider, outcome);
        await http.Response.WriteAsJsonAsync(
            new Dictionary<string, string> { [_names.Word] = outcome },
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
            return (null, Step(null).Failed("cookie", "unreadable"));
        }
        TState state = returned.State;
        ConsentStep step = Step(provider.Id);
        if (
            !Serves(http, provider)
            || state.Origin
                != OidcLoginBridge.PublicOrigin(http, provider).AbsoluteUri
        )
        {
            return (provider.Id, step.Failed("origin", "changed"));
        }
        if (actor.Subject != state.Subject() || Session(actor) != state.Session)
        {
            return (provider.Id, step.Failed("session", "changed"));
        }
        cancellationToken.ThrowIfCancellationRequested();
        // A browser that goes away stops nothing from here on: the code can be
        // used once, and what it gave has to be saved.
        using var budget = new CancellationTokenSource(FinishBudget, _clock);
        try
        {
            if (
                !await _intents.TryConsumeAsync(
                    state.Id,
                    Hash(state.Secret),
                    _names.IntentPurpose,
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
                        ? ConsentOutcomes.Repeated
                        : step.Failed("expired or revoked")
                );
            }
            return (
                provider.Id,
                await ConnectAsync(provider, returned, step, budget.Token)
            );
        }
        catch (Exception error) when (_feature.IsConflict(error))
        {
            return (provider.Id, ConsentOutcomes.TryAgain);
        }
        catch (Exception error)
        {
            // The type alone: a message can name an address or a token.
            return (provider.Id, step.Failed(error.GetType().Name));
        }
    }

    // The row is consumed, so this runs once for each flow. A token that is
    // not saved is dropped and not revoked: at Google a revocation would end
    // the other consents of the account too.
    private async Task<string> ConnectAsync(
        OidcProvider provider,
        ConsentReturn<TState> returned,
        ConsentStep step,
        CancellationToken cancellationToken
    )
    {
        TState state = returned.State;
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
                    new("redirect_uri", ConsentRules.Callback(state, provider)),
                ],
                secret,
                cancellationToken
            );
        if (
            answer.RevealAccessToken() is not { } accessToken
            || answer.RevealIdToken() is not { } idToken
        )
        {
            return step.Failed(answer.Error ?? "without tokens");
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
        ImmutableArray<string> scopes = _feature.Scopes(provider, state);
        if (!Grants(provider.Profile, scopes, answer.Scopes))
        {
            return ConsentOutcomes.MissingPermission;
        }
        if (answer.RevealRefreshToken() is not { } refreshToken)
        {
            return step.Failed("without a refresh token");
        }

        step.Name = "account";
        IConsentGrants<TGrant> grants = _feature.Grants(_services);
        ISecretProtector protector =
            _services.GetRequiredService<ISecretProtector>();
        SecretProtectionScope seal = _feature.Seal.Grant(
            state.ConnectionId,
            state.DatabaseIndex
        );
        TGrant? before = await grants.FindAsync(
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
                return step.Failed("another row");
            }
            if (before.ProtectedPayload is { } payload)
            {
                if (
                    _feature.Seal.Open(protector, seal, payload)
                    is not { } stored
                )
                {
                    return step.Failed("unreadable");
                }
                if (!stored.IsSameAccount(account))
                {
                    return ConsentOutcomes.OtherAccount;
                }
                if (_feature.OtherTarget(stored, state) is { } other)
                {
                    return other;
                }
            }
        }

        step.Name = "address";
        var agreement = new ConsentAgreement<TState>(
            _services,
            provider,
            state,
            principal,
            account,
            scopes,
            accessToken
        );
        ConsentCheck check = await _feature.CheckAsync(
            agreement,
            step,
            cancellationToken
        );
        if (check.Refused is { } refused)
        {
            return refused;
        }

        step.Name = "completion";
        DateTimeOffset now = _clock.GetUtcNow().ToUniversalTime();
        // Above every version this connection ever had, also before a
        // disconnect, so a renewal in progress never matches it.
        long version = Math.Max(now.UtcTicks, (before?.Version ?? 0) + 1);
        if (
            await _feature.CompleteAsync(
                agreement,
                new(
                    check.Address,
                    version,
                    InboxRealtimeGroups.SubjectKey(state.Subject()),
                    now,
                    _feature.Seal.Protect(
                        protector,
                        seal,
                        _feature.Secret(agreement, refreshToken)
                    )
                ),
                cancellationToken
            )
            is not { } grant
        )
        {
            return step.Failed("invalid");
        }

        // A completion that forgot the grant would leave a connection that
        // never works. A renewal can already have raised the version.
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
            ? ConsentOutcomes.Connected
            : step.Failed("missing");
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
                ConsentRules.Claim(principal, "sub")
                    ?? throw ConsentRules.Rejected()
            );
        }
        MicrosoftOidcValidation.ValidateTenantIssuer(
            provider,
            issuer,
            ConsentRules.Claim(principal, "tid") ?? ""
        );
        return
            ConsentRules.Claim(principal, "oid") is { } id
            && Guid.TryParseExact(id, "D", out Guid parsed)
            && parsed != Guid.Empty
            ? new(provider.Id, issuer, id)
            : throw ConsentRules.Rejected();
    }

    // Only the scopes of the feature: Microsoft leaves offline_access out of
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
            throw ConsentRules.Rejected();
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

    // Staff inside the session of someone would attach an account they control
    // to that person.
    private void RefuseImpersonation(AuthenticationActor actor)
    {
        if (actor.Impersonator is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                _names.Action
            );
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

    private ConsentStep Step(string? providerId) =>
        new(_feature, _services, providerId);

    private StrongAuthenticationException SignInRequired() =>
        new("Authentication.Unauthorized")
        {
            MappedError = Kernel.Common.Error.Unauthorized(
                "Authentication.Unauthorized",
                $"Sign in to connect a {_names.Word}."
            ),
        };
}
