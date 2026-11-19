using Fabricators.Application.Security.StrongAuthentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Fabricators.Authentication;

public sealed class InteractiveSessionOptions
{
    public string Authority { get; set; } = "";
    public string ApplicationId { get; set; } = "";
    public TimeSpan AccessLifetime { get; set; } = TimeSpan.FromMinutes(5);
    public TimeSpan RefreshLifetime { get; set; } = TimeSpan.FromDays(14);
    public TimeSpan AbsoluteLifetime { get; set; } = TimeSpan.FromDays(30);
    public TimeSpan RetryWindow { get; set; } = TimeSpan.FromSeconds(30);
    public int MaximumSessions { get; set; } = 10;

    public bool IsValid() =>
        !string.IsNullOrWhiteSpace(Authority)
        && Authority.Length <= 128
        && !Authority.Any(char.IsControl)
        && !string.IsNullOrWhiteSpace(ApplicationId)
        && ApplicationId.Length <= 128
        && !ApplicationId.Any(char.IsControl)
        && AccessLifetime >= TimeSpan.FromSeconds(30)
        && AccessLifetime <= TimeSpan.FromMinutes(15)
        && RefreshLifetime >= AccessLifetime
        && RefreshLifetime <= AbsoluteLifetime
        && AbsoluteLifetime >= TimeSpan.FromMinutes(1)
        && AbsoluteLifetime <= TimeSpan.FromDays(90)
        && RetryWindow >= TimeSpan.FromSeconds(1)
        && RetryWindow <= TimeSpan.FromMinutes(1)
        && MaximumSessions is >= 1 and <= 100;
}

public sealed class InteractiveSessionService(
    IInteractiveSessionStore store,
    ISessionPrincipalSource principals,
    IOptions<InteractiveSessionOptions> configured,
    TimeProvider clock
)
{
    private readonly InteractiveSessionOptions _options =
        configured.Value.IsValid()
            ? configured.Value
            : throw new OptionsValidationException(
                nameof(InteractiveSessionOptions),
                typeof(InteractiveSessionOptions),
                ["Invalid session configuration."]
            );

    public Task<SessionGrant> LoginAsync(
        AuthenticationSubject subject,
        string proof,
        string requestId,
        SessionClient client,
        CancellationToken cancellationToken = default
    ) =>
        LoginWithInformationAsync(
            subject,
            proof,
            requestId,
            client,
            null,
            cancellationToken
        );

    public async Task<SessionGrant> LoginWithInformationAsync(
        AuthenticationSubject subject,
        string proof,
        string requestId,
        SessionClient client,
        SessionLoginInformation? loginInformation,
        CancellationToken cancellationToken = default
    )
    {
        ValidateClient(client);
        SessionRules.ValidateLoginInformation(
            loginInformation,
            clock.GetUtcNow()
        );
        SessionPrincipal principal = await PrincipalAsync(
            subject,
            cancellationToken
        );
        SessionGrant grant = await store.StartSessionAsync(
            new(
                subject,
                _options.ApplicationId,
                client,
                SecretHash(proof),
                SecretHash(requestId),
                NewCredentials(),
                principal.Policy,
                clock.GetUtcNow(),
                _options.AccessLifetime,
                _options.RefreshLifetime,
                _options.AbsoluteLifetime,
                _options.RetryWindow,
                _options.MaximumSessions
            )
            {
                LoginInformation = loginInformation,
                Restriction = principal.Restriction,
            },
            cancellationToken
        );
        // A store that drops the restriction must not yield a full session.
        if (
            principal.Restriction is { } requested
            && (
                grant.Session.Restriction is null
                || grant.Session.AbsoluteExpiresAt
                    > grant.Session.CreatedAt + requested.MaximumLifetime
            )
        )
        {
            await store.RevokeSessionAsync(
                grant.Session,
                grant.Session.Id,
                clock.GetUtcNow(),
                false,
                cancellationToken
            );
            throw Invalid();
        }
        return grant;
    }

    public async Task<SessionGrant> RefreshAsync(
        string token,
        string requestId,
        SessionClient client,
        CancellationToken cancellationToken = default
    )
    {
        ValidateClient(client);
        string hash = SecretHash(token);
        SessionState state = await store.ReadSessionAsync(
            hash,
            true,
            _options.ApplicationId,
            client,
            clock.GetUtcNow(),
            cancellationToken
        ) ?? throw Invalid();
        SessionPrincipal principal = await PrincipalAsync(
            state.Authentication.Subject,
            cancellationToken
        );
        SessionGrant grant = await store.RefreshSessionAsync(
            new(
                hash,
                SecretHash(requestId),
                _options.ApplicationId,
                client,
                NewCredentials(),
                principal.Policy,
                clock.GetUtcNow(),
                _options.AccessLifetime,
                _options.RefreshLifetime,
                _options.RetryWindow
            ),
            cancellationToken
        ) ?? throw Invalid();
        return grant with
        {
            Session = Elevated(
                Restrict(grant.Session, principal),
                principal.Policy
            ),
        };
    }

    public async Task<SessionIdentity> AuthenticateAsync(
        string token,
        SessionClient client,
        CancellationToken cancellationToken = default
    )
    {
        ValidateClient(client);
        SessionState state = await store.ReadSessionAsync(
            SecretHash(token),
            false,
            _options.ApplicationId,
            client,
            clock.GetUtcNow(),
            cancellationToken
        ) ?? throw Invalid();
        SessionPrincipal principal = await PrincipalAsync(
            state.Authentication.Subject,
            cancellationToken
        );
        SessionRules.RequirePolicy(
            state.Authentication,
            principal.Policy,
            clock.GetUtcNow()
        );
        return new(
            Elevated(Restrict(state, principal), principal.Policy),
            principal.Roles
        );
    }

    /// <summary>Consumes a fresh step-up proof bound to this session and opens an elevation window. Requires SessionPolicy.ElevationLifetime and a store that implements ElevateSessionAsync, otherwise Authentication.ElevationUnavailable; recovery proofs never elevate.</summary>
    public async Task<SessionState> ElevateAsync(
        string accessToken,
        SessionClient client,
        string proof,
        CancellationToken cancellationToken = default
    )
    {
        AuthenticationRules.Text(proof, 128);
        SessionIdentity identity = await AuthenticateAsync(
            accessToken,
            client,
            cancellationToken
        );
        identity.RequireUnrestricted();
        SessionPrincipal principal = await PrincipalAsync(
            identity.Session.Authentication.Subject,
            cancellationToken
        );
        // The principal is read again here, so a restriction added since
        // AuthenticateAsync must stop the request before the proof is consumed.
        if (principal.Restriction is not null)
        {
            throw new StrongAuthenticationException(
                "Authentication.SessionRestricted"
            );
        }
        if (principal.Policy.ElevationLifetime is null)
        {
            throw new StrongAuthenticationException(
                "Authentication.ElevationUnavailable"
            );
        }
        SessionState state;
        try
        {
            state = await store.ElevateSessionAsync(
                new(
                    identity.Session,
                    client,
                    AuthenticationRules.Hash(proof),
                    principal.Policy,
                    clock.GetUtcNow()
                ),
                cancellationToken
            );
        }
        catch (NotSupportedException)
        {
            throw new StrongAuthenticationException(
                "Authentication.ElevationUnavailable"
            );
        }
        return Elevated(Restrict(state, principal), principal.Policy);
    }

    /// <summary>Trusted transition after the product has cleared the restriction condition; the session keeps its capped lifetime. An actorKey, when given, is recorded on the audit row.</summary>
    public async Task<bool> LiftRestrictionAsync(
        string accessToken,
        SessionClient client,
        string? actorKey = null,
        CancellationToken cancellationToken = default
    )
    {
        if (actorKey is not null)
        {
            AuthenticationRules.ActorKey(actorKey);
        }
        SessionIdentity identity = await AuthenticateAsync(
            accessToken,
            client,
            cancellationToken
        );
        SessionPrincipal principal = await PrincipalAsync(
            identity.Session.Authentication.Subject,
            cancellationToken
        );
        if (principal.Restriction is not null)
        {
            throw new StrongAuthenticationException(
                "Authentication.SessionRestricted"
            );
        }
        return await store.LiftSessionRestrictionAsync(
            identity.Session,
            clock.GetUtcNow(),
            actorKey,
            cancellationToken
        );
    }

    public async Task LogoutAsync(
        string refreshToken,
        SessionClient client,
        CancellationToken cancellationToken = default
    )
    {
        ValidateClient(client);
        SessionState? state = await store.ReadSessionAsync(
            SecretHash(refreshToken),
            true,
            _options.ApplicationId,
            client,
            clock.GetUtcNow(),
            cancellationToken
        );
        if (state is not null)
        {
            await store.RevokeSessionAsync(
                state,
                state.Id,
                clock.GetUtcNow(),
                false,
                cancellationToken
            );
        }
    }

    public async Task RevokeAsync(
        string accessToken,
        SessionClient client,
        Guid? target = null,
        bool all = false,
        CancellationToken cancellationToken = default
    )
    {
        SessionIdentity identity = await AuthenticateAsync(
            accessToken,
            client,
            cancellationToken
        );
        identity.RequireUnrestricted();
        await RequireRevocationAsync(identity, false, all, cancellationToken);
        await store.RevokeSessionAsync(
            identity.Session,
            target ?? identity.Session.Id,
            clock.GetUtcNow(),
            all,
            cancellationToken
        );
    }

    public async Task RevokeOtherSessionsAsync(
        string accessToken,
        SessionClient client,
        CancellationToken cancellationToken = default
    )
    {
        SessionIdentity identity = await AuthenticateAsync(
            accessToken,
            client,
            cancellationToken
        );
        identity.RequireUnrestricted();
        await RequireRevocationAsync(identity, true, false, cancellationToken);
        await store.RevokeOtherSessionsAsync(
            identity.Session,
            clock.GetUtcNow(),
            cancellationToken
        );
    }

    public static string NewRequestId() => AuthenticationRules.Token();

    private async Task RequireRevocationAsync(
        SessionIdentity identity,
        bool others,
        bool all,
        CancellationToken token
    )
    {
        SessionPrincipal principal = await PrincipalAsync(
            identity.Session.Authentication.Subject,
            token
        );
        SessionRules.RequirePolicy(
            identity.Session.Authentication,
            principal.Policy,
            clock.GetUtcNow()
        );
        SessionRevocationPolicy policy = principal.Policy.Revocation
            ?? SessionRevocationPolicy.Default;
        if (
            others ? !policy.AllowOthers
            : all ? !policy.AllowAll
            : !policy.AllowIndividual
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.RevocationDenied"
            );
        }
        identity.RequireAssurance(
            policy.RequiredAssurance,
            policy.MaximumAuthenticationAge,
            clock.GetUtcNow()
        );
    }

    private async Task<SessionPrincipal> PrincipalAsync(
        AuthenticationSubject subject,
        CancellationToken token
    )
    {
        if (subject.Authority != _options.Authority)
        {
            throw Invalid();
        }
        SessionPrincipal? value = await principals.ResolveAsync(
            subject,
            _options.ApplicationId,
            token
        );
        if (
            value is null
            || value.Subject != subject
            || value.Roles.IsDefault
            || value.Roles.Length > 100
            || value.Roles.Any(role =>
                string.IsNullOrWhiteSpace(role) || role.Length > 128
            )
        )
        {
            throw Invalid();
        }
        SessionRules.ValidatePolicy(value.Policy);
        SessionRules.ValidateRestriction(value.Restriction);
        return value;
    }

    private SessionState Restrict(
        SessionState state,
        SessionPrincipal principal
    )
    {
        if (
            state.Restriction is { } stored
            && (
                !Enum.IsDefined(stored.Kind)
                || stored.ExpiresAt <= clock.GetUtcNow()
            )
        )
        {
            throw Invalid();
        }
        return state.Restriction is null && principal.Restriction is { } added
            ? state with
            {
                Restriction = new(added.Kind, state.AbsoluteExpiresAt),
            }
            : state;
    }

    // Applies the current policy to a stored window: it can shorten or drop
    // the elevation, never extend it.
    private SessionState Elevated(SessionState state, SessionPolicy policy)
    {
        if (state.Elevation is not { } elevation)
        {
            return state;
        }
        DateTimeOffset now = clock.GetUtcNow();
        DateTimeOffset until =
            policy.ElevationLifetime is { } lifetime
            && elevation.AuthenticatedAt + lifetime < elevation.ExpiresAt
                ? elevation.AuthenticatedAt + lifetime
                : elevation.ExpiresAt;
        return
            state.Restriction is null
            && policy.ElevationLifetime is not null
            && (policy.Methods & elevation.Method) == elevation.Method
            && elevation.AuthenticatedAt <= now
            && until > now
            ? state with
            {
                Elevation = elevation with { ExpiresAt = until },
            }
            : state with
            {
                Elevation = null,
            };
    }

    private static void ValidateClient(SessionClient client)
    {
        if (!Enum.IsDefined(client.Profile))
        {
            throw Invalid();
        }
        AuthenticationRules.Text(client.ClientId, 128);
        SecretHash(client.Binding);
    }

    private static SessionCredentials NewCredentials() =>
        new(
            AuthenticationRules.Token(),
            AuthenticationRules.Token(),
            AuthenticationRules.Token()
        );

    private static string SecretHash(string token)
    {
        if (
            token is null
            || token.Length != 43
            || token.Any(value =>
                !char.IsAsciiLetterOrDigit(value) && value is not ('-' or '_')
            )
        )
        {
            throw Invalid();
        }
        return AuthenticationRules.Hash(token);
    }

    private static StrongAuthenticationException Invalid() =>
        new("Authentication.InvalidSession");
}

public static class SessionRules
{
    public static void ValidatePolicy(SessionPolicy policy)
    {
        if (
            !Enum.IsDefined(policy.RequiredAssurance)
            || policy.LoginRequiredAssurance is { } login
                && !Enum.IsDefined(login)
            || policy.MaximumAuthenticationAge <= TimeSpan.Zero
            || policy.MaximumAuthenticationAge > TimeSpan.FromDays(90)
            || policy.Revocation is { } revocation
                && (
                    !Enum.IsDefined(revocation.RequiredAssurance)
                    || revocation.MaximumAuthenticationAge <= TimeSpan.Zero
                    || revocation.MaximumAuthenticationAge
                        > TimeSpan.FromDays(90)
                )
            || policy.ElevationLifetime is { } elevation
                && (
                    elevation < TimeSpan.FromMinutes(1)
                    || elevation > SessionPolicy.MaximumElevationLifetime
                )
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidPolicy"
            );
        }
    }

    public static void ValidateRestriction(SessionRestrictionPolicy? value)
    {
        if (
            value is not null
            && (
                !Enum.IsDefined(value.Kind)
                || value.MaximumLifetime < TimeSpan.FromMinutes(1)
                || value.MaximumLifetime > TimeSpan.FromDays(1)
            )
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidPolicy"
            );
        }
    }

    public static void ValidateLoginInformation(
        SessionLoginInformation? value,
        DateTimeOffset now
    )
    {
        if (value is null)
        {
            return;
        }
        foreach (
            (string? text, int limit) in new[]
            {
                (value.UserAgent, 512),
                (value.DeviceName, 100),
                (value.ClientVersion, 64),
            }
        )
        {
            if (
                text is not null
                && (
                    string.IsNullOrWhiteSpace(text)
                    || text.Length > limit
                    || text.Any(char.IsControl)
                )
            )
            {
                throw new StrongAuthenticationException(
                    "Authentication.InvalidLoginInformation"
                );
            }
        }
        if (
            value.IpAddress is not null
            && !System.Net.IPAddress.TryParse(value.IpAddress, out _)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidLoginInformation"
            );
        }
        if (
            value.Location is { } location
            && (
                !location.ConsentReported
                || !double.IsFinite(location.Latitude)
                || !double.IsFinite(location.Longitude)
                || !double.IsFinite(location.AccuracyMeters)
                || location.Latitude is < -90 or > 90
                || location.Longitude is < -180 or > 180
                || location.AccuracyMeters is < 0 or > 100000
                || location.CapturedAt > now.AddMinutes(5)
                || location.CapturedAt < now.AddDays(-1)
            )
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidLoginInformation"
            );
        }
    }

    public static void RequirePolicy(
        SessionAuthentication proof,
        SessionPolicy policy,
        DateTimeOffset now
    )
    {
        ValidatePolicy(policy);
        if (
            !(
                proof.Assurance == AuthenticationAssurance.Recovery
                && policy.AllowRecoverySessions
            )
                && !AuthenticationRules.Meets(
                    proof.Assurance,
                    policy.RequiredAssurance
                )
            || proof.Method == StrongAuthenticationMethods.None
            || (policy.Methods & proof.Method) != proof.Method
            || proof.AuthenticatedAt > now
            || now - proof.AuthenticatedAt > policy.MaximumAuthenticationAge
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.ReauthenticationRequired"
            );
        }
    }

    public static void RequireLoginPolicy(
        SessionAuthentication proof,
        SessionPolicy policy,
        DateTimeOffset now
    )
    {
        RequirePolicy(proof, policy, now);
        if (
            policy.LoginRequiredAssurance is { } required
            && !(
                proof.Assurance == AuthenticationAssurance.Recovery
                && policy.AllowRecoverySessions
            )
            && !AuthenticationRules.Meets(proof.Assurance, required)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.StepUpRequired"
            );
        }
    }
}

public static class InteractiveSessionRegistration
{
    public static IServiceCollection AddInteractiveSessions(
        this IServiceCollection services,
        Action<InteractiveSessionOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.TryAddSingleton(TimeProvider.System);
        services
            .AddOptions<InteractiveSessionOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Configure session authority and lifetimes."
            )
            .ValidateOnStart();
        services.AddScoped<InteractiveSessionService>();
        return services;
    }
}
