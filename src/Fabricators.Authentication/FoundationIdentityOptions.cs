using System.Collections.Immutable;
using Fabricators.Application.Security.Passwords;
using Fabricators.Application.Security.StrongAuthentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Authentication;

public sealed class FoundationMfaOptions
{
    /// <summary>Every subject needs a second factor.</summary>
    public bool Required { get; set; }

    /// <summary>Subject roles that need a second factor; at most 50.</summary>
    public ImmutableArray<string> RequiredRoles { get; set; } = [];

    /// <summary>Tenant roles covered by TenantMfaMode.RequiredForRoles; at most 50.</summary>
    public ImmutableArray<string> TenantRoles { get; set; } = [];

    /// <summary>The global and role rules apply when null or once now reaches it.</summary>
    public DateTimeOffset? EnforceFrom { get; set; }

    /// <summary>Issues SetupRequired sessions to subjects that need a factor and have none.</summary>
    public bool RestrictSetupRequiredSessions { get; set; } = true;

    /// <summary>Absolute lifetime of a SetupRequired session, 1 minute to 1 day.</summary>
    public TimeSpan SetupSessionLifetime { get; set; } = TimeSpan.FromHours(1);

    internal bool IsValid() =>
        ValidRoles(RequiredRoles)
        && ValidRoles(TenantRoles)
        && SetupSessionLifetime >= TimeSpan.FromMinutes(1)
        && SetupSessionLifetime <= TimeSpan.FromDays(1);

    private static bool ValidRoles(ImmutableArray<string> roles) =>
        !roles.IsDefault
        && roles.Length <= 50
        && roles.All(role =>
            !string.IsNullOrWhiteSpace(role)
            && role.Length <= 128
            && !role.Any(char.IsControl)
        );
}

/// <summary>
/// The Foundation identity policy: MFA rules evaluated over product facts,
/// the methods offered for login, step-up and reauthentication, and the
/// session policy given to every admitted subject.
/// </summary>
public sealed class FoundationIdentityOptions
{
    public FoundationMfaOptions Mfa { get; set; } = new();

    public LoginMethods LoginMethods { get; set; } =
        LoginMethods.Password | LoginMethods.Passkey;

    /// <summary>Methods offered for step-up; each must also be in StrongAuthenticationOptions.Methods.</summary>
    public StrongAuthenticationMethods StepUpMethods { get; set; } =
        StrongAuthenticationMethods.Totp
        | StrongAuthenticationMethods.Passkey
        | StrongAuthenticationMethods.Primary;

    public ReauthenticationMethods ReauthenticationMethods { get; set; } =
        ReauthenticationMethods.Password
        | ReauthenticationMethods.ExternalProvider;

    /// <summary>1 minute to 90 days.</summary>
    public TimeSpan SessionMaximumAuthenticationAge { get; set; } =
        TimeSpan.FromDays(30);

    /// <summary>Freshness of step-up, login and factor-management proofs, 30 seconds to 1 day.</summary>
    public TimeSpan StepUpMaximumAge { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>1 to 15 minutes; null disables elevation. Enable it only once every node runs 0.25.</summary>
    public TimeSpan? ElevationLifetime { get; set; }

    public bool AllowRecoverySessions { get; set; } = true;

    public FactorChangeSessionEffect FactorChangeEffect { get; set; } =
        FactorChangeSessionEffect.Preserve;

    public SessionRevocationPolicy? Revocation { get; set; }

    /// <summary>Password settings; AddFoundationIdentity applies them to PasswordCredentialOptions.</summary>
    public PasswordCredentialOptions Password { get; set; } = new();

    /// <summary>Anonymous passkey login attempts per client network (begin and complete each count).</summary>
    public AttemptLimit PasskeyLoginNetworkLimit { get; set; } =
        new(TimeSpan.FromMinutes(1), 30);

    /// <summary>Passkey login attempts from requests without a client IP, counted together.</summary>
    public AttemptLimit PasskeyLoginGlobalLimit { get; set; } =
        new(TimeSpan.FromMinutes(1), 600);

    public bool IsValid() =>
        Mfa is not null
        && Mfa.IsValid()
        && (
            LoginMethods
            & ~(
                LoginMethods.Password
                | LoginMethods.Passkey
                | LoginMethods.ExternalProvider
                | LoginMethods.EmailLink
            )
        ) == 0
        && (
            StepUpMethods
            & ~(
                StrongAuthenticationMethods.Passkey
                | StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery
                | StrongAuthenticationMethods.Primary
            )
        ) == 0
        && (
            ReauthenticationMethods
            & ~(
                ReauthenticationMethods.Password
                | ReauthenticationMethods.ExternalProvider
            )
        ) == 0
        && SessionMaximumAuthenticationAge >= TimeSpan.FromMinutes(1)
        && SessionMaximumAuthenticationAge <= TimeSpan.FromDays(90)
        && StepUpMaximumAge >= TimeSpan.FromSeconds(30)
        && StepUpMaximumAge <= TimeSpan.FromDays(1)
        && (
            ElevationLifetime is not { } elevation
            || elevation >= TimeSpan.FromMinutes(1)
                && elevation <= SessionPolicy.MaximumElevationLifetime
        )
        && Enum.IsDefined(FactorChangeEffect)
        && (
            Revocation is not { } revocation
            || Enum.IsDefined(revocation.RequiredAssurance)
                && revocation.MaximumAuthenticationAge > TimeSpan.Zero
                && revocation.MaximumAuthenticationAge <= TimeSpan.FromDays(90)
        )
        && Password is not null
        && Password.IsValid()
        && PasswordCredentialOptions.ValidLimit(PasskeyLoginNetworkLimit)
        && PasswordCredentialOptions.ValidLimit(PasskeyLoginGlobalLimit);
}

public static class FoundationIdentityRegistration
{
    /// <summary>
    /// Registers the Foundation identity policy: AuthenticationPolicyEvaluator,
    /// FoundationAuthenticationPolicy for host authorities to delegate to, and
    /// FoundationSessionPrincipalSource as ISessionPrincipalSource unless the
    /// host registered its own. Requires an IAuthenticationFactsSource,
    /// AddStrongAuthentication and AddInteractiveSessions.
    /// </summary>
    public static IServiceCollection AddFoundationIdentityPolicy(
        this IServiceCollection services,
        Action<FoundationIdentityOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<FoundationIdentityOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid Foundation identity configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddScoped<AuthenticationActorScope>();
        services.TryAddScoped<AuthenticationPolicyEvaluator>();
        services.TryAddScoped<FoundationAuthenticationPolicy>();
        services.TryAddScoped<
            ISessionPrincipalSource,
            FoundationSessionPrincipalSource
        >();
        return services;
    }
}
