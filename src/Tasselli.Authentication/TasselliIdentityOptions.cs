using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication;

public sealed class TasselliMfaOptions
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

    /// <summary>Factor kinds that count for compliance and may be newly enrolled: any of Totp, Passkey and DeviceKey. A device key counts only on the native client that owns it, and a subject with no factor enrolls one only when DeviceKey is allowed.</summary>
    public StrongAuthenticationMethods AllowedFactors { get; set; } =
        StrongAuthenticationMethods.Totp | StrongAuthenticationMethods.Passkey;

    internal bool IsValid() =>
        IdentityPolicyRules.ValidFactors(AllowedFactors)
        && ValidRoles(RequiredRoles)
        && ValidRoles(TenantRoles)
        && SetupSessionLifetime >= TimeSpan.FromMinutes(1)
        && SetupSessionLifetime <= TimeSpan.FromDays(1);

    internal static bool ValidRoles(ImmutableArray<string> roles) =>
        !roles.IsDefault
        && roles.Length <= 50
        && roles.All(role =>
            !string.IsNullOrWhiteSpace(role)
            && role.Length <= 128
            && !role.Any(char.IsControl)
        );
}

public sealed class TasselliImpersonationOptions
{
    /// <summary>Lets MapTasselliImpersonation map the start route.</summary>
    public bool Enabled { get; set; }

    /// <summary>Upper bound on an impersonation session's absolute lifetime, 5 minutes to 8 hours.</summary>
    public TimeSpan MaximumLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>The staff MultiFactor authentication that starts an impersonation must be this recent, 1 to 15 minutes.</summary>
    public TimeSpan StartFreshness { get; set; } = TimeSpan.FromMinutes(5);

    internal bool IsValid() =>
        MaximumLifetime >= TimeSpan.FromMinutes(5)
        && MaximumLifetime <= TimeSpan.FromHours(8)
        && StartFreshness >= TimeSpan.FromMinutes(1)
        && StartFreshness <= TimeSpan.FromMinutes(15);
}

public sealed class TasselliEmailLinkOptions
{
    /// <summary>Email login link lifetime, 5 minutes to 1 hour.</summary>
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Only the client context that requested a link can redeem it; another browser or device gets Authentication.InvalidProof. Blocks login CSRF through mailed links.</summary>
    public bool SameClient { get; set; } = true;

    /// <summary>Key: login plus network. A full key ends the request silently.</summary>
    public AttemptLimit PairLimit { get; set; } = new(TimeSpan.FromHours(1), 5);

    /// <summary>Key: login only, from any network; caps mail sent to one account. A full key ends the request silently.</summary>
    public ImmutableArray<AttemptLimit> LoginLimits { get; set; } =
    [new(TimeSpan.FromHours(1), 10), new(TimeSpan.FromDays(1), 30)];

    /// <summary>
    /// Key: the account the login resolves to, so every login of one account
    /// shares it; 10 per hour and 30 per day by default, as the login limits,
    /// and empty disables it. A full key ends the request silently, like an
    /// unknown login: no link, no mail. At most 4 limits with distinct
    /// windows.
    /// </summary>
    public ImmutableArray<AttemptLimit> AccountLimits { get; set; } =
    [new(TimeSpan.FromHours(1), 10), new(TimeSpan.FromDays(1), 30)];

    /// <summary>Key: network only. A full key answers Authentication.AttemptsExceeded.</summary>
    public AttemptLimit NetworkLimit { get; set; } =
        new(TimeSpan.FromHours(1), 20);

    /// <summary>Every link request takes at least this long, 0 to 2 seconds, so known and unknown logins answer alike.</summary>
    public TimeSpan MinimumDuration { get; set; } =
        TimeSpan.FromMilliseconds(400);

    internal bool IsValid() =>
        Lifetime >= TimeSpan.FromMinutes(5)
        && Lifetime <= TimeSpan.FromHours(1)
        && PasswordCredentialOptions.ValidLimit(PairLimit)
        && PasswordCredentialOptions.ValidLimits(LoginLimits)
        && PasswordCredentialOptions.ValidOptionalLimits(AccountLimits)
        && PasswordCredentialOptions.ValidLimit(NetworkLimit)
        && MinimumDuration >= TimeSpan.Zero
        && MinimumDuration <= TimeSpan.FromSeconds(2);
}

/// <summary>
/// What authorizes an account change: a password change, a factor enrollment
/// or removal, or new recovery codes. Session, the default, changes nothing;
/// an IIdentityPolicyProvider may set Mode, RemovalLevel and
/// RecentFactorCooldown per subject or tenant through MfaPolicy.AccountChange.
/// </summary>
public sealed class TasselliAccountChangeOptions
{
    /// <summary>Session by default; FreshFactor asks an account change proof for every account change of a subject that has a factor.</summary>
    public AccountChangeMode Mode { get; set; }

    /// <summary>The level a factor removal asks in FreshFactor mode; MatchRemoved by default.</summary>
    public AccountChangeRemovalLevel RemovalLevel { get; set; }

    /// <summary>The oldest account change proof accepted, 1 to 10 minutes, 5 by default; never more than StepUpMaximumAge, which wins when it is shorter.</summary>
    public TimeSpan MaximumAge { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>How long a newly enrolled factor cannot remove an older factor stronger than the proof that enrolled it: 1 hour to 7 days, 24 hours by default, or Zero to turn the check off.</summary>
    public TimeSpan RecentFactorCooldown { get; set; } = TimeSpan.FromHours(24);

    /// <summary>The refusal signal tasselli.account-change.refused is raised only from this instant; null keeps it off. Ignored in Session mode.</summary>
    public DateTimeOffset? SignalAfter { get; set; }

    internal bool IsValid() =>
        Enum.IsDefined(Mode)
        && Enum.IsDefined(RemovalLevel)
        && MaximumAge >= TimeSpan.FromMinutes(1)
        && MaximumAge <= TimeSpan.FromMinutes(10)
        && ValidCooldown(RecentFactorCooldown);

    internal static bool ValidCooldown(TimeSpan value) =>
        value == TimeSpan.Zero
        || value >= TimeSpan.FromHours(1) && value <= TimeSpan.FromDays(7);
}

/// <summary>How often AuthenticationPolicyEvaluator reads the product's principal facts within one request scope.</summary>
public enum AdmissionReads
{
    /// <summary>Once per subject per request scope; later checks in the same request reuse the first answer.</summary>
    PerRequest = 0,

    /// <summary>At every session admission (TasselliSessionPrincipalSource.ResolveAsync) and every TasselliAuthenticationPolicy check, so a subject the product disables mid-request is denied at the next check. Each check costs one IAuthenticationFactsSource.GetPrincipalAsync call and, with an IIdentityPolicyProvider, one policy resolution.</summary>
    Always = 1,
}

/// <summary>
/// The Tasselli identity policy: MFA rules evaluated over product facts,
/// the methods offered for login, step-up and reauthentication, and the
/// session policy given to every admitted subject.
/// </summary>
public sealed class TasselliIdentityOptions
{
    public TasselliMfaOptions Mfa { get; set; } = new();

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

    /// <summary>1 to 15 minutes; null disables elevation.</summary>
    public TimeSpan? ElevationLifetime { get; set; }

    public bool AllowRecoverySessions { get; set; } = true;

    /// <summary>Default of MfaPolicy.AllowRecoveryFactorReplacement: a Recovery session may enroll a factor and then remove a lost one. Off by default.</summary>
    public bool AllowRecoveryFactorReplacement { get; set; }

    /// <summary>Principal facts read once per request (default) or at every admission check.</summary>
    public AdmissionReads AdmissionReads { get; set; }

    public FactorChangeSessionEffect FactorChangeEffect { get; set; } =
        FactorChangeSessionEffect.Preserve;

    public SessionRevocationPolicy? Revocation { get; set; }

    /// <summary>Password settings; AddTasselliIdentity applies them to PasswordCredentialOptions.</summary>
    public PasswordCredentialOptions Password { get; set; } = new();

    /// <summary>Anonymous passkey login attempts per client network (begin and complete each count).</summary>
    public AttemptLimit PasskeyLoginNetworkLimit { get; set; } =
        new(TimeSpan.FromMinutes(1), 30);

    /// <summary>Passkey login attempts from requests without a client IP, counted together.</summary>
    public AttemptLimit PasskeyLoginGlobalLimit { get; set; } =
        new(TimeSpan.FromMinutes(1), 600);

    /// <summary>Lifetime of a login continuation, 30 seconds to 15 minutes when set; the effective value is at most StepUpMaximumAge (5 minutes when null).</summary>
    public TimeSpan? ContinuationLifetime { get; set; }

    /// <summary>Second-factor login attempts per subject and client network (key mfa.login.pair), and the TOTP codes of a step-up per session (key mfa.step-up.session).</summary>
    public AttemptLimit SecondFactorPairLimit { get; set; } =
        new(TimeSpan.FromMinutes(15), 5);

    /// <summary>Second-factor login attempts per subject from any network (key mfa.login.subject), and the TOTP codes of a step-up per subject from any session (key mfa.step-up.subject); a success gives its attempt back.</summary>
    public ImmutableArray<AttemptLimit> SecondFactorSubjectLimits { get; set; } =
    [new(TimeSpan.FromMinutes(15), 10), new(TimeSpan.FromDays(1), 50)];

    /// <summary>Factor renames per subject over HTTP (key factor.rename.subject): each admitted request counts, an invalid name or unknown factor included; the route is mapped only with an IAuthenticationAttemptLimiter.</summary>
    public AttemptLimit FactorRenameLimit { get; set; } =
        new(TimeSpan.FromHours(1), 20);

    /// <summary>Lifetime of the registration handle an OIDC login answers when no account is linked, 1 to 30 minutes; never later than StepUpMaximumAge after the provider login.</summary>
    public TimeSpan OidcRegistrationLifetime { get; set; } =
        TimeSpan.FromMinutes(10);

    /// <summary>Email login links; used only with LoginMethods.EmailLink.</summary>
    public TasselliEmailLinkOptions EmailLink { get; set; } = new();

    /// <summary>Staff impersonation; off by default.</summary>
    public TasselliImpersonationOptions Impersonation { get; set; } = new();

    /// <summary>What authorizes a password change or a factor change; Session by default.</summary>
    public TasselliAccountChangeOptions AccountChange { get; set; } = new();

    internal TimeSpan EffectiveContinuationLifetime
    {
        get
        {
            TimeSpan value = ContinuationLifetime ?? TimeSpan.FromMinutes(5);
            return value < StepUpMaximumAge ? value : StepUpMaximumAge;
        }
    }

    public bool IsValid() =>
        Mfa is not null
        && Mfa.IsValid()
        && DeviceKeyRecoveryPossible()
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
                | StrongAuthenticationMethods.DeviceKey
                | StrongAuthenticationMethods.DeviceKeyApproval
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
        && Enum.IsDefined(AdmissionReads)
        && Enum.IsDefined(FactorChangeEffect)
        && FactorChangeEffect != FactorChangeSessionEffect.RevokeOthers
        && (
            Revocation is not { } revocation
            || Enum.IsDefined(revocation.RequiredAssurance)
                && revocation.MaximumAuthenticationAge > TimeSpan.Zero
                && revocation.MaximumAuthenticationAge <= TimeSpan.FromDays(90)
        )
        && Password is not null
        && Password.IsValid()
        && PasswordCredentialOptions.ValidLimit(PasskeyLoginNetworkLimit)
        && PasswordCredentialOptions.ValidLimit(PasskeyLoginGlobalLimit)
        && (
            ContinuationLifetime is not { } continuation
            || continuation >= TimeSpan.FromSeconds(30)
                && continuation <= TimeSpan.FromMinutes(15)
        )
        && OidcRegistrationLifetime >= TimeSpan.FromMinutes(1)
        && OidcRegistrationLifetime <= TimeSpan.FromMinutes(30)
        && PasswordCredentialOptions.ValidLimit(SecondFactorPairLimit)
        && PasswordCredentialOptions.ValidLimits(SecondFactorSubjectLimits)
        && PasswordCredentialOptions.ValidLimit(FactorRenameLimit)
        && EmailLink is not null
        && EmailLink.IsValid()
        && Impersonation is not null
        && Impersonation.IsValid()
        && AccountChange is not null
        && AccountChange.IsValid();

    // A device key that is a subject's only factor under required MFA issues
    // recovery codes, so recovery sessions and factor replacement must be on.
    private bool DeviceKeyRecoveryPossible() =>
        (Mfa.AllowedFactors & StrongAuthenticationMethods.DeviceKey) == 0
        || !(Mfa.Required || !Mfa.RequiredRoles.IsDefaultOrEmpty)
        || AllowRecoverySessions && AllowRecoveryFactorReplacement;
}

public static class TasselliIdentityRegistration
{
    /// <summary>
    /// Registers the Tasselli identity policy: IIdentityPolicyProvider over
    /// these options unless the host registered its own (which then replaces
    /// the MFA options entirely), AuthenticationPolicyEvaluator,
    /// TasselliAuthenticationPolicy for host authorities to delegate to, and
    /// TasselliSessionPrincipalSource as ISessionPrincipalSource unless the
    /// host registered its own, LoginFlowService and EmailLinkLoginService. Requires an
    /// IAuthenticationFactsSource, AddStrongAuthentication and
    /// AddInteractiveSessions; LoginFlowService also needs an
    /// ILoginContinuationStore and an IAuthenticationAttemptLimiter (for
    /// example AddTasselliPasswordStore), checked at its first use.
    /// </summary>
    public static IServiceCollection AddTasselliIdentityPolicy(
        this IServiceCollection services,
        Action<TasselliIdentityOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<TasselliIdentityOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid Tasselli identity configuration."
            )
            .Validate<IOptions<StrongAuthenticationOptions>>(
                (options, strong) =>
                    options.Mfa is not { } mfa
                    || (
                        (options.StepUpMethods | mfa.AllowedFactors)
                        & StrongAuthenticationMethods.DeviceKeyApproval
                    ) == 0
                    || (
                        strong.Value.Methods
                        & StrongAuthenticationMethods.DeviceKeyApproval
                    ) != 0,
                "StepUpMethods and Mfa.AllowedFactors may include DeviceKeyApproval only with StrongAuthenticationMethods.DeviceKeyApproval in AddStrongAuthentication."
            )
            // Under required MFA a browser would sign in with an approval and
            // then have no method to step up with.
            .Validate(
                options =>
                    options.Mfa is not { } mfa
                    || (
                        mfa.AllowedFactors
                        & ~options.StepUpMethods
                        & StrongAuthenticationMethods.DeviceKeyApproval
                    ) == 0,
                "Mfa.AllowedFactors may include DeviceKeyApproval only with DeviceKeyApproval in StepUpMethods."
            )
            .Validate(
                _ => AccountResolverCheck.Registered(services),
                AccountResolverCheck.StartMessage
            )
            .Validate(
                options => AccountChangeRegistration.Kept(options, services),
                AccountChangeRegistration.StartMessage
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        // The scope carries the account change rules, so a service the host
        // resolves applies FreshFactor whatever its authority (RFC 0010). No
        // dependency to validate, so a factory loses nothing at build.
        services.Replace(
            ServiceDescriptor.Scoped<AuthenticationActorScope>(
                AccountChangeRegistration.Scope
            )
        );
        // The hour each subject last raised tasselli.account-change.refused.
        services.TryAddSingleton<DeviceKeySignalState>();
        IdentityPolicyRegistration.Add(services);
        // A factory, so the evaluator also knows which tenants accept
        // remembered factors when access policy is registered.
        services.TryAddScoped(provider => new AuthenticationPolicyEvaluator(
            provider.GetRequiredService<IAuthenticationFactsSource>(),
            provider.GetRequiredService<IStrongAuthenticationStore>(),
            provider.GetRequiredService<IOptions<TasselliIdentityOptions>>(),
            provider.GetRequiredService<
                IOptions<StrongAuthenticationOptions>
            >(),
            provider.GetRequiredService<IOptions<InteractiveSessionOptions>>(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetService<IIdentityPolicyProvider>()
        )
        {
            Relaxed = provider.GetService<RelaxedAssurance>(),
            ListedDeviceKeyClients = DeviceKeySupport.ListedClients(provider),
        });
        services.TryAddScoped<TasselliAuthenticationPolicy>();
        services.TryAddScoped<
            ISessionPrincipalSource,
            TasselliSessionPrincipalSource
        >();
        services.TryAddScoped<LoginFlowScope>();
        // A factory, so a host without the continuation store or a limiter
        // still builds with ValidateOnBuild; the flow names the missing
        // registration when it is first used.
        services.TryAddScoped(provider => new LoginFlowService(
            provider.GetService<ILoginContinuationStore>(),
            provider.GetService<IAuthenticationAttemptLimiter>(),
            provider.GetRequiredService<IStrongAuthenticationStore>(),
            provider.GetRequiredService<IStrongAuthenticationAuthority>(),
            provider.GetRequiredService<InteractiveSessionService>(),
            provider.GetRequiredService<LoginFlowScope>(),
            provider.GetRequiredService<AuthenticationActorScope>(),
            provider.GetRequiredService<IOptions<TasselliIdentityOptions>>(),
            provider.GetRequiredService<
                IOptions<StrongAuthenticationOptions>
            >(),
            provider.GetRequiredService<IOptions<InteractiveSessionOptions>>(),
            provider
                .GetRequiredService<IOptions<PasswordCredentialOptions>>()
                .Value.NetworkLimit,
            provider.GetRequiredService<TimeProvider>(),
            provider.GetService<IPasskeyVerifier>(),
            provider.GetService<AuthenticationPolicyEvaluator>(),
            provider.GetService<IAuthenticationAccountResolver>(),
            provider.GetService<IDecoyCatalog>(),
            provider.GetServices<IAuthenticationAttemptObserver>()
        )
        {
            ExternalAccounts = provider.GetService<IExternalAccountAdmission>(),
            Access = provider.GetRequiredService<LoginAccess>(),
            Remembered = provider.GetRequiredService<RememberedFactorAccess>(),
            DeviceKeys = DeviceKeySupport.From(provider),
        });
        // Resolved only by the email link routes, which MapTasselliLogin
        // maps when an IEmailLinkLoginMailer is registered and checks the
        // other dependencies of.
        services.TryAddScoped(provider => new EmailLinkLoginService(
            provider.GetRequiredService<IAuthenticationAttemptLimiter>(),
            provider.GetRequiredService<IAuthenticationAccountResolver>(),
            provider.GetRequiredService<IStrongAuthenticationStore>(),
            provider.GetRequiredService<OneTimeIntentService>(),
            provider.GetRequiredService<IEmailLinkLoginMailer>(),
            provider.GetRequiredService<ISessionPrincipalSource>(),
            provider.GetRequiredService<LoginFlowService>(),
            provider.GetRequiredService<IOptions<TasselliIdentityOptions>>(),
            provider.GetRequiredService<
                IOptions<StrongAuthenticationOptions>
            >(),
            provider.GetRequiredService<IOptions<InteractiveSessionOptions>>(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetService<IDecoyCatalog>(),
            provider.GetServices<IAuthenticationAttemptObserver>()
        ));
        DecoyGate.AddTo(services);
        return services;
    }
}
