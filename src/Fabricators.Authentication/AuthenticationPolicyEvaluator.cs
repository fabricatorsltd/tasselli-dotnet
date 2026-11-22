using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Kernel.Common;
using Microsoft.Extensions.Options;

namespace Fabricators.Authentication;

/// <summary>Enrolled factors. TOTP or at least one passkey is a factor; recovery codes alone are not.</summary>
public sealed record AuthenticationFactorState(
    bool HasTotp,
    int PasskeyCount,
    bool HasRecovery
)
{
    public bool HasFactor => HasTotp || PasskeyCount > 0;
}

/// <summary>
/// The global and role rules for one subject. MfaEnforceFrom is reported
/// only while it is in the future.
/// </summary>
public sealed record AuthenticationRequirements(
    bool MfaRequired,
    DateTimeOffset? MfaEnforceFrom,
    bool SetupRequired,
    AuthenticationAssurance StepUpAssurance,
    StrongAuthenticationMethods StepUpMethods,
    bool PasswordReauthentication,
    LoginMethods LoginMethods
);

/// <summary>The tenant rule for one subject in one tenant. Compliant uses the session's own assurance only.</summary>
public sealed record AuthenticationTenantRequirements(
    string TenantId,
    bool MfaRequired,
    DateTimeOffset? MfaEnforceFrom,
    bool SetupRequired,
    bool Compliant
);

/// <summary>
/// Evaluates FoundationIdentityOptions over product facts. Scoped, one per
/// request: it caches the facts and factor state per subject for the
/// request (the session principal source rereads the factor state), and is
/// not for concurrent use inside one scope.
/// </summary>
public sealed class AuthenticationPolicyEvaluator
{
    private readonly IAuthenticationFactsSource _facts;
    private readonly IStrongAuthenticationStore _store;
    private readonly StrongAuthenticationOptions _strong;
    private readonly TimeProvider _clock;

    private readonly Dictionary<
        AuthenticationSubject,
        AuthenticationPrincipalFacts?
    > _principals = [];

    private readonly Dictionary<
        AuthenticationSubject,
        AuthenticationFactorState
    > _factors = [];

    internal FoundationIdentityOptions Options { get; }

    internal string ApplicationId { get; }

    internal string Authority => _strong.Authority;

    internal DateTimeOffset Now => _clock.GetUtcNow();

    public AuthenticationPolicyEvaluator(
        IAuthenticationFactsSource facts,
        IStrongAuthenticationStore store,
        IOptions<FoundationIdentityOptions> options,
        IOptions<StrongAuthenticationOptions> strong,
        IOptions<InteractiveSessionOptions> sessions,
        TimeProvider clock
    )
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(strong);
        ArgumentNullException.ThrowIfNull(sessions);
        ArgumentNullException.ThrowIfNull(clock);
        _facts = facts;
        _store = store;
        Options = options.Value.IsValid()
            ? options.Value
            : throw new OptionsValidationException(
                nameof(FoundationIdentityOptions),
                typeof(FoundationIdentityOptions),
                ["Invalid Foundation identity configuration."]
            );
        _strong = strong.Value;
        ApplicationId = sessions.Value.ApplicationId;
        _clock = clock;
    }

    /// <summary>Global and role rules; pure.</summary>
    public AuthenticationRequirements Evaluate(
        AuthenticationPrincipalFacts facts,
        AuthenticationFactorState factors,
        bool hasPassword,
        AuthenticationAssurance sessionAssurance,
        DateTimeOffset now
    )
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(factors);
        FoundationMfaOptions mfa = Options.Mfa;
        bool applies =
            mfa.Required
            || !facts.Roles.IsDefault
                && facts.Roles.Any(role =>
                    mfa.RequiredRoles.Contains(role, StringComparer.Ordinal)
                );
        bool inForce = InForce(mfa.EnforceFrom, now);
        bool required = applies && inForce;
        AuthenticationAssurance stepUp = factors.HasFactor
            ? AuthenticationAssurance.MultiFactor
            : AuthenticationAssurance.Primary;
        StrongAuthenticationMethods methods =
            (factors.HasTotp ? StrongAuthenticationMethods.Totp : default)
            | (
                factors.PasskeyCount > 0
                    ? StrongAuthenticationMethods.Passkey
                    : default
            )
            | (
                stepUp == AuthenticationAssurance.Primary
                && Options.ReauthenticationMethods
                    != ReauthenticationMethods.None
                    ? StrongAuthenticationMethods.Primary
                    : default
            );
        methods &= Options.StepUpMethods & _strong.Methods;
        return new(
            required,
            applies && !inForce ? mfa.EnforceFrom : null,
            required && !factors.HasFactor,
            stepUp,
            methods,
            (Options.ReauthenticationMethods & ReauthenticationMethods.Password)
                != 0
                && hasPassword
                && stepUp == AuthenticationAssurance.Primary
                && (methods & StrongAuthenticationMethods.Primary) != 0
                && sessionAssurance != AuthenticationAssurance.Recovery,
            Options.LoginMethods
                & ~(
                    (_strong.Methods & StrongAuthenticationMethods.Primary) == 0
                        ? LoginMethods.Password
                        : default
                )
                & ~(
                    (_strong.Methods & StrongAuthenticationMethods.Passkey) == 0
                        ? LoginMethods.Passkey
                        : default
                )
        );
    }

    /// <summary>The tenant rule; pure.</summary>
    public AuthenticationTenantRequirements EvaluateTenant(
        AuthenticationTenantFacts tenant,
        AuthenticationFactorState factors,
        AuthenticationAssurance sessionAssurance,
        DateTimeOffset now
    )
    {
        ArgumentNullException.ThrowIfNull(tenant);
        ArgumentNullException.ThrowIfNull(factors);
        bool applies = tenant.Mfa switch
        {
            TenantMfaMode.RequiredForEveryone => true,
            TenantMfaMode.RequiredForRoles => !tenant.Roles.IsDefault
                && tenant.Roles.Any(role =>
                    Options.Mfa.TenantRoles.Contains(
                        role,
                        StringComparer.Ordinal
                    )
                ),
            _ => false,
        };
        bool inForce = InForce(tenant.MfaEnforceFrom, now);
        bool required = applies && inForce;
        return new(
            tenant.TenantId,
            required,
            applies && !inForce ? tenant.MfaEnforceFrom : null,
            required && !factors.HasFactor,
            !required
                || factors.HasFactor
                    && AuthenticationRules.Meets(
                        sessionAssurance,
                        AuthenticationAssurance.MultiFactor
                    )
        );
    }

    /// <summary>
    /// Enforces the tenant rule for this session. Unknown or denied tenant:
    /// Authentication.AccessDenied (403). Required without a factor:
    /// Authentication.MfaSetupRequired (403). Required with a factor while
    /// the session itself is below MultiFactor: Authentication.MfaLoginRequired
    /// (401); a step-up proof or an elevation never satisfies it. Enforced
    /// only where the product calls it.
    /// </summary>
    public async Task RequireTenantMfaAsync(
        SessionIdentity session,
        string tenantId,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(session);
        SessionAuthentication login = session.Session.Authentication;
        AuthenticationTenantFacts tenant = await TenantAsync(
            login.Subject,
            tenantId,
            cancellationToken
        ) ?? throw Denied();
        AuthenticationFactorState factors = await FactorsAsync(
            login.Subject,
            cancellationToken
        );
        AuthenticationTenantRequirements result = EvaluateTenant(
            tenant,
            factors,
            login.Assurance,
            _clock.GetUtcNow()
        );
        if (result.SetupRequired)
        {
            throw new StrongAuthenticationException(
                "Authentication.MfaSetupRequired"
            );
        }
        if (!result.Compliant)
        {
            throw new StrongAuthenticationException(
                "Authentication.MfaLoginRequired"
            );
        }
    }

    /// <summary>One validated tenant from the product; null when the tenant id, the subject or the facts are not admissible.</summary>
    internal async Task<AuthenticationTenantFacts?> TenantAsync(
        AuthenticationSubject subject,
        string? tenantId,
        CancellationToken cancellationToken
    )
    {
        if (
            subject.Authority != _strong.Authority
            || string.IsNullOrWhiteSpace(tenantId)
            || tenantId.Length > 128
            || tenantId.Any(char.IsControl)
        )
        {
            return null;
        }
        AuthenticationTenantFacts? tenant = await _facts.GetTenantAsync(
            subject,
            ApplicationId,
            tenantId,
            cancellationToken
        );
        return
            tenant is not null
            && string.Equals(
                tenant.TenantId,
                tenantId,
                StringComparison.Ordinal
            )
            && ValidTenant(tenant)
            ? tenant
            : null;
    }

    /// <summary>Global and role rules for a subject; null when the product denies it.</summary>
    internal async Task<AuthenticationRequirements?> RequirementsAsync(
        AuthenticationSubject subject,
        bool hasPassword,
        AuthenticationAssurance sessionAssurance,
        CancellationToken cancellationToken
    )
    {
        AuthenticationPrincipalFacts? facts = await PrincipalAsync(
            subject,
            cancellationToken
        );
        return facts is null
            ? null
            : Evaluate(
                facts,
                await FactorsAsync(subject, cancellationToken),
                hasPassword,
                sessionAssurance,
                _clock.GetUtcNow()
            );
    }

    /// <summary>Product facts, validated and cached for the scope; null denies.</summary>
    internal async Task<AuthenticationPrincipalFacts?> PrincipalAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        if (
            _principals.TryGetValue(
                subject,
                out AuthenticationPrincipalFacts? cached
            )
        )
        {
            return cached;
        }
        AuthenticationPrincipalFacts? facts =
            subject.Authority == _strong.Authority
                ? await _facts.GetPrincipalAsync(
                    subject,
                    ApplicationId,
                    cancellationToken
                )
                : null;
        if (
            facts is not null
            && (facts.Subject != subject || !ValidRoles(facts.Roles))
        )
        {
            facts = null;
        }
        _principals[subject] = facts;
        return facts;
    }

    /// <summary>From the summary columns, or the decoded account when the store has no summaries; cached for the scope unless fresh.</summary>
    internal async Task<AuthenticationFactorState> FactorsAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken,
        bool fresh = false
    )
    {
        if (
            !fresh
            && _factors.TryGetValue(
                subject,
                out AuthenticationFactorState? cached
            )
        )
        {
            return cached;
        }
        AuthenticationFactorState state;
        try
        {
            IReadOnlyList<AuthenticationFactorSummary> summaries =
                await _store.ReadFactorSummariesAsync(
                    subject.Authority,
                    [subject.UserId],
                    cancellationToken
                );
            AuthenticationFactorSummary? summary = summaries.FirstOrDefault(
                item =>
                    string.Equals(
                        item.UserId,
                        subject.UserId,
                        StringComparison.Ordinal
                    )
            );
            state = new(
                summary?.HasTotp ?? false,
                summary?.PasskeyCount ?? 0,
                summary?.HasRecovery ?? false
            );
        }
        catch (NotSupportedException)
        {
            AuthenticationAccount? account = await _store.ReadAsync(
                subject,
                cancellationToken
            );
            state = new(
                account?.Totp is not null,
                account?.Passkeys.Length ?? 0,
                account is { RecoveryHashes.IsDefaultOrEmpty: false }
            );
        }
        _factors[subject] = state;
        return state;
    }

    /// <summary>Authentication.AccessDenied answered as 403: denied facts, an unknown tenant, no session.</summary>
    internal static StrongAuthenticationException Denied() =>
        new("Authentication.AccessDenied")
        {
            MappedError = Error.Forbidden(
                "Authentication.AccessDenied",
                "The request is not allowed."
            ),
        };

    internal static bool ValidTenant(AuthenticationTenantFacts tenant) =>
        tenant is not null
        && !string.IsNullOrWhiteSpace(tenant.TenantId)
        && tenant.TenantId.Length <= 128
        && !tenant.TenantId.Any(char.IsControl)
        && ValidRoles(tenant.Roles)
        && Enum.IsDefined(tenant.Mfa);

    // The same bounds InteractiveSessionService applies to principal roles.
    internal static bool ValidRoles(
        System.Collections.Immutable.ImmutableArray<string> roles
    ) =>
        !roles.IsDefault
        && roles.Length <= 100
        && roles.All(role =>
            !string.IsNullOrWhiteSpace(role) && role.Length <= 128
        );

    private static bool InForce(DateTimeOffset? from, DateTimeOffset now) =>
        from is not { } value || now >= value;
}

/// <summary>
/// Foundation's strong-authentication policy per operation, over the
/// evaluator. Host authorities may delegate to it and add their own branches.
/// Null principal facts give Authentication.AccessDenied.
/// </summary>
public sealed class FoundationAuthenticationPolicy(
    AuthenticationPolicyEvaluator evaluator
)
{
    public async Task<AuthenticationPolicy> AuthorizeAsync(
        AuthenticationActor actor,
        AuthenticationSubject? subject,
        AuthenticationOperation operation,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(actor);
        FoundationIdentityOptions options = evaluator.Options;
        if (operation == AuthenticationOperation.Login && subject is null)
        {
            // Discoverable passkey login: the subject is not known yet.
            return Policy(
                StrongAuthenticationMethods.Passkey
                    | StrongAuthenticationMethods.Primary
                    | StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.Recovery,
                AuthenticationAssurance.Primary
            );
        }
        AuthenticationSubject known = subject
            ?? actor.Subject
            ?? throw AuthenticationPolicyEvaluator.Denied();
        AuthenticationRequirements requirements =
            await evaluator.RequirementsAsync(
                known,
                false,
                actor.Assurance,
                cancellationToken
            ) ?? throw AuthenticationPolicyEvaluator.Denied();
        bool hasFactor =
            requirements.StepUpAssurance != AuthenticationAssurance.Primary;
        return operation switch
        {
            // Recovery is offered for login only while recovery sessions are
            // allowed; Primary carries the host-verified first factor.
            AuthenticationOperation.Login => Policy(
                options.StepUpMethods
                    | StrongAuthenticationMethods.Primary
                    | (
                        options.AllowRecoverySessions
                            ? StrongAuthenticationMethods.Recovery
                            : default
                    ),
                hasFactor
                    ? AuthenticationAssurance.Recovery
                    : AuthenticationAssurance.Primary
            ),
            AuthenticationOperation.StepUp => Policy(
                requirements.StepUpMethods,
                requirements.StepUpAssurance
            ) with
            {
                AllowStepUpFromExistingSession = true,
            },
            // Recovery is added so recovery codes can still be regenerated.
            AuthenticationOperation.EnrollFactor
            or AuthenticationOperation.RemoveFactor
            or AuthenticationOperation.RegenerateRecovery => Policy(
                options.StepUpMethods | StrongAuthenticationMethods.Recovery,
                AuthenticationAssurance.MultiFactor
            ) with
            {
                RequireEnrolledFactor = requirements.MfaRequired,
                AllowBootstrapEnrollment = true,
                SessionEffect = options.FactorChangeEffect,
            },
            _ => throw AuthenticationPolicyEvaluator.Denied(),
        };

        AuthenticationPolicy Policy(
            StrongAuthenticationMethods methods,
            AuthenticationAssurance required
        ) =>
            new(
                methods,
                required,
                false,
                false,
                options.StepUpMaximumAge,
                evaluator.ApplicationId
            );
    }
}

/// <summary>
/// ISessionPrincipalSource over the product facts and the Foundation identity
/// policy. Session admission applies only the global and role rules; tenant
/// rules are checked per tenant by RequireTenantMfaAsync.
/// </summary>
public sealed class FoundationSessionPrincipalSource(
    AuthenticationPolicyEvaluator evaluator,
    IOptions<StrongAuthenticationOptions> strong
) : ISessionPrincipalSource
{
    public async Task<SessionPrincipal?> ResolveAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        if (
            !string.Equals(
                applicationId,
                evaluator.ApplicationId,
                StringComparison.Ordinal
            )
        )
        {
            return null;
        }
        AuthenticationPrincipalFacts? facts = await evaluator.PrincipalAsync(
            subject,
            cancellationToken
        );
        if (facts is null)
        {
            return null;
        }
        // Read fresh, so a lift after an enrollment earlier in the same
        // request sees the new factor; later policy calls reuse this read.
        AuthenticationFactorState factors = await evaluator.FactorsAsync(
            subject,
            cancellationToken,
            fresh: true
        );
        AuthenticationRequirements requirements = evaluator.Evaluate(
            facts,
            factors,
            false,
            AuthenticationAssurance.None,
            evaluator.Now
        );
        FoundationIdentityOptions options = evaluator.Options;
        return new(
            subject,
            facts.Roles,
            new SessionPolicy(
                AuthenticationAssurance.Primary,
                strong.Value.Methods,
                options.SessionMaximumAuthenticationAge
            )
            {
                LoginRequiredAssurance = factors.HasFactor
                    ? AuthenticationAssurance.MultiFactor
                    : null,
                AllowRecoverySessions = options.AllowRecoverySessions,
                ElevationLifetime = options.ElevationLifetime,
                Revocation = options.Revocation,
            }
        )
        {
            Restriction = facts.Restriction
                ?? (
                    requirements.SetupRequired
                    && options.Mfa.RestrictSetupRequiredSessions
                        ? new(
                            SessionRestrictionKind.SetupRequired,
                            options.Mfa.SetupSessionLifetime
                        )
                        : null
                ),
        };
    }
}
