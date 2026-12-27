using System.Collections.Immutable;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication;

/// <summary>Enrolled factors. TOTP or at least one passkey is a factor; recovery codes alone are not. A device key is a factor only on the native client that owns it (HasFactorFor), and through an approval on a browser whose policy allows it (HasApprovalFor).</summary>
public sealed record AuthenticationFactorState(
    bool HasTotp,
    int PasskeyCount,
    bool HasRecovery
)
{
    public bool HasFactor => HasTotp || PasskeyCount > 0;

    /// <summary>The device keys of the account, on every client.</summary>
    public int DeviceKeyCount { get; init; }

    /// <summary>The native clients that own a device key; the unset value means the owners were not read, which happens only when DeviceKeyCount is zero or the request is neither a native session nor a browser session whose policy lets an approval count.</summary>
    public ImmutableArray<string> DeviceKeyClients { get; init; }

    /// <summary>The account's password-change marker (AuthenticationFactorSummary.PasswordChangeRequired).</summary>
    public bool PasswordChangeRequired { get; init; }

    /// <summary>A device key of this client; false without a client.</summary>
    public bool HasDeviceKeyFor(string? clientId) =>
        clientId is not null
        && !DeviceKeyClients.IsDefaultOrEmpty
        && DeviceKeyClients.Contains(clientId, StringComparer.Ordinal);

    /// <summary>HasFactor, or a device key of this client.</summary>
    public bool HasFactorFor(string? clientId) =>
        HasFactor || HasDeviceKeyFor(clientId);

    /// <summary>Whether a session of this profile can be given an approval signed with a device key: a browser only, when policy.AllowedFactors has both DeviceKey and DeviceKeyApproval and a client that counts owns a key.</summary>
    public bool HasApprovalFor(SessionProfile profile, MfaPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return profile == SessionProfile.Browser
            && !DeviceKeyClients.IsDefaultOrEmpty
            && IdentityPolicyRules.AllowsApproval(policy.AllowedFactors);
    }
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
/// Evaluates TasselliIdentityOptions over product facts. Scoped, one per
/// request: it caches the facts and factor state per subject for the
/// request (the session principal source rereads the factor state;
/// AdmissionReads.Always rereads the facts at each admission check), and is
/// not for concurrent use inside one scope. Transient registration is not
/// supported.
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

    // The subjects this scope signs in. Their factors are read from the
    // account itself, not from the summary of its row.
    private readonly HashSet<AuthenticationSubject> _signIns = [];

    private readonly Dictionary<
        (
            AuthenticationSubject Subject,
            string? TenantId,
            AuthenticationSubject? Actor
        ),
        MfaPolicy
    > _mfa = [];

    private readonly IIdentityPolicyProvider? _policies;

    // Reads the principal facts in place of a plain call of the source. Set
    // while a request is checked for a tenant (RFC 0017), which limits how
    // long the source may take also where AdmissionReads.Always reads again.
    internal Func<
        IAuthenticationFactsSource,
        AuthenticationSubject,
        Task<AuthenticationPrincipalFacts?>
    >? PrincipalRead { get; set; }

    internal TasselliIdentityOptions Options { get; }

    internal string ApplicationId { get; }

    internal string Authority => _strong.Authority;

    /// <summary>Whether the host registered device keys among the strong methods.</summary>
    internal bool DeviceKeysEnabled =>
        (_strong.Methods & StrongAuthenticationMethods.DeviceKey) != 0;

    /// <summary>Whether the host registered device key approvals among the strong methods.</summary>
    internal bool ApprovalsEnabled =>
        (_strong.Methods & StrongAuthenticationMethods.DeviceKeyApproval) != 0;

    /// <summary>The login methods of the host, less a password or a passkey that its strong methods leave out.</summary>
    internal LoginMethods LoginMethods =>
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
        );

    internal DateTimeOffset Now => _clock.GetUtcNow();

    // The tenants that accept remembered factors; null without access policy.
    internal RelaxedAssurance? Relaxed { get; init; }

    // The native clients a device key counts on (DeviceKeySupport); null
    // counts every client, for an evaluator built without the registration.
    internal ImmutableArray<string>? ListedDeviceKeyClients { get; init; }

    /// <summary>The constructor whose MFA policy comes from the options.</summary>
    public AuthenticationPolicyEvaluator(
        IAuthenticationFactsSource facts,
        IStrongAuthenticationStore store,
        IOptions<TasselliIdentityOptions> options,
        IOptions<StrongAuthenticationOptions> strong,
        IOptions<InteractiveSessionOptions> sessions,
        TimeProvider clock
    )
        : this(facts, store, options, strong, sessions, clock, null) { }

    /// <summary>Resolves the MFA policy from policies per subject, once per scope; null uses the options.</summary>
    public AuthenticationPolicyEvaluator(
        IAuthenticationFactsSource facts,
        IStrongAuthenticationStore store,
        IOptions<TasselliIdentityOptions> options,
        IOptions<StrongAuthenticationOptions> strong,
        IOptions<InteractiveSessionOptions> sessions,
        TimeProvider clock,
        IIdentityPolicyProvider? policies = null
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
                nameof(TasselliIdentityOptions),
                typeof(TasselliIdentityOptions),
                ["Invalid Tasselli identity configuration."]
            );
        _strong = strong.Value;
        ApplicationId = sessions.Value.ApplicationId;
        _clock = clock;
        _policies = policies;
    }

    /// <summary>Global and role rules from the options, as the default provider gives them for these facts; pure.</summary>
    public AuthenticationRequirements Evaluate(
        AuthenticationPrincipalFacts facts,
        AuthenticationFactorState factors,
        bool hasPassword,
        AuthenticationAssurance sessionAssurance,
        DateTimeOffset now
    )
    {
        ArgumentNullException.ThrowIfNull(facts);
        return Evaluate(
            facts,
            factors,
            hasPassword,
            sessionAssurance,
            now,
            OptionsIdentityPolicyProvider.Mfa(Options, facts.Roles)
        );
    }

    /// <summary>The rules of policy for this subject; pure. Only a factor in policy.AllowedFactors counts for compliance.</summary>
    public AuthenticationRequirements Evaluate(
        AuthenticationPrincipalFacts facts,
        AuthenticationFactorState factors,
        bool hasPassword,
        AuthenticationAssurance sessionAssurance,
        DateTimeOffset now,
        MfaPolicy policy
    ) =>
        Judge(
            facts,
            factors,
            hasPassword,
            sessionAssurance,
            now,
            policy,
            null,
            null
        );

    /// <summary>The rules of policy for a session of the native client clientId (null: a browser session or no session). A device key of that client raises the step-up level to MultiFactor, adds DeviceKey to the step-up methods and counts for compliance when policy.AllowedFactors includes it; a key of another client counts for none of them. On a browser session with an approval (HasApprovalFor) DeviceKeyApproval joins the step-up methods and counts for compliance, and only while MFA is required it raises the step-up level.</summary>
    public AuthenticationRequirements Evaluate(
        AuthenticationPrincipalFacts facts,
        AuthenticationFactorState factors,
        bool hasPassword,
        AuthenticationAssurance sessionAssurance,
        DateTimeOffset now,
        MfaPolicy policy,
        string? clientId
    ) =>
        Judge(
            facts,
            factors,
            hasPassword,
            sessionAssurance,
            now,
            policy,
            clientId,
            ProfileOf(clientId)
        );

    /// <summary>The tenant rule with the options' tenant roles; pure.</summary>
    public AuthenticationTenantRequirements EvaluateTenant(
        AuthenticationTenantFacts tenant,
        AuthenticationFactorState factors,
        AuthenticationAssurance sessionAssurance,
        DateTimeOffset now
    ) =>
        EvaluateTenant(
            tenant,
            factors,
            sessionAssurance,
            now,
            OptionsIdentityPolicyProvider.Mfa(Options, [])
        );

    /// <summary>The tenant rule with policy.TenantRoles; pure. Only a factor in policy.AllowedFactors counts.</summary>
    public AuthenticationTenantRequirements EvaluateTenant(
        AuthenticationTenantFacts tenant,
        AuthenticationFactorState factors,
        AuthenticationAssurance sessionAssurance,
        DateTimeOffset now,
        MfaPolicy policy
    ) =>
        JudgeTenant(tenant, factors, sessionAssurance, now, policy, null, null);

    /// <summary>The tenant rule for a session of the native client clientId; a device key counts only on its own client and only when policy.AllowedFactors includes it. Null is a browser session, where an approval counts (HasApprovalFor).</summary>
    public AuthenticationTenantRequirements EvaluateTenant(
        AuthenticationTenantFacts tenant,
        AuthenticationFactorState factors,
        AuthenticationAssurance sessionAssurance,
        DateTimeOffset now,
        MfaPolicy policy,
        string? clientId
    ) =>
        JudgeTenant(
            tenant,
            factors,
            sessionAssurance,
            now,
            policy,
            clientId,
            ProfileOf(clientId)
        );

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
    ) => await RequireTenantFactsAsync(session, tenantId, cancellationToken);

    /// <summary>
    /// The MFA policy for subject, from the IIdentityPolicyProvider (or the
    /// options without one), validated and cached for the scope. The context
    /// carries the subject's product roles and enrolled factors.
    /// </summary>
    public Task<MfaPolicy> MfaPolicyAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken = default
    ) => MfaPolicyAsync(subject, null, cancellationToken);

    // The account change rule of subject: its MfaPolicy.AccountChange over
    // the host options, the proof age held to StepUpMaximumAge.
    internal async Task<AccountChangeRule> AccountChangeAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        MfaPolicy mfa = await MfaPolicyAsync(subject, cancellationToken);
        TasselliAccountChangeOptions host = Options.AccountChange;
        AccountChangePolicy? own = mfa.AccountChange;
        return new(
            // RFC 0011: no subject or tenant opts out while approvals are
            // registered, so a relayed one never changes the account.
            ApprovalsEnabled
                ? AccountChangeMode.FreshFactor
                : own?.Mode ?? host.Mode,
            own?.RemovalLevel ?? host.RemovalLevel,
            host.MaximumAge < Options.StepUpMaximumAge
                ? host.MaximumAge
                : Options.StepUpMaximumAge,
            own?.RecentFactorCooldown ?? host.RecentFactorCooldown,
            host.SignalAfter,
            mfa.AllowedFactors
        );
    }

    /// <summary>RequireTenantMfaAsync, returning the tenant facts it read so the access check of the same request reads them once.</summary>
    internal async Task<AuthenticationTenantFacts> RequireTenantFactsAsync(
        SessionIdentity session,
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(session);
        SessionAuthentication login = session.Session.Authentication;
        AuthenticationTenantFacts tenant = await TenantAsync(
            login.Subject,
            tenantId,
            cancellationToken
        ) ?? throw Denied();
        // Inside impersonation the human present is the staff member: the
        // staff's factors are judged against the session assurance.
        string? clientId = NativeClientId(session.Session);
        AuthenticationFactorState factors = await FactorsAsync(
            session.Session.Actor?.Subject ?? login.Subject,
            cancellationToken,
            clientId: clientId
        );
        MfaPolicy mfa = await MfaPolicyAsync(
            login.Subject,
            tenantId,
            session.Session.Actor?.Subject,
            cancellationToken
        );
        factors = await WithApprovalAsync(
            session.Session.Actor?.Subject ?? login.Subject,
            factors,
            mfa,
            clientId,
            cancellationToken
        );
        AuthenticationTenantRequirements result = EvaluateTenant(
            tenant,
            factors,
            // A session a remembered factor admitted is below MultiFactor in
            // a tenant that did not opt in to relaxations.
            Relaxed is null
                ? login.Assurance
                : await Relaxed.InTenantAsync(
                    login,
                    tenantId,
                    cancellationToken
                ),
            _clock.GetUtcNow(),
            mfa,
            clientId
        );
        if (result.SetupRequired)
        {
            throw StrongAuthenticationException.MfaSetupRequired(
                await FactorElsewhereAsync(
                    session.Session.Actor?.Subject ?? login.Subject,
                    mfa,
                    clientId,
                    cancellationToken
                )
            );
        }
        if (!result.Compliant)
        {
            throw new StrongAuthenticationException(
                "Authentication.MfaLoginRequired"
            );
        }
        return tenant;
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
    internal Task<AuthenticationRequirements?> RequirementsAsync(
        AuthenticationSubject subject,
        bool hasPassword,
        AuthenticationAssurance sessionAssurance,
        CancellationToken cancellationToken
    ) =>
        RequirementsAsync(
            subject,
            hasPassword,
            sessionAssurance,
            null,
            cancellationToken
        );

    /// <summary>As the rules above, for a session of the native client clientId (null: a browser session), so a device key of that client, or an approval on the browser, counts.</summary>
    internal Task<AuthenticationRequirements?> RequirementsAsync(
        AuthenticationSubject subject,
        bool hasPassword,
        AuthenticationAssurance sessionAssurance,
        string? clientId,
        CancellationToken cancellationToken
    ) =>
        RequirementsAsync(
            subject,
            hasPassword,
            sessionAssurance,
            clientId,
            ProfileOf(clientId),
            cancellationToken
        );

    // profile is null for a judgement without device keys or approvals.
    internal async Task<AuthenticationRequirements?> RequirementsAsync(
        AuthenticationSubject subject,
        bool hasPassword,
        AuthenticationAssurance sessionAssurance,
        string? clientId,
        SessionProfile? profile,
        CancellationToken cancellationToken
    )
    {
        AuthenticationPrincipalFacts? facts = await PrincipalAsync(
            subject,
            cancellationToken,
            Options.AdmissionReads == AdmissionReads.Always
        );
        if (facts is null)
        {
            return null;
        }
        AuthenticationFactorState factors = await FactorsAsync(
            subject,
            cancellationToken,
            clientId: clientId
        );
        MfaPolicy mfa = await MfaPolicyAsync(subject, cancellationToken);
        if (profile == SessionProfile.Browser)
        {
            factors = await WithApprovalAsync(
                subject,
                factors,
                mfa,
                clientId,
                cancellationToken
            );
        }
        return Judge(
            facts,
            factors,
            hasPassword,
            sessionAssurance,
            _clock.GetUtcNow(),
            mfa,
            clientId,
            profile
        );
    }

    /// <summary>factors with the owners of the device keys when a browser session's approval is judged by them: read only when policy lets an approval count and there is a key, so any other subject costs no payload read.</summary>
    internal async Task<AuthenticationFactorState> WithApprovalAsync(
        AuthenticationSubject subject,
        AuthenticationFactorState factors,
        MfaPolicy policy,
        string? clientId,
        CancellationToken cancellationToken
    ) =>
        clientId is null
        && factors.DeviceKeyCount > 0
        && factors.DeviceKeyClients.IsDefault
        && AllowsApproval(policy)
            ? await FactorsAsync(subject, cancellationToken, owners: true)
            : factors;

    /// <summary>Whether approvals are registered and policy lets one count: AllowedFactors has both DeviceKey and DeviceKeyApproval.</summary>
    internal bool AllowsApproval(MfaPolicy policy) =>
        ApprovalsEnabled
        && IdentityPolicyRules.AllowsApproval(policy.AllowedFactors);

    /// <summary>As above for the policy of subject, which is resolved only while approvals are registered.</summary>
    internal async Task<bool> AllowsApprovalAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) =>
        ApprovalsEnabled
        && AllowsApproval(await MfaPolicyAsync(subject, cancellationToken));

    /// <summary>Whether a session of the native client clientId (null: a browser) can be given an approval by subject.</summary>
    internal async Task<bool> HoldsApprovalAsync(
        AuthenticationSubject subject,
        string? clientId,
        CancellationToken cancellationToken
    )
    {
        if (
            clientId is not null
            || !await AllowsApprovalAsync(subject, cancellationToken)
        )
        {
            return false;
        }
        MfaPolicy mfa = await MfaPolicyAsync(subject, cancellationToken);
        return Approves(
            await WithApprovalAsync(
                subject,
                await FactorsAsync(subject, cancellationToken),
                mfa,
                clientId,
                cancellationToken
            ),
            mfa,
            SessionProfile.Browser
        );
    }

    /// <summary>
    /// Whether required MFA (global or role rule, in force) makes a browser
    /// login ask for an approval, and whether it is then the only factor of
    /// the subject the policy counts.
    /// </summary>
    internal async Task<(bool Asked, bool Only)> ApprovalLoginAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        if (
            !await HoldsApprovalAsync(subject, null, cancellationToken)
            || await RequirementsAsync(
                subject,
                false,
                AuthenticationAssurance.Primary,
                null,
                null,
                cancellationToken
            )
                is not { MfaRequired: true }
        )
        {
            return (false, false);
        }
        return (
            true,
            !HasOtherAllowedFactor(
                await FactorsAsync(subject, cancellationToken),
                await MfaPolicyAsync(subject, cancellationToken)
            )
        );
    }

    /// <summary>
    /// Whether a login on the native client clientId must take the subject's
    /// device key: MFA is required (global or role rule, in force), the
    /// policy counts device keys, the subject has one on that client and no
    /// TOTP or passkey the policy also counts. The key is then the only
    /// factor that makes the session compliant, and only on that client.
    /// </summary>
    internal async Task<bool> DeviceKeyRequiredAsync(
        AuthenticationSubject subject,
        string clientId,
        CancellationToken cancellationToken
    )
    {
        MfaPolicy mfa = await MfaPolicyAsync(subject, cancellationToken);
        if ((mfa.AllowedFactors & StrongAuthenticationMethods.DeviceKey) == 0)
        {
            return false;
        }
        AuthenticationFactorState factors = await FactorsAsync(
            subject,
            cancellationToken,
            clientId: clientId
        );
        return factors.HasDeviceKeyFor(clientId)
            && !HasOtherAllowedFactor(factors, mfa)
            && await RequirementsAsync(
                subject,
                false,
                AuthenticationAssurance.Primary,
                clientId,
                cancellationToken
            )
                is { MfaRequired: true };
    }

    /// <summary>Whether an approval counts for a session of profile under policy; never without a session or the registration.</summary>
    internal bool Approves(
        AuthenticationFactorState factors,
        MfaPolicy policy,
        SessionProfile? profile
    ) =>
        ApprovalsEnabled
        && profile is { } session
        && factors.HasApprovalFor(session, policy);

    /// <summary>The client a device key is judged for: the client of a native session, null for a browser session.</summary>
    internal static string? NativeClientId(SessionState session) =>
        session.Profile == SessionProfile.Native ? session.ClientId : null;

    /// <summary>
    /// Whether a refusal for want of a second factor should say that the
    /// subject's factor is a device key of another client: the policy lets
    /// a device key count, the subject has one and no factor counts on this
    /// client. On a browser an approval that counts is a factor here.
    /// </summary>
    internal async Task<bool> FactorElsewhereAsync(
        AuthenticationSubject subject,
        string? clientId,
        CancellationToken cancellationToken
    ) =>
        await FactorElsewhereAsync(
            subject,
            await MfaPolicyAsync(subject, cancellationToken),
            clientId,
            cancellationToken
        );

    /// <summary>As above under policy. A key of a client the device key option no longer lists is no factor elsewhere: the owners are read and filtered.</summary>
    internal async Task<bool> FactorElsewhereAsync(
        AuthenticationSubject subject,
        MfaPolicy policy,
        string? clientId,
        CancellationToken cancellationToken
    )
    {
        if (
            (policy.AllowedFactors & StrongAuthenticationMethods.DeviceKey) == 0
        )
        {
            return false;
        }
        AuthenticationFactorState factors = await FactorsAsync(
            subject,
            cancellationToken,
            clientId: clientId,
            owners: true
        );
        return (
                factors.DeviceKeyClients.IsDefault
                    ? factors.DeviceKeyCount > 0
                    : !factors.DeviceKeyClients.IsEmpty
            )
            && !HasAllowedFactor(
                factors,
                policy,
                clientId,
                ProfileOf(clientId)
            );
    }

    /// <summary>tenantId is set only for a tenant rule; the default provider ignores it.</summary>
    internal Task<MfaPolicy> MfaPolicyAsync(
        AuthenticationSubject subject,
        string? tenantId,
        CancellationToken cancellationToken
    ) => MfaPolicyAsync(subject, tenantId, null, cancellationToken);

    /// <summary>actor is the staff subject inside an impersonation session (IdentityPolicyContext.Actor).</summary>
    internal async Task<MfaPolicy> MfaPolicyAsync(
        AuthenticationSubject subject,
        string? tenantId,
        AuthenticationSubject? actor,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        if (_mfa.TryGetValue((subject, tenantId, actor), out MfaPolicy? cached))
        {
            return cached;
        }
        // The default policy for a tenant rule needs only TenantRoles, so the
        // tenant check reads no principal facts, as in 0.25.
        bool defaultTenant =
            tenantId is not null
            && _policies is null or OptionsIdentityPolicyProvider;
        AuthenticationPrincipalFacts? facts = defaultTenant
            ? null
            : await PrincipalAsync(subject, cancellationToken);
        ImmutableArray<string> roles = facts?.Roles ?? [];
        MfaPolicy policy = _policies is null
            ? OptionsIdentityPolicyProvider.Mfa(Options, roles)
            : IdentityPolicyRules.Check(
                await _policies.GetMfaPolicyAsync(
                    new(ApplicationId)
                    {
                        Subject = subject,
                        Roles = roles,
                        EnrolledFactors = IdentityPolicyRules.Enrolled(
                            await FactorsAsync(subject, cancellationToken)
                        ),
                        TenantId = tenantId,
                        Actor = actor,
                    },
                    cancellationToken
                )
            );
        _mfa[(subject, tenantId, actor)] = policy;
        return policy;
    }

    /// <summary>Product facts, validated and cached for the scope unless fresh; null denies. A fresh read replaces the cached facts and drops the subject's cached MFA policies, which were resolved from the old roles.</summary>
    internal async Task<AuthenticationPrincipalFacts?> PrincipalAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken,
        bool fresh = false
    )
    {
        if (
            !fresh
            && _principals.TryGetValue(
                subject,
                out AuthenticationPrincipalFacts? cached
            )
        )
        {
            return cached;
        }
        if (fresh)
        {
            // Dropped before the read, so a read that throws leaves no stale
            // facts for a later cached read in the same scope.
            _principals.Remove(subject);
            ForgetPolicies(subject);
        }
        AuthenticationPrincipalFacts? facts =
            subject.Authority != _strong.Authority ? null
            : PrincipalRead is { } read ? await read(_facts, subject)
            : await _facts.GetPrincipalAsync(
                subject,
                ApplicationId,
                cancellationToken
            );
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

    /// <summary>Judges the sign-in of account's subject by the factors of account, which the caller has read.</summary>
    internal void Opened(AuthenticationAccount account)
    {
        AuthenticationSubject subject = account.Subject;
        if (_signIns.Add(subject))
        {
            // Resolved from the factors read before.
            ForgetPolicies(subject);
        }
        _factors[subject] = Listed(State(account)) with
        {
            // Only the row has the marker; the session start reads it.
            PasswordChangeRequired = _factors
                .GetValueOrDefault(subject)
                ?.PasswordChangeRequired
                ?? false,
        };
    }

    /// <summary>As Opened for a caller that has not read the account: the next read of the subject's factors reads it in place of the summary. A store of the host's own keeps answering with its summary.</summary>
    internal void SignsIn(AuthenticationSubject subject)
    {
        if (_store is IMarkedAccountReader && _signIns.Add(subject))
        {
            _factors.Remove(subject);
            ForgetPolicies(subject);
        }
    }

    /// <summary>From the account itself for a subject this scope signs in; else from the summary columns, or the decoded account when the store has no summaries. Cached for the scope unless fresh. The device key owners are read for a native client or when owners is set. A seed stands in for the summary read of a fresh call when it is of this subject and of the evaluator's own store.</summary>
    internal async Task<AuthenticationFactorState> FactorsAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken,
        bool fresh = false,
        string? clientId = null,
        bool owners = false,
        FactorSeed? seed = null
    )
    {
        owners |= clientId is not null;
        if (
            !fresh
            && _factors.TryGetValue(
                subject,
                out AuthenticationFactorState? cached
            )
            && (
                !owners
                || cached.DeviceKeyCount == 0
                || !cached.DeviceKeyClients.IsDefault
            )
        )
        {
            return cached;
        }
        AuthenticationFactorState state = Listed(
            _signIns.Contains(subject) && _store is IMarkedAccountReader reader
                ? await ReadAccountAsync(reader, subject, cancellationToken)
                : await ReadFactorsAsync(
                    _store,
                    subject,
                    owners,
                    cancellationToken,
                    fresh
                    && seed is not null
                    && seed.Subject == subject
                    && _store is IAccountSource own
                    && ReferenceEquals(own.AccountSource, seed.AccountSource)
                        ? seed.Summary
                        : null
                )
        );
        _factors[subject] = state;
        return state;
    }

    // The device key clients are read from the account only when asked for
    // and the summary says there is a key: one more read for the few
    // subjects that have one.
    internal static async Task<AuthenticationFactorState> ReadFactorsAsync(
        IStrongAuthenticationStore store,
        AuthenticationSubject subject,
        bool deviceKeyClients,
        CancellationToken cancellationToken,
        AuthenticationFactorSummary? known = null
    )
    {
        AuthenticationFactorState state = known is not null
            ? State(known)
            : await ReadFactorsAsync(store, subject, cancellationToken);
        if (!deviceKeyClients || state.DeviceKeyCount == 0)
        {
            return state;
        }
        AuthenticationAccount? account = await store.ReadAsync(
            subject,
            cancellationToken
        );
        return state with
        {
            DeviceKeyClients =
            [
                .. (account?.DeviceKeys ?? [])
                    .Select(key => key.ClientId)
                    .Distinct(StringComparer.Ordinal),
            ],
        };
    }

    internal static async Task<AuthenticationFactorState> ReadFactorsAsync(
        IStrongAuthenticationStore store,
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        try
        {
            IReadOnlyList<AuthenticationFactorSummary> summaries =
                await store.ReadFactorSummariesAsync(
                    subject.Authority,
                    [subject.UserId],
                    cancellationToken
                );
            return State(
                summaries.FirstOrDefault(item => item.UserId == subject.UserId)
            );
        }
        catch (NotSupportedException)
        {
            AuthenticationAccount? account = await store.ReadAsync(
                subject,
                cancellationToken
            );
            return State(account);
        }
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

    // profile is null for a judgement of no session, where no approval counts.
    private AuthenticationRequirements Judge(
        AuthenticationPrincipalFacts facts,
        AuthenticationFactorState factors,
        bool hasPassword,
        AuthenticationAssurance sessionAssurance,
        DateTimeOffset now,
        MfaPolicy policy,
        string? clientId,
        SessionProfile? profile
    )
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(factors);
        ArgumentNullException.ThrowIfNull(policy);
        bool applies = policy.Required;
        bool inForce = InForce(policy.EnforceFrom, now);
        bool required = applies && inForce;
        bool approval = Approves(factors, policy, profile);
        AuthenticationAssurance stepUp =
            factors.HasFactorFor(clientId) || required && approval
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
                factors.HasDeviceKeyFor(clientId)
                    ? StrongAuthenticationMethods.DeviceKey
                    : default
            )
            | (
                approval
                    ? StrongAuthenticationMethods.DeviceKeyApproval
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
            applies && !inForce ? policy.EnforceFrom : null,
            required && !HasAllowedFactor(factors, policy, clientId, profile),
            stepUp,
            methods,
            (Options.ReauthenticationMethods & ReauthenticationMethods.Password)
                != 0
                && hasPassword
                && stepUp == AuthenticationAssurance.Primary
                && (methods & StrongAuthenticationMethods.Primary) != 0
                && sessionAssurance != AuthenticationAssurance.Recovery,
            LoginMethods
        );
    }

    // As Judge, for a tenant rule.
    private AuthenticationTenantRequirements JudgeTenant(
        AuthenticationTenantFacts tenant,
        AuthenticationFactorState factors,
        AuthenticationAssurance sessionAssurance,
        DateTimeOffset now,
        MfaPolicy policy,
        string? clientId,
        SessionProfile? profile
    )
    {
        ArgumentNullException.ThrowIfNull(tenant);
        ArgumentNullException.ThrowIfNull(factors);
        ArgumentNullException.ThrowIfNull(policy);
        bool applies = tenant.Mfa switch
        {
            TenantMfaMode.RequiredForEveryone => true,
            TenantMfaMode.RequiredForRoles => !tenant.Roles.IsDefault
                && tenant.Roles.Any(role =>
                    policy.TenantRoles.Contains(role, StringComparer.Ordinal)
                ),
            _ => false,
        };
        bool inForce = InForce(tenant.MfaEnforceFrom, now);
        bool required = applies && inForce;
        bool allowed = HasAllowedFactor(factors, policy, clientId, profile);
        return new(
            tenant.TenantId,
            required,
            applies && !inForce ? tenant.MfaEnforceFrom : null,
            required && !allowed,
            !required
                || allowed
                    && AuthenticationRules.Meets(
                        sessionAssurance,
                        AuthenticationAssurance.MultiFactor
                    )
        );
    }

    // A device key counts here only on the client that owns it, or through an
    // approval on a browser.
    private bool HasAllowedFactor(
        AuthenticationFactorState factors,
        MfaPolicy policy,
        string? clientId,
        SessionProfile? profile
    ) =>
        Approves(factors, policy, profile)
        || (
            (
                IdentityPolicyRules.Enrolled(factors)
                | (
                    factors.HasDeviceKeyFor(clientId)
                        ? StrongAuthenticationMethods.DeviceKey
                        : default
                )
            ) & policy.AllowedFactors
        ) != 0;

    // A TOTP or passkey the policy counts.
    private static bool HasOtherAllowedFactor(
        AuthenticationFactorState factors,
        MfaPolicy policy
    ) => (IdentityPolicyRules.Enrolled(factors) & policy.AllowedFactors) != 0;

    private static SessionProfile ProfileOf(string? clientId) =>
        clientId is null ? SessionProfile.Browser : SessionProfile.Native;

    // A key of a client the device key option does not list counts nowhere.
    private AuthenticationFactorState Listed(AuthenticationFactorState state) =>
        state.DeviceKeyClients.IsDefault
        || ListedDeviceKeyClients is not { } listed
            ? state
            : state with
            {
                DeviceKeyClients =
                [
                    .. state.DeviceKeyClients.Where(client =>
                        listed.Contains(client, StringComparer.Ordinal)
                    ),
                ],
            };

    private void ForgetPolicies(AuthenticationSubject subject)
    {
        // Removing while enumerating is allowed on Dictionary.
        foreach (
            (
                AuthenticationSubject Subject,
                string? TenantId,
                AuthenticationSubject? Actor
            ) key in _mfa.Keys
        )
        {
            if (key.Subject == subject)
            {
                _mfa.Remove(key);
            }
        }
    }

    private static async Task<AuthenticationFactorState> ReadAccountAsync(
        IMarkedAccountReader reader,
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        (AuthenticationAccount? account, bool marked) =
            await reader.ReadMarkedAsync(subject, cancellationToken);
        return State(account) with { PasswordChangeRequired = marked };
    }

    private static AuthenticationFactorState State(
        AuthenticationFactorSummary? summary
    ) =>
        new(
            summary?.HasTotp ?? false,
            summary?.PasskeyCount ?? 0,
            summary?.HasRecovery ?? false
        )
        {
            PasswordChangeRequired = summary?.PasswordChangeRequired ?? false,
            DeviceKeyCount = summary?.DeviceKeyCount ?? 0,
        };

    private static AuthenticationFactorState State(
        AuthenticationAccount? account
    ) =>
        new(
            account?.Totp is not null,
            account is { Passkeys.IsDefault: false }
                ? account.Passkeys.Length
                : 0,
            account is { RecoveryHashes.IsDefaultOrEmpty: false }
        )
        {
            DeviceKeyCount = account?.DeviceKeys.Length ?? 0,
            DeviceKeyClients =
            [
                .. (account?.DeviceKeys ?? [])
                    .Select(key => key.ClientId)
                    .Distinct(StringComparer.Ordinal),
            ],
        };

    private static bool InForce(DateTimeOffset? from, DateTimeOffset now) =>
        from is not { } value || now >= value;
}

/// <summary>
/// Tasselli's strong-authentication policy per operation, over the
/// evaluator. Host authorities may delegate to it and add their own branches.
/// Null principal facts give Authentication.AccessDenied.
/// </summary>
public sealed class TasselliAuthenticationPolicy(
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
        TasselliIdentityOptions options = evaluator.Options;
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
        if (operation == AuthenticationOperation.Login)
        {
            evaluator.SignsIn(known);
        }
        // A device key lifts only the step-up of its own client, and an
        // approval that of a browser; a login or a factor change is judged
        // without them, so they never make either stricter.
        AuthenticationRequirements requirements =
            await evaluator.RequirementsAsync(
                known,
                false,
                actor.Assurance,
                operation == AuthenticationOperation.StepUp
                    ? actor.ClientId
                    : null,
                operation == AuthenticationOperation.StepUp
                    ? actor.ClientId is null
                        ? SessionProfile.Browser
                        : SessionProfile.Native
                    : null,
                cancellationToken
            ) ?? throw AuthenticationPolicyEvaluator.Denied();
        // A device key or an approval the login must take is a factor of that
        // login, so a recovery code, which meets Recovery and not Primary, can
        // stand in.
        bool hasFactor =
            requirements.StepUpAssurance != AuthenticationAssurance.Primary
            || operation == AuthenticationOperation.Login
                && (
                    actor.ClientId is { } client
                        ? await evaluator.DeviceKeyRequiredAsync(
                            known,
                            client,
                            cancellationToken
                        )
                        : (
                            await evaluator.ApprovalLoginAsync(
                                known,
                                cancellationToken
                            )
                        ).Asked
                );
        MfaPolicy mfa = await evaluator.MfaPolicyAsync(
            known,
            cancellationToken
        );
        // Opt-in: a Recovery session replaces a lost factor, never
        // regenerates recovery codes.
        bool replacing =
            actor.Assurance == AuthenticationAssurance.Recovery
            && mfa.AllowRecoverySessions
            && mfa.AllowRecoveryFactorReplacement;
        return operation switch
        {
            // Recovery is offered for login only while recovery sessions are
            // allowed; Primary carries the host-verified first factor.
            // A device key is asked at login only by the login flow, on the
            // client that owns it, whatever the host listed for step-up; an
            // approval likewise, only on a browser whose policy allows it.
            AuthenticationOperation.Login => Policy(
                options.StepUpMethods
                    & ~StrongAuthenticationMethods.DeviceKeyApproval
                    | StrongAuthenticationMethods.Primary
                    | (
                        actor.ClientId is null && evaluator.AllowsApproval(mfa)
                            ? StrongAuthenticationMethods.DeviceKeyApproval
                            : default
                    )
                    | (
                        evaluator.DeviceKeysEnabled
                            ? StrongAuthenticationMethods.DeviceKey
                            : default
                    )
                    | (
                        mfa.AllowRecoverySessions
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
            AuthenticationOperation.EnrollFactor
            or AuthenticationOperation.RemoveFactor when replacing =>
                Management(AuthenticationAssurance.Recovery),
            AuthenticationOperation.EnrollFactor
            or AuthenticationOperation.RemoveFactor
            or AuthenticationOperation.RegenerateRecovery => Management(
                AuthenticationAssurance.MultiFactor
            ),
            _ => throw AuthenticationPolicyEvaluator.Denied(),
        };

        // Recovery is added so recovery codes can still be regenerated.
        AuthenticationPolicy Management(AuthenticationAssurance required) =>
            Policy(
                options.StepUpMethods | StrongAuthenticationMethods.Recovery,
                required
            ) with
            {
                RequireEnrolledFactor = requirements.MfaRequired,
                AllowBootstrapEnrollment = true,
                SessionEffect = options.FactorChangeEffect,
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
/// ISessionPrincipalSource over the product facts and the Tasselli identity
/// policy. Session admission applies only the global and role rules; tenant
/// rules are checked per tenant by RequireTenantMfaAsync. With passwords, a
/// subject whose password-change marker is set while its password policy says
/// RequireChangeAtLogin gets a PasswordChangeRequired restriction.
/// </summary>
public sealed class TasselliSessionPrincipalSource : ISessionPrincipalSource
{
    private readonly AuthenticationPolicyEvaluator _evaluator;
    private readonly IOptions<StrongAuthenticationOptions> _strong;
    private readonly PasswordPolicyChecker? _passwords;

    public TasselliSessionPrincipalSource(
        AuthenticationPolicyEvaluator evaluator,
        IOptions<StrongAuthenticationOptions> strong
    )
        : this(evaluator, strong, null) { }

    /// <summary>passwords resolves the password policy of a subject whose marker is set; null never restricts for the password.</summary>
    public TasselliSessionPrincipalSource(
        AuthenticationPolicyEvaluator evaluator,
        IOptions<StrongAuthenticationOptions> strong,
        PasswordPolicyChecker? passwords = null
    )
    {
        ArgumentNullException.ThrowIfNull(evaluator);
        ArgumentNullException.ThrowIfNull(strong);
        _evaluator = evaluator;
        _strong = strong;
        _passwords = passwords;
    }

    public Task<SessionPrincipal?> ResolveAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    ) => ResolveAsync(subject, applicationId, null, cancellationToken);

    /// <summary>For a session of the native client clientId. A device key of that client counts for compliance when AllowedFactors includes it, and under required MFA it is then what a login must have taken; on another client it counts for neither, and the subject gets the setup restriction a subject with no factor gets. Null is a browser session, where an approval counts the same way (HasApprovalFor).</summary>
    public Task<SessionPrincipal?> ResolveAsync(
        AuthenticationSubject subject,
        string applicationId,
        string? clientId,
        CancellationToken cancellationToken
    ) =>
        ResolveAsync(subject, applicationId, clientId, null, cancellationToken);

    // A session of subject starts: the resolution that follows judges it by
    // the factors of the account itself.
    internal void SignsIn(AuthenticationSubject subject) =>
        _evaluator.SignsIn(subject);

    // seed: the factor summary read with the session a moment ago, in place
    // of the read below. Only the first resolution after that read gets it,
    // so a later one in the same request reads the store.
    internal async Task<SessionPrincipal?> ResolveAsync(
        AuthenticationSubject subject,
        string applicationId,
        string? clientId,
        FactorSeed? seed,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        if (
            !string.Equals(
                applicationId,
                _evaluator.ApplicationId,
                StringComparison.Ordinal
            )
        )
        {
            return null;
        }
        AuthenticationPrincipalFacts? facts = await _evaluator.PrincipalAsync(
            subject,
            cancellationToken,
            _evaluator.Options.AdmissionReads == AdmissionReads.Always
        );
        if (facts is null)
        {
            return null;
        }
        // Read fresh, so a lift after an enrollment earlier in the same
        // request sees the new factor; later policy calls reuse this read.
        AuthenticationFactorState factors = await _evaluator.FactorsAsync(
            subject,
            cancellationToken,
            fresh: true,
            clientId: clientId,
            seed: seed
        );
        MfaPolicy mfa = await _evaluator.MfaPolicyAsync(
            subject,
            cancellationToken
        );
        factors = await _evaluator.WithApprovalAsync(
            subject,
            factors,
            mfa,
            clientId,
            cancellationToken
        );
        AuthenticationRequirements requirements = _evaluator.Evaluate(
            facts,
            factors,
            false,
            AuthenticationAssurance.None,
            _evaluator.Now,
            mfa,
            clientId
        );
        TasselliIdentityOptions options = _evaluator.Options;
        // Precedence: the product's restriction, then SetupRequired, then a
        // pending password change. The policy is resolved only for a marked
        // subject, so a compliant one costs nothing extra.
        SessionRestrictionPolicy? restriction = facts.Restriction
            ?? (
                requirements.SetupRequired && mfa.RestrictSetupRequiredSessions
                    ? new(
                        SessionRestrictionKind.SetupRequired,
                        mfa.SetupSessionLifetime
                    )
                    : null
            );
        if (
            restriction is null
            && factors.PasswordChangeRequired
            && _passwords is not null
            && await _passwords.PolicyAsync(subject, cancellationToken)
                is {
                    Enforcement: PasswordPolicyEnforcement.RequireChangeAtLogin,
                } policy
        )
        {
            restriction = new(
                SessionRestrictionKind.PasswordChangeRequired,
                policy.ChangeSessionLifetime
            );
        }
        SessionPolicy session = new(
            AuthenticationAssurance.Primary,
            _strong.Value.Methods,
            options.SessionMaximumAuthenticationAge
        )
        {
            // A device key asks a login for MultiFactor only under required
            // MFA, on the client that owns it, where it is a counted factor;
            // so does an approval on a browser.
            LoginRequiredAssurance =
                factors.HasFactor
                || requirements.MfaRequired
                    && (
                        factors.HasDeviceKeyFor(clientId)
                            && (
                                mfa.AllowedFactors
                                & StrongAuthenticationMethods.DeviceKey
                            ) != 0
                        || clientId is null
                            && _evaluator.Approves(
                                factors,
                                mfa,
                                SessionProfile.Browser
                            )
                    )
                    ? AuthenticationAssurance.MultiFactor
                    : null,
            AllowRecoverySessions = mfa.AllowRecoverySessions,
            ElevationLifetime = options.ElevationLifetime,
            Revocation = options.Revocation,
        };
        // Only a product restriction carries a policy; a derived one keeps
        // the options policy. The carried policy may only tighten it.
        if (facts.Restriction?.Policy is { } carried)
        {
            if (!Tightens(carried, session))
            {
                return null;
            }
            session = carried;
        }
        return new(subject, facts.Roles, session)
        {
            Restriction = restriction,
            RestrictionIsCredentialSetup =
                restriction is not null && facts.Restriction is null,
        };
    }

    // Whether carried is valid and no looser than current in any field.
    private static bool Tightens(SessionPolicy carried, SessionPolicy current)
    {
        SessionRevocationPolicy revocation = carried.Revocation
            ?? SessionRevocationPolicy.Default;
        SessionRevocationPolicy limit = current.Revocation
            ?? SessionRevocationPolicy.Default;
        return Stronger(carried.RequiredAssurance, current.RequiredAssurance)
            && carried.Methods != StrongAuthenticationMethods.None
            && (carried.Methods & ~current.Methods) == 0
            && carried.MaximumAuthenticationAge > TimeSpan.Zero
            && carried.MaximumAuthenticationAge
                <= current.MaximumAuthenticationAge
            && (
                carried.LoginRequiredAssurance is { } login
                    ? current.LoginRequiredAssurance is not { } required
                        ? Enum.IsDefined(login)
                        : Stronger(login, required)
                    : current.LoginRequiredAssurance is null
            )
            && (!carried.AllowRecoverySessions || current.AllowRecoverySessions)
            && (
                carried.ElevationLifetime is not { } elevation
                || current.ElevationLifetime is { } allowed
                    && elevation >= TimeSpan.FromMinutes(1)
                    && elevation <= allowed
            )
            && Stronger(revocation.RequiredAssurance, limit.RequiredAssurance)
            && revocation.MaximumAuthenticationAge > TimeSpan.Zero
            && revocation.MaximumAuthenticationAge
                <= limit.MaximumAuthenticationAge
            && (!revocation.AllowIndividual || limit.AllowIndividual)
            && (!revocation.AllowOthers || limit.AllowOthers)
            && (!revocation.AllowAll || limit.AllowAll);

        static bool Stronger(
            AuthenticationAssurance value,
            AuthenticationAssurance than
        ) => Enum.IsDefined(value) && AuthenticationRules.Meets(value, than);
    }
}
