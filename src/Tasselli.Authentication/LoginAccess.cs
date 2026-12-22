using System.Collections.Immutable;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication;

// What one Login evaluation found: the decision, the host zone the request
// address is inside and the listed remembered factor zone it is inside,
// which the continuation keeps for every step.
internal sealed record LoginAccessResult(
    AccessDecision Decision,
    string? HostZoneId,
    string? RelaxationZoneId = null,
    string? StepUpZoneId = null
);

// A store that writes the access audit detail through a model of its own:
// the start check of AddTasselliAccess asks it, without a connection, whether
// that model maps the detail.
internal interface IAccessAuditMapping
{
    bool MapsAccessAudit();
}

// The Login point for the services that run a login (RFC 0002, Composition
// with existing policy). It is active only on a request whose route named
// the Login point on the scoped IAccessRequestContext, so a host without
// AddTasselliAccess, a service called outside a login route (the security
// drill, a host's own flow) and a route of another point all behave as
// before. One evaluation per subject and method per request: the password
// service and the login flow share it, so a decision is counted and audited
// once. It reads Decision.Outcome, never the pre-session status, which maps
// RequireMultiFactor to Unavailable.
internal sealed class LoginAccess
{
    private const StrongAuthenticationMethods Factors =
        StrongAuthenticationMethods.Totp | StrongAuthenticationMethods.Passkey;

    private readonly IAccessRequestContext? _context;
    private readonly IAccessPolicyEvaluator? _evaluator;
    private readonly AuthenticationPolicyEvaluator? _principals;
    private readonly IStrongAuthenticationStore _accounts;
    private readonly string _authority;
    private readonly StrongAuthenticationMethods _methods;
    private readonly StrongAuthenticationMethods _allowed;
    private readonly TimeProvider _clock;
    private readonly ISecuritySignalWriter? _signals;
    private readonly AccessRefusals? _refusals;
    private readonly AccessAddressWatch? _addresses;
    private readonly AccessPolicySnapshot? _snapshot;
    private readonly Dictionary<
        (AuthenticationSubject, LoginMethods),
        Judged
    > _results = [];

    // True when the request's route is a Login point of a host that
    // registered access.
    internal bool Active =>
        _context is { Point: AccessPoint.Login } && _evaluator is not null;

    // The native clients a device key counts on (DeviceKeySupport).
    internal ImmutableArray<string> DeviceKeyClients { get; init; } = [];

    /// <summary>The snapshot of AddTasselliAccess when its own evaluator decides, else null: the remembered factor needs both.</summary>
    internal AccessPolicySnapshot? RelaxationSnapshot =>
        Active && _evaluator is AccessPolicyEvaluator ? _snapshot : null;

    // methods: the host's strong methods, without Passkey when no verifier
    // is registered. allowed: AllowedFactors of the options, used when no
    // identity policy evaluator gives the subject's own.
    internal LoginAccess(
        IAccessRequestContext? context,
        IAccessPolicyEvaluator? evaluator,
        AuthenticationPolicyEvaluator? principals,
        IStrongAuthenticationStore accounts,
        string authority,
        StrongAuthenticationMethods methods,
        StrongAuthenticationMethods allowed,
        TimeProvider clock,
        ISecuritySignalWriter? signals,
        AccessRefusals? refusals = null,
        AccessAddressWatch? addresses = null,
        AccessPolicySnapshot? snapshot = null
    )
    {
        _context = context;
        _evaluator = evaluator;
        _principals = principals;
        _accounts = accounts;
        _authority = authority;
        _methods = methods;
        _allowed = allowed;
        _clock = clock;
        _signals = signals;
        _refusals = refusals;
        _addresses = addresses;
        _snapshot = snapshot;
    }

    // One registration for every caller that registers it: the identity
    // services and AddTasselliAccess, so a host with access and without the
    // identity services still judges its session /login.
    internal static void Register(IServiceCollection services) =>
        services.TryAddScoped(provider =>
        {
            StrongAuthenticationMethods methods = provider
                .GetRequiredService<IOptions<StrongAuthenticationOptions>>()
                .Value.Methods;
            return new LoginAccess(
                provider.GetService<IAccessRequestContext>(),
                provider.GetService<IAccessPolicyEvaluator>(),
                provider.GetService<AuthenticationPolicyEvaluator>(),
                provider.GetRequiredService<IStrongAuthenticationStore>(),
                provider
                    .GetRequiredService<IOptions<StrongAuthenticationOptions>>()
                    .Value.Authority,
                provider.GetService<IPasskeyVerifier>() is null
                    ? methods & ~StrongAuthenticationMethods.Passkey
                    : methods,
                provider
                    .GetService<IOptions<TasselliIdentityOptions>>()
                    ?.Value.Mfa.AllowedFactors
                    ?? Factors,
                provider.GetService<TimeProvider>() ?? TimeProvider.System,
                provider.GetService<ISecuritySignalWriter>(),
                provider.GetService<AccessRefusals>(),
                provider.GetService<AccessAddressWatch>(),
                provider.GetService<AccessPolicySnapshot>()
            )
            {
                DeviceKeyClients = DeviceKeySupport.ListedClients(provider),
            };
        });

    /// <summary>The Login decision for the subject, or null when access is not active for this request, acted on: counted, and audited once when it is not Allow. Throws Authentication.AccessPolicyUnavailable (503) when the policy could not be read.</summary>
    internal async Task<LoginAccessResult?> EvaluateAsync(
        AuthenticationSubject subject,
        LoginMethods method,
        CancellationToken cancellationToken
    )
    {
        if (
            await JudgeCoreAsync(subject, method, cancellationToken)
            is not { } judged
        )
        {
            return null;
        }
        if (!judged.Counted)
        {
            judged.Counted = true;
            AccessTelemetry.Decision(AccessPoint.Login, judged.Result.Decision);
            // A decision with a subject has its own evaluated row below, so
            // only the block and country signals are raised.
            _refusals?.Observe(judged.Result.Decision);
            if (!judged.Result.Decision.Unavailable)
            {
                _addresses?.ObserveSubject(
                    _context!.Address,
                    judged.Result.HostZoneId,
                    AuthenticationRules.SubjectKey(subject)
                );
            }
        }
        AccessDecision decision = judged.Result.Decision;
        if (decision.Unavailable)
        {
            throw Unavailable();
        }
        if (decision.Outcome != AccessOutcome.Allow && !judged.Recorded)
        {
            judged.Recorded = true;
            // The real reason of a refusal that answers as a wrong
            // credential, in the slot of the rejection row it replaces.
            // Written once the decision exists, so a client that goes away
            // never keeps the row from being written.
            await _accounts.RecordAccessEvaluatedAsync(
                _authority,
                subject,
                new AccessEvaluation(
                    AccessTelemetry.PointName(AccessPoint.Login),
                    AccessTelemetry.OutcomeName(decision),
                    AccessTelemetry.ReasonName(decision.Reason),
                    decision.RuleId,
                    decision.ZoneId ?? "unknown",
                    null,
                    decision.Reason == AccessReason.Country
                        ? decision.Country
                        : null
                ),
                _clock.GetUtcNow(),
                CancellationToken.None
            );
        }
        return judged.Result;
    }

    /// <summary>The Login decision without acting on it: nothing is counted, audited or thrown, an unreadable policy included. The password service runs it for every resolved subject, so a wrong password reads what a Deny reads; EvaluateAsync acts on the same decision later.</summary>
    internal async Task<LoginAccessResult?> JudgeAsync(
        AuthenticationSubject subject,
        LoginMethods method,
        CancellationToken cancellationToken
    ) => (await JudgeCoreAsync(subject, method, cancellationToken))?.Result;

    /// <summary>The session /login (RFC 0002): a login of its own, judged with the subject of the proof once the proof is spent and before the session is returned. The proof's method is not known, so every rule that names a method applies. A Deny is Authentication.AccessDenied. RequireMultiFactor (or RequireFreshStepUp) admits a login that took a second factor; a Primary one is Authentication.MfaSetupRequired for a subject without a factor and Authentication.MfaLoginRequired for one with a factor. Throws when access refuses; does nothing when access is not active.</summary>
    internal async Task AdmitProofAsync(
        SessionAuthentication login,
        string? clientId,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(login);
        LoginAccessResult? result = await EvaluateAsync(
            login.Subject,
            LoginMethods.Password
                | LoginMethods.Passkey
                | LoginMethods.ExternalProvider
                | LoginMethods.EmailLink,
            cancellationToken
        );
        if (result is null)
        {
            return;
        }
        if (result.Decision.Outcome == AccessOutcome.Deny)
        {
            throw AuthenticationPolicyEvaluator.Denied();
        }
        if (
            RequiresMultiFactor(result.Decision.Outcome)
            && !TookSecondFactor(login.Assurance)
        )
        {
            if (
                await HasFactorAsync(
                    await _accounts.ReadAsync(login.Subject, cancellationToken)
                        ?? AuthenticationRules.Empty(login.Subject),
                    clientId,
                    cancellationToken
                )
            )
            {
                throw new StrongAuthenticationException(
                    "Authentication.MfaLoginRequired"
                );
            }
            throw StrongAuthenticationException.MfaSetupRequired(
                await FactorElsewhereAsync(
                    login.Subject,
                    clientId,
                    cancellationToken
                )
            );
        }
    }

    /// <summary>tasselli.access.deny: a policy Deny that followed a valid factor. Best effort.</summary>
    internal void SignalDeny(AuthenticationSubject subject)
    {
        if (_signals is null)
        {
            return;
        }
        try
        {
            _signals.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    SecurityRules.AccessDeny,
                    SecuritySeverity.Medium,
                    _clock.GetUtcNow()
                )
                {
                    SubjectKey = AuthenticationRules.SubjectKey(subject),
                }
            );
        }
#pragma warning disable CA1031 // A broken writer never changes the answer; the writer counts what it refuses.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }

    /// <summary>The second factors the access policy can ask of the subject: an enrolled TOTP or passkey the host's methods admit (a passkey only with a verifier) and the subject's AllowedFactors allow, and a device key of the native client clientId when DeviceKeyOptions lists that client and the methods and AllowedFactors admit it, or on a browser (a null clientId) an approval signed with a key of any listed client. The password service, the login flow and the session /login share it, so all three take the same factor or no-factor path.</summary>
    internal async Task<StrongAuthenticationMethods> FactorsAsync(
        AuthenticationAccount account,
        string? clientId,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(account);
        StrongAuthenticationMethods allowed = _principals is null
            ? _allowed
            : (
                await _principals.MfaPolicyAsync(
                    account.Subject,
                    cancellationToken
                )
            ).AllowedFactors;
        StrongAuthenticationMethods enrolled =
            Enrolled(account)
            | (
                DeviceKeySupport.HasKeyOn(account, clientId, DeviceKeyClients)
                    ? StrongAuthenticationMethods.DeviceKey
                    : default
            )
            | (
                clientId is null
                && IdentityPolicyRules.AllowsApproval(allowed)
                && DeviceKeySupport.HasListedKey(account, DeviceKeyClients)
                    ? StrongAuthenticationMethods.DeviceKeyApproval
                    : default
            );
        return enrolled
            & _methods
            & allowed
            & (
                Factors
                | StrongAuthenticationMethods.DeviceKey
                | StrongAuthenticationMethods.DeviceKeyApproval
            );
    }

    /// <summary>Whether the refusal for want of a factor should say that the subject's factor is a device key of another client.</summary>
    internal async Task<bool> FactorElsewhereAsync(
        AuthenticationSubject subject,
        string? clientId,
        CancellationToken cancellationToken
    ) =>
        _principals is not null
        && await _principals.FactorElsewhereAsync(
            subject,
            clientId,
            cancellationToken
        );

    /// <summary>Whether FactorsAsync names any factor.</summary>
    internal async Task<bool> HasFactorAsync(
        AuthenticationAccount account,
        string? clientId,
        CancellationToken cancellationToken
    ) =>
        await FactorsAsync(account, clientId, cancellationToken)
        != StrongAuthenticationMethods.None;

    // A login that took a second factor: a recovery code counts, as the
    // login flow offers it among the factors RequireMultiFactor asks for.
    internal static bool TookSecondFactor(AuthenticationAssurance assurance) =>
        AuthenticationRules.Meets(assurance, AuthenticationAssurance.Recovery);

    /// <summary>The state a continuation keeps after this step: the strictest decision so far and the host zone every step shared. first is true when no step came before (the primary); a later step without a stored state is a continuation from before the upgrade, which can never share a zone.</summary>
    internal static LoginAccessState Fold(
        LoginAccessState? stored,
        bool first,
        LoginAccessResult current
    )
    {
        List<AccessDecision> all = [current.Decision];
        if (stored is not null)
        {
            all.Add(
                new AccessDecision(
                    // A stored outcome outside the defined ones is a Deny.
                    Enum.IsDefined((AccessOutcome)stored.Outcome)
                        ? (AccessOutcome)stored.Outcome
                        : AccessOutcome.Deny,
                    stored.RuleId,
                    null,
                    AccessReason.Rule,
                    stored.Outcome == (int)AccessOutcome.RequireFreshStepUp
                        ? TimeSpan.FromTicks(
                            stored.StepUpMaximumAgeTicks
                                ?? TimeSpan.MaxValue.Ticks
                        )
                        : null
                )
            );
        }
        AccessDecision folded = AccessFold.Fold(all);
        string? zone =
            first ? current.HostZoneId
            : stored?.HostZoneId is { } shared && shared == current.HostZoneId
                ? shared
            : null;
        // The same rule for the listed zone of the remembered factor, kept
        // apart from the host zone, which host zones that overlap can make
        // differ.
        string? relaxation =
            first ? current.RelaxationZoneId
            : stored?.RelaxationZoneId is { } same
            && same == current.RelaxationZoneId
                ? same
            : null;
        // And for the listed zone of the longer step-up.
        string? stepUp =
            first ? current.StepUpZoneId
            : stored?.StepUpZoneId is { } shared2
            && shared2 == current.StepUpZoneId
                ? shared2
            : null;
        return new(
            (int)folded.Outcome,
            folded.RuleId,
            folded.StepUpMaximumAge?.Ticks,
            zone,
            relaxation,
            stepUp
        );
    }

    // Fails closed: a stored outcome outside the defined ones denies.
    internal static bool Denies(LoginAccessState? state) =>
        state is not null
        && (
            state.Outcome == (int)AccessOutcome.Deny
            || !Enum.IsDefined((AccessOutcome)state.Outcome)
        );

    // RequireFreshStepUp has no extra meaning at login: it folds to
    // RequireMultiFactor.
    internal static bool RequiresMultiFactor(LoginAccessState? state) =>
        state?.Outcome
            is (int)AccessOutcome.RequireMultiFactor
                or (int)AccessOutcome.RequireFreshStepUp;

    internal static bool RequiresMultiFactor(AccessOutcome outcome) =>
        outcome
            is AccessOutcome.RequireMultiFactor
                or AccessOutcome.RequireFreshStepUp;

    internal static StrongAuthenticationException Unavailable() =>
        new(AccessPolicyUnavailableError.DefaultCode);

    /// <summary>Whether the address of this request is inside the listed remembered factor zone; false for an unknown zone, an unknown address or a request that is not a Login point.</summary>
    internal bool InsideRelaxationZone(string zoneId) =>
        RelaxationSnapshot?.RelaxationZoneContains(zoneId, _context!.Address)
        == true;

    private async Task<Judged?> JudgeCoreAsync(
        AuthenticationSubject subject,
        LoginMethods method,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        if (!Active)
        {
            return null;
        }
        if (_results.TryGetValue((subject, method), out Judged? kept))
        {
            return kept;
        }
        IPAddress? address = _context!.Address;
        AccessDecision decision;
        if (!_context.IsAvailable)
        {
            decision = UnavailableDecision();
        }
        else
        {
            try
            {
                AuthenticationPrincipalFacts? facts = _principals is null
                    ? null
                    : await _principals.PrincipalAsync(
                        subject,
                        cancellationToken
                    );
                decision =
                    _principals is not null && facts is null
                        // A null principal denies, so an outage of the
                        // product facts fails closed.
                        ? new AccessDecision(
                            AccessOutcome.Deny,
                            null,
                            null,
                            AccessReason.None,
                            null
                        )
                        : await _evaluator!.EvaluateAsync(
                            new AccessRequest(
                                AccessPoint.Login,
                                subject,
                                address,
                                method,
                                facts?.Roles ?? []
                            ),
                            cancellationToken
                        );
            }
            catch (OperationCanceledException)
                when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
#pragma warning disable CA1031 // A policy that cannot be read refuses the login; it never lets it through.
            catch (Exception)
#pragma warning restore CA1031
            {
                decision = UnavailableDecision();
            }
        }
        Judged judged = new(
            new(
                decision,
                (_evaluator as AccessPolicyEvaluator)?.HostZoneOf(address),
                RelaxationZoneOf(address),
                StepUpZoneOf(address)
            )
        );
        _results[(subject, method)] = judged;
        return judged;
    }

    // The listed remembered factor zone of the address. Only the policy
    // evaluator of AddTasselliAccess knows the zones: a host's own evaluator
    // gives no relaxation.
    private string? RelaxationZoneOf(IPAddress? address) =>
        _evaluator is AccessPolicyEvaluator
            ? _snapshot?.RelaxationZoneOf(address)
            : null;

    // The listed ZoneStepUp zone of the address, with the same rule.
    private string? StepUpZoneOf(IPAddress? address) =>
        _evaluator is AccessPolicyEvaluator
            ? _snapshot?.StepUpZoneOf(address)
            : null;

    private static StrongAuthenticationMethods Enrolled(
        AuthenticationAccount account
    ) =>
        (account.Totp is null ? default : StrongAuthenticationMethods.Totp)
        | (
            account.Passkeys.IsDefaultOrEmpty
                ? default
                : StrongAuthenticationMethods.Passkey
        );

    private static AccessDecision UnavailableDecision() =>
        new(AccessOutcome.Deny, null, null, AccessReason.None, null)
        {
            Unavailable = true,
        };

    // One evaluation of a request, and what was done with it.
    private sealed class Judged(LoginAccessResult result)
    {
        public LoginAccessResult Result { get; } = result;

        public bool Counted { get; set; }

        public bool Recorded { get; set; }
    }
}
