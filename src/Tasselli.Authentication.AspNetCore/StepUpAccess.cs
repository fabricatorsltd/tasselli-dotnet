using System.Collections.Immutable;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.AspNetCore;

// The StepUp and TenantEntry points of a request that has a session (RFC
// 0002, Composition with existing policy): where an endpoint requirement is
// checked (the assurance wrapper), where a proof is minted (the step-up and
// reauthentication routes), at POST /session-context and inside
// RequireTasselliTenantMfaAsync. Each caller evaluates before it redeems or
// mints anything. A host that does not register AddTasselliAccess gets no
// evaluation and behaves as before.
internal static partial class StepUpAccess
{
    private static readonly TimeSpan Longest = TimeSpan.FromDays(1);
    private static readonly TimeSpan Shortest = TimeSpan.FromSeconds(10);

    // The evaluations the assurance wrapper made for an explicit tenant, so
    // RequireTasselliTenantMfaAsync for the same tenant on the same request
    // counts, writes and decides nothing twice.
    private static readonly object WrapperKey = new();

    /// <summary>
    /// The decision of an access point of the request's session, folded over
    /// the host rules and, when a tenant applies, that tenant's. The tenant is
    /// the explicit one when given and otherwise the selected context, only
    /// with AllowTenantZones; HostOnly evaluates the host rules alone. Null
    /// when the host does not use access. Throws
    /// Authentication.AccessPolicyUnavailable when the gate did not run and
    /// Authentication.AccessDenied for an explicit tenant the subject does not
    /// belong to, before any tenant store read; an Unavailable decision is
    /// returned, not thrown.
    /// </summary>
    internal static async Task<Evaluated?> EvaluateAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        AccessPoint point,
        string? tenantId,
        TenantMember member,
        AuthenticationTenantFacts? known,
        CancellationToken cancellationToken
    )
    {
        AccessGateFeature? gate = http.RequireAccessGate();
        if (gate is null)
        {
            return null;
        }
        SessionState session = feature.Identity.Session;
        IServiceProvider services = http.RequestServices;
        // The tenant first, so a store or source outage never shows before
        // the membership of the tenant is known.
        AccessTenant tenant = await TenantAsync(
            services,
            session,
            tenantId,
            member,
            known,
            cancellationToken
        );
        AccessDecision decision;
        try
        {
            decision =
                gate.Faulted || tenant.Unavailable
                    ? Failed()
                    : await DecideAsync(
                        services,
                        feature,
                        gate,
                        point,
                        tenant,
                        cancellationToken
                    );
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        // The facts of the staff, asked within the limit of an admission: the
        // tenant is unavailable, as for any other source of it.
        catch (TenantUnavailableException)
            when (services
                    .GetService<AuthenticationPolicyEvaluator>()
                    ?.PrincipalRead
                    is not null
            )
        {
            throw;
        }
#pragma warning disable CA1031 // A policy that cannot be read refuses the request; it never lets it through.
        catch (Exception)
#pragma warning restore CA1031
        {
            decision = Failed();
        }
        AccessTelemetry.Decision(point, decision);
        Observe(services, decision);
        await CountRememberedAsync(
            services,
            session,
            decision,
            tenant.Id,
            cancellationToken
        );
        return new Evaluated(decision, tenant.Id);
    }

    /// <summary>The assurance of the session's own login on this request: Primary for a session a remembered factor admitted once a point of the request decided anything but Allow, or named a tenant that did not opt in.</summary>
    internal static AuthenticationAssurance Effective(
        HttpContext http,
        SessionState session
    ) =>
        session.Authentication.RememberedFactorId is not null
        && http.RequestServices.GetRequiredService<AuthenticationActorScope>()
            .CountsAsPrimary(session.Id)
            ? AuthenticationAssurance.Primary
            : session.Authentication.Assurance;

    /// <summary>
    /// The decision of an access point for an explicit tenant the caller
    /// already proved the subject belongs to (known holds its facts), asked
    /// with the inputs EvaluateAsync gives the evaluator: the session's
    /// roles, the staff's own in an impersonation session, and a tenant only
    /// for the built-in evaluator. Nothing is counted, observed or written.
    /// The gate must have run (not Faulted).
    /// </summary>
    internal static async Task<AccessDecision> JudgeAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        AccessGateFeature gate,
        AccessPoint point,
        string tenantId,
        AuthenticationTenantFacts known,
        CancellationToken cancellationToken
    )
    {
        IServiceProvider services = http.RequestServices;
        AccessTenant tenant = await TenantAsync(
            services,
            feature.Identity.Session,
            tenantId,
            TenantMember.Admitted,
            known,
            cancellationToken
        );
        return tenant.Unavailable
            ? Failed()
            : await DecideAsync(
                services,
                feature,
                gate,
                point,
                tenant,
                cancellationToken
            );
    }

    /// <summary>
    /// The StepUp point of the assurance wrapper, on every endpoint it
    /// protects (an accept-only one included, with or without a proof): the
    /// requirement the endpoint declared with the access decision folded in,
    /// and the same floor raised on the request's AuthenticationActorScope
    /// for every later assurance check of the request. Evaluates the tenant
    /// the endpoint names (its delegate, after the delegate's own membership
    /// check), whose TenantEntry rules apply first, and otherwise the
    /// selected context. Throws Authentication.AccessDenied for a Deny or a
    /// tenant the subject does not belong to,
    /// Authentication.MfaLoginRequired for a tenant entry the session's login
    /// does not meet, Authentication.AccessPolicyUnavailable when the policy
    /// cannot be read or the row of a decision that lets the request go on
    /// cannot be written, and Authentication.InvalidInput when the delegate
    /// refuses the request's tenant id or answers an empty one; the caller
    /// answers before it redeems a proof.
    /// </summary>
    internal static async Task<(
        AssuranceRequirement? Requirement,
        bool AllowElevation,
        ZoneStepUpAge? Longer
    )> RequireAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        AssuranceRequirement? requirement,
        bool allowElevation,
        bool proof
    )
    {
        CancellationToken cancellationToken = http.RequestAborted;
        // A host without access never asks the tenant delegate.
        if (http.RequireAccessGate() is null)
        {
            return (requirement, allowElevation, null);
        }
        SessionState session = feature.Identity.Session;
        TasselliAssuranceTenant? selector = http.GetEndpoint()
            ?.Metadata.GetMetadata<TasselliAssuranceTenant>();
        // The access administration routes refuse an impersonation session
        // themselves, before the host or any tenant is asked.
        if (
            (selector?.Authorize is not null || selector?.HostAdmin is not null)
            && session.Actor is not null
        )
        {
            return (requirement, allowElevation, null);
        }
        // RequireTasselliTenant admitted the subject to the tenant the endpoint
        // runs in and evaluated its entry; such an endpoint has no selector.
        TenantAdmitted? marked = TenantAccess.Marked(http);
        string? tenantId = marked?.TenantId ?? selector?.Select(http);
        // Only null falls back to the selected context: an empty id is a
        // tenant the delegate failed to read, never "no tenant".
        if (tenantId is { Length: 0 })
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        TenantMember member = marked is null
            ? TenantMember.Unchecked
            : TenantMember.Admitted;
        if (tenantId is not null && selector?.Authorize is { } authorize)
        {
            member = await authorize(http, tenantId, cancellationToken) switch
            {
                TenantAdmission.Member => TenantMember.Admitted,
                TenantAdmission.HostOnly => TenantMember.HostOnly,
                _ => throw AuthenticationPolicyEvaluator.Denied(),
            };
        }
        // A host route of the access administration: a host administrator
        // is held to the host rules alone, so a tenant rule of the selected
        // context never locks the host out of it.
        else if (
            tenantId is null
            && selector?.HostAdmin is { } hostAdmin
            && await hostAdmin(http, cancellationToken)
        )
        {
            member = TenantMember.HostOnly;
        }
        // A request that names its tenant enters it: that tenant's entry
        // rules refuse before any proof is spent, so a later
        // RequireTasselliTenantMfaAsync never refuses a request whose proof
        // this wrapper redeemed.
        Evaluated? entry = marked?.Entry;
        if (
            tenantId is not null
            && marked is null
            && member != TenantMember.HostOnly
        )
        {
            entry = await EvaluateAsync(
                http,
                feature,
                AccessPoint.TenantEntry,
                tenantId,
                member,
                null,
                cancellationToken
            );
            if (entry is not null)
            {
                await EntryAsync(http, session, entry);
            }
        }
        Evaluated? evaluated = await EvaluateAsync(
            http,
            feature,
            AccessPoint.StepUp,
            member == TenantMember.HostOnly ? null : tenantId,
            member,
            marked?.Facts,
            cancellationToken
        );
        if (evaluated is null)
        {
            return (requirement, allowElevation, null);
        }
        await StepAsync(http, session, evaluated, proof);
        if (tenantId is not null && member != TenantMember.HostOnly)
        {
            http.Items[WrapperKey] = new WrapperEvaluation(
                tenantId,
                entry,
                evaluated
            );
        }
        if (Floor(evaluated.Decision) is not { } floor)
        {
            // Every decision Allow: the longer step-up age may apply.
            return (
                requirement,
                allowElevation,
                requirement is not null
                && evaluated.Decision.Outcome == AccessOutcome.Allow
                && entry?.Decision.Outcome is null or AccessOutcome.Allow
                    ? await ZoneStepUpAccess.LongerAsync(
                        http,
                        feature,
                        evaluated.TenantId,
                        cancellationToken
                    )
                    : null
            );
        }
        http.RequestServices.GetRequiredService<AuthenticationActorScope>()
            .RaiseFloor(floor);
        // An accept-only endpoint declares no requirement: the floor holds
        // the proof it redeems and every check downstream.
        // A raised floor means a decision that was not Allow: no longer age.
        if (requirement is null)
        {
            return (null, allowElevation, null);
        }
        (AssuranceRequirement raised, bool elevation) = Raise(
            requirement,
            allowElevation,
            evaluated.Decision
        );
        return (raised, elevation, null);
    }

    /// <summary>
    /// The StepUp point of a route that mints a proof (the step-up and
    /// reauthentication routes), before it reads its body or spends an
    /// attempt. A Deny is 403 Authentication.AccessDenied, an unreadable
    /// policy 503, and a factor outcome for a subject who has no factor to
    /// give is 403 Authentication.MfaSetupRequired. The level and age of the
    /// proof are held where an endpoint requires them.
    /// </summary>
    internal static async Task RequireMintAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature
    )
    {
        CancellationToken cancellationToken = http.RequestAborted;
        Evaluated? evaluated = await EvaluateAsync(
            http,
            feature,
            AccessPoint.StepUp,
            null,
            TenantMember.Unchecked,
            null,
            cancellationToken
        );
        if (evaluated is null)
        {
            return;
        }
        SessionState session = feature.Identity.Session;
        AccessDecision decision = evaluated.Decision;
        if (
            Floor(decision) is not null
            && !await HasFactorAsync(
                http.RequestServices,
                session.Authentication.Subject,
                TasselliAssurance.NativeClientId(feature.Client),
                cancellationToken
            )
        )
        {
            await AuditAsync(
                http,
                session,
                AccessPoint.StepUp,
                evaluated,
                false
            );
            throw StrongAuthenticationException.MfaSetupRequired(
                await http
                    .RequestServices.GetRequiredService<AuthenticationPolicyEvaluator>()
                    .FactorElsewhereAsync(
                        session.Authentication.Subject,
                        TasselliAssurance.NativeClientId(feature.Client),
                        cancellationToken
                    )
            );
        }
        await StepAsync(http, session, evaluated, false);
    }

    /// <summary>
    /// The TenantEntry point of POST /session-context for a requested
    /// context the claims source lets the subject select, before the
    /// selection is stored. A Deny, or a context the product knows no tenant
    /// facts for, is 403 Authentication.AccessDenied, a factor the session's
    /// own login does not meet 401 Authentication.MfaLoginRequired and an
    /// unreadable policy 503.
    /// </summary>
    internal static async Task RequireEntryAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        string tenantId
    )
    {
        Evaluated? evaluated = await EvaluateAsync(
            http,
            feature,
            AccessPoint.TenantEntry,
            tenantId,
            TenantMember.Selected,
            null,
            http.RequestAborted
        );
        if (evaluated is not null)
        {
            await EntryAsync(http, feature.Identity.Session, evaluated);
        }
    }

    /// <summary>
    /// The TenantEntry and StepUp points of RequireTasselliTenantMfaAsync,
    /// after the subject's membership and the product's own tenant rule; the
    /// assurance wrapper's own evaluation of the same tenant on the request
    /// stands for both, so nothing is counted or written twice. A StepUp
    /// rule that matched, the host's or the tenant's, asks the level (and for
    /// RequireFreshStepUp the age) of the request's assurance: the proof the
    /// assurance wrapper redeemed, else one redeemed here from the step-up
    /// header, else the session's own login. Unmet is 401
    /// Authentication.StepUpRequired.
    /// </summary>
    internal static async Task RequireTenantAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        string tenantId,
        AuthenticationTenantFacts tenant
    )
    {
        CancellationToken cancellationToken = http.RequestAborted;
        SessionState session = feature.Identity.Session;
        WrapperEvaluation? wrapped =
            http.Items[WrapperKey] is WrapperEvaluation seen
            && seen.TenantId == tenantId
                ? seen
                : null;
        Evaluated? entry = wrapped?.Entry
            ?? await EvaluateAsync(
                http,
                feature,
                AccessPoint.TenantEntry,
                tenantId,
                TenantMember.Admitted,
                tenant,
                cancellationToken
            );
        if (entry is null)
        {
            return;
        }
        if (wrapped is null)
        {
            await EntryAsync(http, session, entry);
        }
        AuthenticationActorScope scope =
            http.RequestServices.GetRequiredService<AuthenticationActorScope>();
        Evaluated step = wrapped?.StepUp
            ?? (
                await EvaluateAsync(
                    http,
                    feature,
                    AccessPoint.StepUp,
                    tenantId,
                    TenantMember.Admitted,
                    tenant,
                    cancellationToken
                )
            )!;
        if (wrapped is null)
        {
            await StepAsync(
                http,
                session,
                step,
                !scope.StepUpHeaderRedeemed && HasProof(http)
            );
        }
        if (Floor(step.Decision) is { } floor)
        {
            scope.RaiseFloor(floor);
            await MeetAsync(
                http,
                feature,
                scope,
                step.Decision,
                floor,
                cancellationToken
            );
        }
    }

    /// <summary>
    /// The TenantEntry point of an endpoint marked with RequireTasselliTenant
    /// whose own check evaluates the StepUp rules and redeems the proof: the
    /// decision, for that check to reuse, or null when the host does not use
    /// access. The caller has admitted the subject to the tenant.
    /// </summary>
    internal static async Task<Evaluated?> RequireTenantEntryAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        string tenantId,
        AuthenticationTenantFacts tenant
    )
    {
        Evaluated? entry = await EvaluateAsync(
            http,
            feature,
            AccessPoint.TenantEntry,
            tenantId,
            TenantMember.Admitted,
            tenant,
            http.RequestAborted
        );
        if (entry is not null)
        {
            await EntryAsync(http, feature.Identity.Session, entry);
        }
        return entry;
    }

    /// <summary>The answer a decision gives before anything is redeemed or minted: nothing for Allow and for an outcome the caller resolves itself, Authentication.AccessPolicyUnavailable (503) for an unreadable policy and Authentication.AccessDenied (403) for a Deny.</summary>
    internal static StrongAuthenticationException? Refusal(
        AccessDecision decision
    ) =>
        decision.Unavailable ? AccessGateExtensions.Unavailable()
        : decision.Outcome == AccessOutcome.Deny
            ? AuthenticationPolicyEvaluator.Denied()
        : null;

    /// <summary>The level and age a factor outcome asks of a request's assurance: MultiFactor, and for RequireFreshStepUp the rule's age; null for any other outcome.</summary>
    internal static AssuranceRequirement? Floor(AccessDecision decision) =>
        decision.Outcome switch
        {
            AccessOutcome.RequireMultiFactor => new(
                AuthenticationAssurance.MultiFactor,
                Longest
            ),
            AccessOutcome.RequireFreshStepUp => new(
                AuthenticationAssurance.MultiFactor,
                Clamp(decision.StepUpMaximumAge ?? Longest)
            ),
            _ => null,
        };

    /// <summary>
    /// The endpoint requirement with the access decision folded in as one more
    /// entry: RequireMultiFactor raises the level to MultiFactor and
    /// RequireFreshStepUp also shortens the age to the rule's, so the proof and
    /// an elevation window are both measured against it. Elevation stays allowed
    /// when the endpoint allows it.
    /// </summary>
    internal static (
        AssuranceRequirement Requirement,
        bool AllowElevation
    ) Raise(
        AssuranceRequirement requirement,
        bool allowElevation,
        AccessDecision decision
    )
    {
        if (Floor(decision) is not { } floor)
        {
            return (requirement, allowElevation);
        }
        (AssuranceRequirement? folded, bool elevation) = AssuranceFold.Fold([
            (requirement, allowElevation),
            (floor, true),
        ]);
        return (folded!, elevation);
    }

    /// <summary>
    /// The refusal of a tenant entry for the session, shared by
    /// /session-context, RequireTasselliTenantMfaAsync and the reason of
    /// /state?tenantId=: Deny, or a factor outcome (RequireFreshStepUp folds
    /// to RequireMultiFactor, as no proof can be asked at entry) that the
    /// session's own login does not meet.
    /// </summary>
    internal static bool EntryRefused(
        AccessDecision decision,
        AuthenticationAssurance sessionAssurance
    ) =>
        decision.Outcome == AccessOutcome.Deny
        || decision.Outcome
            is AccessOutcome.RequireMultiFactor
                or AccessOutcome.RequireFreshStepUp
            && !AuthenticationRules.Meets(
                sessionAssurance,
                AuthenticationAssurance.MultiFactor
            );

    /// <summary>The Authentication.AccessDenied (403) or Authentication.MfaLoginRequired (401) that a refused tenant entry answers; null when it is not refused.</summary>
    internal static StrongAuthenticationException? EntryRefusal(
        AccessDecision decision,
        AuthenticationAssurance sessionAssurance
    ) =>
        !EntryRefused(decision, sessionAssurance) ? null
        : decision.Outcome == AccessOutcome.Deny
            ? AuthenticationPolicyEvaluator.Denied()
        : new StrongAuthenticationException("Authentication.MfaLoginRequired");

    /// <summary>
    /// Writes the AccessEvaluated row of a decision that was not Allow, once
    /// the decision exists, so it is never cancelled. A refusal and a factor
    /// outcome the session does not meet on its own are written every time;
    /// one it meets (met) at most once per point, session, tenant and outcome
    /// per hour on this node, as at refresh. False, counted and logged, when
    /// the write failed: the caller refuses what would otherwise go on, and
    /// still answers a refusal as one.
    /// </summary>
    internal static async Task<bool> AuditAsync(
        HttpContext http,
        SessionState session,
        AccessPoint point,
        Evaluated evaluated,
        bool met
    )
    {
        AccessDecision decision = evaluated.Decision;
        // An unreadable policy is a failure of the host, not a decision about
        // this session: counted by the metrics, never written.
        if (decision.Outcome == AccessOutcome.Allow || decision.Unavailable)
        {
            return true;
        }
        IServiceProvider services = http.RequestServices;
        if (services.GetService<IStrongAuthenticationStore>() is not { } store)
        {
            return true;
        }
        AccessEvaluatedThrottle? throttle =
            met && Floor(decision) is not null
                ? services.GetService<AccessEvaluatedThrottle>()
                : null;
        if (
            throttle is not null
            && !throttle.TryTake(
                point,
                session.Id,
                evaluated.TenantId,
                decision.Outcome
            )
        )
        {
            return true;
        }
        try
        {
            await store.RecordAccessEvaluatedAsync(
                session.Authentication.Subject.Authority,
                session.Authentication.Subject,
                new AccessEvaluation(
                    AccessTelemetry.PointName(point),
                    AccessTelemetry.OutcomeName(decision),
                    AccessTelemetry.ReasonName(decision.Reason),
                    decision.RuleId,
                    decision.ZoneId ?? "unknown",
                    evaluated.TenantId ?? decision.CountryTenantId,
                    decision.Reason == AccessReason.Country
                        ? decision.Country
                        : null
                ),
                (
                    services.GetService<TimeProvider>() ?? TimeProvider.System
                ).GetUtcNow(),
                CancellationToken.None
            );
            return true;
        }
#pragma warning disable CA1031 // A row that cannot be written never turns a refusal into a 500; the caller refuses what would otherwise go on.
        catch (Exception error)
#pragma warning restore CA1031
        {
            throttle?.Release(
                point,
                session.Id,
                evaluated.TenantId,
                decision.Outcome
            );
            AccessTelemetry.AuditError("access_evaluated");
            LogAuditFailed(
                services
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger(typeof(StepUpAccess)),
                AccessTelemetry.PointName(point),
                session.Id,
                error
            );
            return false;
        }
    }

    /// <summary>The answer of a StepUp decision before anything is redeemed or minted: a refusal whether or not its row was written; any other outcome goes on only once its row is written, else Authentication.AccessPolicyUnavailable (503). proof: the request carries a proof that the outcome would have this request redeem.</summary>
    internal static async Task StepAsync(
        HttpContext http,
        SessionState session,
        Evaluated evaluated,
        bool proof
    )
    {
        AccessDecision decision = evaluated.Decision;
        if (Refusal(decision) is { } refusal)
        {
            await AuditAsync(
                http,
                session,
                AccessPoint.StepUp,
                evaluated,
                false
            );
            throw refusal;
        }
        if (
            !await AuditAsync(
                http,
                session,
                AccessPoint.StepUp,
                evaluated,
                Met(http, session, decision, proof)
            )
        )
        {
            throw AccessGateExtensions.Unavailable();
        }
    }

    /// <summary>Whether the request carries a step-up proof header.</summary>
    internal static bool HasProof(HttpContext http) =>
        http.Request.Headers.ContainsKey(
            http.RequestServices.GetRequiredService<
                IOptions<TasselliAssuranceOptions>
            >().Value.StepUpHeader
        );

    /// <summary>The decision of a policy that cannot be read: Unavailable, answered as 503.</summary>
    internal static AccessDecision Failed() =>
        new(AccessOutcome.Deny, null, null, AccessReason.None, null)
        {
            Unavailable = true,
        };

    /// <summary>Hands a decision to the detection state; detection never changes the answer.</summary>
    internal static void Observe(
        IServiceProvider services,
        AccessDecision decision
    )
    {
        try
        {
            services.GetService<AccessRefusals>()?.Observe(decision);
        }
#pragma warning disable CA1031 // Detection never changes the answer of an access point.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }

    /// <summary>Whether an authentication meets level within maximumAge at now. One dated after now (a clock that moved back) has no age to measure and never does.</summary>
    internal static bool Fresh(
        SessionAuthentication login,
        AuthenticationAssurance level,
        TimeSpan maximumAge,
        DateTimeOffset now
    ) =>
        AuthenticationRules.Meets(login.Assurance, level)
        && login.AuthenticatedAt <= now
        && now - login.AuthenticatedAt <= maximumAge;

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The access evaluated row of the {Point} point for session {SessionId} could not be written."
    )]
    private static partial void LogAuditFailed(
        ILogger logger,
        string point,
        Guid sessionId,
        Exception error
    );

    // The answer of a TenantEntry decision: a refusal whether or not its row
    // was written; a factor outcome the login meets goes on only once its
    // row is written.
    private static async Task EntryAsync(
        HttpContext http,
        SessionState session,
        Evaluated evaluated
    )
    {
        AccessDecision decision = evaluated.Decision;
        if (
            (
                Refusal(decision)
                ?? EntryRefusal(decision, Effective(http, session))
            ) is
            { } refusal
        )
        {
            await AuditAsync(
                http,
                session,
                AccessPoint.TenantEntry,
                evaluated,
                false
            );
            throw refusal;
        }
        if (
            !await AuditAsync(
                http,
                session,
                AccessPoint.TenantEntry,
                evaluated,
                true
            )
        )
        {
            throw AccessGateExtensions.Unavailable();
        }
    }

    // Whether the session's own login meets a factor outcome with no proof
    // in play: only then is its row throttled.
    private static bool Met(
        HttpContext http,
        SessionState session,
        AccessDecision decision,
        bool proof
    )
    {
        SessionAuthentication login = session.Authentication;
        if (
            proof
            || Floor(decision) is not { } floor
            || !AuthenticationRules.Meets(Effective(http, session), floor.Level)
        )
        {
            return false;
        }
        DateTimeOffset now = (
            http.RequestServices.GetService<TimeProvider>()
            ?? TimeProvider.System
        ).GetUtcNow();
        return Fresh(login, floor.Level, floor.MaximumAge, now);
    }

    // The level, and for RequireFreshStepUp the age, of the request's
    // assurance. Elevation never counts here, as for the product's own tenant
    // rule. A proof redeemed here is held to the same requirement, floor
    // included, that the check then asks; one below it is spent and the check
    // answers as without a proof. A header the request already redeemed, in
    // the assurance wrapper, is never redeemed again.
    private static async Task MeetAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        AuthenticationActorScope scope,
        AccessDecision decision,
        AssuranceRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        IServiceProvider services = http.RequestServices;
        AuthenticationActor actor = TasselliAssurance.SessionActor(
            feature,
            http
        );
        if (!scope.StepUpHeaderRedeemed)
        {
            await RedeemAsync(
                http,
                feature,
                scope,
                actor,
                requirement,
                cancellationToken
            );
        }
        if (decision.Outcome == AccessOutcome.RequireMultiFactor)
        {
            if (
                !AuthenticationRules.Meets(
                    scope.Apply(actor).Assurance,
                    AuthenticationAssurance.MultiFactor
                )
            )
            {
                throw new StrongAuthenticationException(
                    "Authentication.StepUpRequired"
                );
            }
            return;
        }
        // The age is held as the wrapper holds it, over the same service.
        try
        {
            await scope.RunAsAsync(actor, () =>
                TasselliAssurance
                    .Service(services, null, scope)
                    .RequireCurrentAssuranceAsync(
                        requirement,
                        false,
                        cancellationToken
                    )
            );
        }
        catch (StrongAuthenticationException error)
            when (error.Code
                    is "Authentication.ReauthenticationRequired"
                        or "Authentication.StepUpRequired"
            )
        {
            // One answer the client can always retry with a proof.
            throw new StrongAuthenticationException(
                "Authentication.StepUpRequired"
            );
        }
    }

    // A proof in the step-up header, redeemed once for the request, held to
    // the requirement the rule makes and to the session's own assurance.
    private static async Task RedeemAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        AuthenticationActorScope scope,
        AuthenticationActor actor,
        AssuranceRequirement requirement,
        CancellationToken cancellationToken
    )
    {
        IServiceProvider services = http.RequestServices;
        Microsoft.Extensions.Primitives.StringValues header =
            http.Request.Headers[
                services
                    .GetRequiredService<IOptions<TasselliAssuranceOptions>>()
                    .Value.StepUpHeader
            ];
        if (header.Count == 0)
        {
            return;
        }
        if (header.Count > 1)
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidProof"
            );
        }
        SessionAuthentication login = feature.Identity.Session.Authentication;
        VerifiedAuthentication? verified;
        scope.StepUpHeaderRedeemed = true;
        try
        {
            verified = await scope.RunAsAsync(actor, () =>
                TasselliAssurance
                    .Service(services, null)
                    .RedeemStepUpAsync(
                        header[0]!,
                        login.Subject,
                        requirement,
                        login.Assurance,
                        cancellationToken
                    )
            );
        }
        catch (StrongAuthenticationException error)
            when (error.Code
                    is "Authentication.InvalidInput"
                        or "Authentication.MethodUnavailable"
            )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidProof"
            );
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.AccessDenied")
        {
            throw AuthenticationPolicyEvaluator.Denied();
        }
        // Null: an authentic proof below the level, spent; judged as none.
        if (verified is not null)
        {
            scope.SetStepUp(verified, login.Assurance, feature.Client.Binding);
        }
    }

    // Whether the subject has a second factor the policy can ask of them, as
    // the login points count it.
    private static async Task<bool> HasFactorAsync(
        IServiceProvider services,
        AuthenticationSubject subject,
        string? clientId,
        CancellationToken cancellationToken
    )
    {
        IStrongAuthenticationStore store =
            services.GetRequiredService<IStrongAuthenticationStore>();
        AuthenticationAccount account = await store.ReadAsync(
            subject,
            cancellationToken
        ) ?? AuthenticationRules.Empty(subject);
        // A device key of the session's client is a factor to give when the
        // step-up methods offer it.
        return await services
                .GetRequiredService<LoginAccess>()
                .HasFactorAsync(account, clientId, cancellationToken)
            || DeviceKeySupport.HasKeyOn(
                account,
                clientId,
                DeviceKeySupport.ListedClients(services)
            )
                && (
                    services
                        .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                        .Value.StepUpMethods
                    & services
                        .GetRequiredService<
                            IOptions<StrongAuthenticationOptions>
                        >()
                        .Value.Methods
                    & StrongAuthenticationMethods.DeviceKey
                ) != 0;
    }

    // A session a remembered factor admitted counts as Primary on a request
    // where a point decided anything but Allow, the host's or a tenant's
    // (relaxations never survive a non-Allow outcome), and on one that names
    // a tenant that did not opt in to relaxations: the entry, the step-up and
    // the proof it redeems all ask for a live factor there.
    private static async Task CountRememberedAsync(
        IServiceProvider services,
        SessionState session,
        AccessDecision decision,
        string? tenantId,
        CancellationToken cancellationToken
    )
    {
        if (
            session.Authentication.RememberedFactorId is null
            || decision.Outcome == AccessOutcome.Allow
                && (
                    string.IsNullOrEmpty(tenantId)
                    || services.GetService<RelaxedAssurance>()
                        is not { } relaxed
                    || await relaxed.AppliesAsync(tenantId, cancellationToken)
                )
        )
        {
            return;
        }
        services
            .GetRequiredService<AuthenticationActorScope>()
            .CountAsPrimary(session.Id);
    }

    private static TimeSpan Clamp(TimeSpan age) =>
        age < Shortest ? Shortest
        : age > Longest ? Longest
        : age;

    private static async Task<AccessDecision> DecideAsync(
        IServiceProvider services,
        SessionHttpIdentityFeature feature,
        AccessGateFeature gate,
        AccessPoint point,
        AccessTenant tenant,
        CancellationToken cancellationToken
    )
    {
        SessionState session = feature.Identity.Session;
        ImmutableArray<string> actorRoles = [];
        if (session.Actor is { } staff)
        {
            // The staff's own roles, so a host rule matches both role sets. A
            // null principal denies, as everywhere a session principal is read.
            SessionPrincipal? principal =
                services.GetService<ISessionPrincipalSource>() is { } source
                    ? await source.ResolveAsync(
                        staff.Subject,
                        session.ApplicationId,
                        cancellationToken
                    )
                    : null;
            if (principal is null)
            {
                return new AccessDecision(
                    AccessOutcome.Deny,
                    null,
                    null,
                    AccessReason.None,
                    null
                );
            }
            actorRoles = principal.Roles;
        }
        (AccessDecision host, AccessDecision? tenantDecision) =
            await AccessSessionRequest.DecideAsync(
                services,
                AccessSessionRequest.Build(
                    point,
                    session,
                    gate.Address,
                    feature.Identity.Roles,
                    session.Actor?.Subject,
                    actorRoles
                ),
                tenant,
                cancellationToken
            );
        return tenantDecision is null
            ? host
            : AccessFold.Fold([host, tenantDecision]);
    }

    // The tenant of the point. An explicit tenant stands alone and must be
    // one the subject belongs to (or one the caller's own check admitted);
    // only without one does the selected context stand in, and only with
    // tenant policy on, where the claims source lets this subject select it.
    // Membership is asked before any tenant store is read. A host's own
    // evaluator is given no tenant (AccessSessionRequest), so past the
    // membership of an explicit tenant nothing more is read for it.
    private static async Task<AccessTenant> TenantAsync(
        IServiceProvider services,
        SessionState session,
        string? tenantId,
        TenantMember member,
        AuthenticationTenantFacts? known,
        CancellationToken cancellationToken
    )
    {
        if (member == TenantMember.HostOnly)
        {
            return default;
        }
        if (string.IsNullOrEmpty(tenantId))
        {
            return await AccessSessionRequest.ContextTenantAsync(
                services,
                session,
                session.Actor?.Subject,
                cancellationToken
            );
        }
        bool evaluates = AccessSessionRequest.EvaluatesTenants(services);
        if (member != TenantMember.Unchecked && !evaluates)
        {
            return default;
        }
        AuthenticationPolicyEvaluator? principals =
            services.GetService<AuthenticationPolicyEvaluator>();
        if (
            principals is null
            && known is null
            && member == TenantMember.Unchecked
        )
        {
            throw new InvalidOperationException(
                "A tenant of an access point needs AddTasselliIdentity."
            );
        }
        try
        {
            AccessTenant tenant =
                known is not null ? new(tenantId, known.Roles, false, false)
                : principals is null ? new(tenantId, [], false, false)
                : await AccessSessionRequest.FactsAsync(
                    services,
                    session.Authentication.Subject,
                    tenantId,
                    cancellationToken
                );
            if (tenant.Refused)
            {
                switch (member)
                {
                    case TenantMember.Unchecked:
                        throw AuthenticationPolicyEvaluator.Denied();
                    // The caller's own check admitted the subject: a tenant
                    // without facts has no tenant roles.
                    case TenantMember.Admitted:
                        tenant = new(tenantId, [], false, false);
                        break;
                    // A context the claims source admitted but the product
                    // knows no tenant for refuses, as at the selected context
                    // fallback and at refresh.
                    default:
                        break;
                }
            }
            return evaluates ? tenant : default;
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (StrongAuthenticationException)
        {
            throw;
        }
#pragma warning disable CA1031 // A source that cannot answer refuses the request; it never lets it through.
        catch (Exception)
#pragma warning restore CA1031
        {
            return AccessTenant.Failed;
        }
    }

    /// <summary>What an evaluation decided and for which tenant.</summary>
    internal sealed record Evaluated(AccessDecision Decision, string? TenantId);

    // What the assurance wrapper evaluated for the explicit tenant of its
    // endpoint on this request.
    private sealed record WrapperEvaluation(
        string TenantId,
        Evaluated? Entry,
        Evaluated StepUp
    );
}

/// <summary>Whether the caller already proved the subject belongs to the explicit tenant of a point.</summary>
internal enum TenantMember
{
    /// <summary>Not yet: the product's tenant facts decide, and none is a 403.</summary>
    Unchecked = 0,

    /// <summary>The caller's own check admitted the subject; a tenant without facts has no tenant roles.</summary>
    Admitted = 1,

    /// <summary>The claims source lets the subject select the context; a tenant without facts is a tenant Deny.</summary>
    Selected = 2,

    /// <summary>No tenant applies, not even the selected context: the host rules alone.</summary>
    HostOnly = 3,
}

/// <summary>What the membership check of a TasselliAssuranceTenant answered.</summary>
internal enum TenantAdmission
{
    /// <summary>Refused: 403 Authentication.AccessDenied before any policy is read.</summary>
    Refused = 0,

    /// <summary>Admitted to the tenant, whose rules apply with the host's.</summary>
    Member = 1,

    /// <summary>Admitted and held to the host rules alone, as a host administrator on the access administration routes.</summary>
    HostOnly = 2,
}
