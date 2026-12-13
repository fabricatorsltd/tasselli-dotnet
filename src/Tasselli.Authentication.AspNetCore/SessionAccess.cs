using System.Collections.Immutable;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.AspNetCore;

// The access checks of the two session routes that run inside the session
// service (RFC 0002, Session behavior when the address changes): the Refresh
// point of /refresh and the StepUp point of /elevate. Each runs after the
// principal read and before anything rotates or is redeemed; the service acts
// on what these return. A route that is not an access point of its host (no
// AddTasselliAccess) gets no check and behaves as before.
internal sealed partial class SessionAccess
{
    private readonly HttpContext _http;
    private readonly AccessGateFeature _gate;

    private SessionAccess(HttpContext http, AccessGateFeature gate)
    {
        _http = http;
        _gate = gate;
    }

    /// <summary>The check of /refresh: null when access is not registered or ReevaluateOnRefresh is off. Throws Authentication.AccessPolicyUnavailable when access is registered and the gate did not run.</summary>
    internal static Func<
        RefreshAccessContext,
        CancellationToken,
        ValueTask<RefreshAccessOutcome>
    >? RefreshCheck(HttpContext http)
    {
        AccessGateFeature? gate = http.RequireAccessGate();
        if (
            gate is null
            || !http
                .RequestServices.GetRequiredService<
                    IOptions<TasselliAccessOptions>
                >()
                .Value.ReevaluateOnRefresh
        )
        {
            return null;
        }
        return new SessionAccess(http, gate).RefreshAsync;
    }

    /// <summary>The check of /elevate: null when access is not registered. Throws Authentication.AccessPolicyUnavailable when access is registered and the gate did not run.</summary>
    internal static Func<
        ElevateAccessContext,
        CancellationToken,
        ValueTask
    >? ElevateCheck(HttpContext http)
    {
        AccessGateFeature? gate = http.RequireAccessGate();
        if (gate is null)
        {
            return null;
        }
        return new SessionAccess(http, gate).ElevateAsync;
    }

    /// <summary>The Refresh point. A block that matched since the gate looked answers InvalidSession and revokes nothing; a host Deny revokes; a host RequireMultiFactor (RequireFreshStepUp folds to it) revokes a session below MultiFactor, except a SetupRequired session, which that outcome admitted; a tenant Deny, or a tenant factor on a session below MultiFactor, clears the selected context; an unreadable policy, or an evaluated row that cannot be written for a refresh that would rotate, is Unavailable.</summary>
    internal async ValueTask<RefreshAccessOutcome> RefreshAsync(
        RefreshAccessContext context,
        CancellationToken cancellationToken
    )
    {
        SessionState session = context.Session;
        Evaluation found;
        try
        {
            found = await EvaluateAsync(
                AccessPoint.Refresh,
                session,
                context.Roles,
                context.Actor,
                context.ActorRoles,
                cancellationToken
            );
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A policy that cannot be read refuses the refresh; it never lets it through.
        catch (Exception)
#pragma warning restore CA1031
        {
            found = Evaluation.Failed();
        }
        // From here on a decision exists: nothing below is cancelled, so
        // a client that goes away cannot keep its session from the revoke.
        AccessDecision host = found.Host;
        if (host.Unavailable)
        {
            Observe(AccessPoint.Refresh, session, host);
            return RefreshAccessOutcome.Unavailable;
        }
        bool belowMultiFactor = !AuthenticationRules.Meets(
            session.Authentication.Assurance,
            AuthenticationAssurance.MultiFactor
        );
        AccessDecision? tenant = found.Tenant;
        if (
            host.Outcome == AccessOutcome.Deny
            && host.Reason == AccessReason.Block
        )
        {
            // Matched after the gate looked: the answer and the effect of a
            // block at refresh, a refusal with nothing revoked.
            Observe(AccessPoint.Refresh, session, host);
            throw new StrongAuthenticationException(
                "Authentication.InvalidSession"
            );
        }
        // A policy that cannot be read wins over every outcome, as in the
        // fold: nothing is revoked on a tenant that cannot be known.
        if (tenant is not null && tenant.Unavailable)
        {
            Observe(AccessPoint.Refresh, session, tenant);
            return RefreshAccessOutcome.Unavailable;
        }
        if (host.Outcome == AccessOutcome.Deny)
        {
            Observe(AccessPoint.Refresh, session, host);
            // The revoke does not wait on the row: a row that cannot be
            // written is counted and logged, and the session still ends.
            await AuditAsync(AccessPoint.Refresh, session, host, null);
            return RefreshAccessOutcome.Revoke;
        }
        // A SetupRequired session is what RequireMultiFactor gives a subject
        // without a factor at login: it can only enroll one, so the same
        // outcome at refresh leaves it to finish.
        if (
            host.Outcome != AccessOutcome.Allow
            && belowMultiFactor
            && session.Restriction?.Kind != SessionRestrictionKind.SetupRequired
        )
        {
            // RequireFreshStepUp has no meaning at refresh: a proof cannot
            // be asked for there, so it folds to RequireMultiFactor.
            Observe(AccessPoint.Refresh, session, host);
            await AuditAsync(AccessPoint.Refresh, session, host, null);
            return RefreshAccessOutcome.RequireMultiFactor;
        }
        // Only host outcomes end or refuse a session. A tenant Deny clears
        // the selected context, which a session that other tenants use
        // survives; so does a tenant factor (or age, folded to a factor) on
        // a session below MultiFactor, as nothing at refresh can meet it and
        // the client selects the context again, which asks the tenant entry
        // point. A MultiFactor session meets a tenant's factor as it meets
        // the host's, and keeps its context.
        if (
            tenant is not null
            && (
                tenant.Outcome == AccessOutcome.Deny
                || tenant.Outcome != AccessOutcome.Allow && belowMultiFactor
            )
        )
        {
            Observe(AccessPoint.Refresh, session, tenant);
            return await AuditAsync(
                AccessPoint.Refresh,
                session,
                tenant,
                session.ContextId
            )
                ? RefreshAccessOutcome.ClearContext
                : RefreshAccessOutcome.Unavailable;
        }
        // Nothing refuses: a host outcome the session meets, else a tenant
        // one, is written at most once per session and hour.
        AccessDecision chosen =
            host.Outcome != AccessOutcome.Allow || tenant is null
                ? host
                : tenant;
        Observe(AccessPoint.Refresh, session, chosen);
        if (chosen.Outcome == AccessOutcome.Allow)
        {
            return RefreshAccessOutcome.Continue;
        }
        AccessEvaluatedThrottle? throttle =
            _http.RequestServices.GetService<AccessEvaluatedThrottle>();
        if (throttle is not null && !throttle.TryTake(session.Id))
        {
            return RefreshAccessOutcome.Continue;
        }
        if (
            await AuditAsync(
                AccessPoint.Refresh,
                session,
                chosen,
                ReferenceEquals(chosen, tenant) ? session.ContextId : null
            )
        )
        {
            return RefreshAccessOutcome.Continue;
        }
        throttle?.Release(session.Id);
        return RefreshAccessOutcome.Unavailable;
    }

    /// <summary>The StepUp point at /elevate, before the proof is consumed. A Deny is Authentication.AccessDenied (403); an unreadable policy, or an evaluated row that cannot be written for an outcome that would redeem the proof, is Authentication.AccessPolicyUnavailable (503); all are thrown so the proof stays unspent. RequireMultiFactor and RequireFreshStepUp change nothing here: the level and the age of the proof are measured where an endpoint requires them, which counts the elevation window.</summary>
    internal async ValueTask ElevateAsync(
        ElevateAccessContext context,
        CancellationToken cancellationToken
    )
    {
        SessionState session = context.Session;
        Evaluation found;
        try
        {
            found = await EvaluateAsync(
                AccessPoint.StepUp,
                session,
                context.Roles,
                null,
                [],
                cancellationToken
            );
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A policy that cannot be read refuses the request; it never lets it through.
        catch (Exception)
#pragma warning restore CA1031
        {
            found = Evaluation.Failed();
        }
        AccessDecision decision = found.Tenant is null
            ? found.Host
            : AccessFold.Fold([found.Host, found.Tenant]);
        Observe(AccessPoint.StepUp, session, decision);
        if (decision.Unavailable)
        {
            throw AccessGateExtensions.Unavailable();
        }
        if (decision.Outcome == AccessOutcome.Allow)
        {
            return;
        }
        bool written = await AuditAsync(
            AccessPoint.StepUp,
            session,
            decision,
            ReferenceEquals(decision, found.Tenant) ? session.ContextId : null
        );
        if (decision.Outcome == AccessOutcome.Deny)
        {
            throw AuthenticationPolicyEvaluator.Denied();
        }
        // A proof is redeemed only after its row is written.
        if (!written)
        {
            throw AccessGateExtensions.Unavailable();
        }
    }

    // The host decision and, when the session's selected context is a tenant
    // the subject belongs to and tenant policy is on, the tenant's.
    private async Task<Evaluation> EvaluateAsync(
        AccessPoint point,
        SessionState session,
        ImmutableArray<string> roles,
        AuthenticationSubject? actor,
        ImmutableArray<string> actorRoles,
        CancellationToken cancellationToken
    )
    {
        if (_gate.Faulted)
        {
            return Evaluation.Failed();
        }
        IServiceProvider services = _http.RequestServices;
        AuthenticationSubject subject = session.Authentication.Subject;
        AccessRequest request = new(
            point,
            subject,
            _gate.Address,
            LoginMethods.None,
            roles
        )
        {
            Actor = actor,
            ActorRoles = actorRoles,
        };
        IAccessPolicyEvaluator evaluator =
            services.GetRequiredService<IAccessPolicyEvaluator>();
        if (evaluator is not AccessPolicyEvaluator split)
        {
            // A host's own evaluator folds what it knows into one decision,
            // which stands for the host's; it is given no tenant, so no
            // tenant source is read for it.
            return new(
                await evaluator.EvaluateAsync(request, cancellationToken),
                null
            );
        }
        // The tenant first, so a store or source outage never shows before
        // the membership of the context is known.
        TenantFacts tenant = await TenantAsync(
            services,
            session,
            actor,
            cancellationToken
        );
        if (tenant.Unavailable)
        {
            return Evaluation.Failed();
        }
        if (tenant.Refused)
        {
            // The product knows no such tenant for a subject it let select
            // it: the tenant's decision is a Deny, and the host's still holds.
            return new(
                await evaluator.EvaluateAsync(request, cancellationToken),
                new AccessDecision(
                    AccessOutcome.Deny,
                    null,
                    null,
                    AccessReason.None,
                    null
                )
            );
        }
        if (tenant.Id is null)
        {
            return new(
                await evaluator.EvaluateAsync(request, cancellationToken),
                null
            );
        }
        (AccessDecision host, AccessDecision? tenantDecision) =
            await split.EvaluateSplitAsync(
                request with
                {
                    TenantId = tenant.Id,
                    TenantRoles = tenant.Roles,
                },
                cancellationToken
            );
        return new(host, tenantDecision);
    }

    // The selected context as a tenant: only where tenant policy is on, a
    // context is selected, the claims source lets this subject select it
    // (the actor named in an impersonation session), and the product knows
    // the subject's roles in it. A context the source refuses is cleared
    // after the rotation by the assertion issuer, so it has no tenant here.
    private static async Task<TenantFacts> TenantAsync(
        IServiceProvider services,
        SessionState session,
        AuthenticationSubject? actor,
        CancellationToken cancellationToken
    )
    {
        if (
            session.ContextId is not { } contextId
            || !services
                .GetRequiredService<IOptions<TasselliAccessOptions>>()
                .Value.AllowTenantZones
            || services.GetService<ISessionClaimsSource>() is not { } claims
        )
        {
            return default;
        }
        try
        {
            if (
                !await claims.CanSelectContextAsync(
                    session.Authentication.Subject,
                    session.ApplicationId,
                    contextId,
                    actor,
                    cancellationToken
                )
            )
            {
                return default;
            }
            if (
                services.GetService<AuthenticationPolicyEvaluator>()
                is not { } principals
            )
            {
                return new(contextId, [], false, false);
            }
            AuthenticationTenantFacts? facts = await principals.TenantAsync(
                session.Authentication.Subject,
                contextId,
                cancellationToken
            );
            return facts is null
                ? new(null, [], true, false)
                : new(contextId, facts.Roles, false, false);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A source that cannot answer refuses the request; it never lets it through.
        catch (Exception)
#pragma warning restore CA1031
        {
            return new(null, [], false, true);
        }
    }

    // Counts a decision with a subject and hands it to the detection state,
    // as the Login point does: the block and country signals (the subject
    // has its own evaluated row, so nothing is counted for the hourly row)
    // and, at refresh, the subject and address of the address rules.
    private void Observe(
        AccessPoint point,
        SessionState session,
        AccessDecision decision
    )
    {
        AccessTelemetry.Decision(point, decision);
        IServiceProvider services = _http.RequestServices;
        services.GetService<AccessRefusals>()?.Observe(decision);
        if (point != AccessPoint.Refresh || decision.Unavailable)
        {
            return;
        }
        services
            .GetService<AccessAddressWatch>()
            ?.ObserveSubject(
                _gate.Address,
                (
                    services.GetService<IAccessPolicyEvaluator>()
                    as AccessPolicyEvaluator
                )?.HostZoneOf(_gate.Address),
                AuthenticationRules.SubjectKey(session.Authentication.Subject)
            );
    }

    // One AccessEvaluated row for a decision that was not Allow: the real
    // reason of a refusal whose answer carries none. Written once the
    // decision exists, so it is never cancelled; false, counted and logged,
    // when the write failed, and the caller decides what that refuses.
    private async Task<bool> AuditAsync(
        AccessPoint point,
        SessionState session,
        AccessDecision decision,
        string? tenantId
    )
    {
        IServiceProvider services = _http.RequestServices;
        if (services.GetService<IStrongAuthenticationStore>() is not { } store)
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
                    tenantId ?? decision.CountryTenantId,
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
#pragma warning disable CA1031 // A row that cannot be written never stops a revoke; the caller refuses what would otherwise go on.
        catch (Exception error)
#pragma warning restore CA1031
        {
            AccessTelemetry.AuditError("access_evaluated");
            LogAuditFailed(
                services
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger<SessionAccess>(),
                AccessTelemetry.PointName(point),
                session.Id,
                error
            );
            return false;
        }
    }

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

    // Id is null when no tenant applies; Refused when the product knows no
    // facts for a context it admitted; Unavailable when a source failed.
    private readonly record struct TenantFacts(
        string? Id,
        ImmutableArray<string> Roles,
        bool Refused,
        bool Unavailable
    );

    private sealed record Evaluation(
        AccessDecision Host,
        AccessDecision? Tenant
    )
    {
        internal static Evaluation Failed() =>
            new(
                new AccessDecision(
                    AccessOutcome.Deny,
                    null,
                    null,
                    AccessReason.None,
                    null
                )
                {
                    Unavailable = true,
                },
                null
            );
    }
}
