using System.Collections.Immutable;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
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
    private readonly bool _evaluate;

    // evaluate false: ReevaluateOnRefresh is off, and only the checks of a
    // session a remembered factor admitted run.
    private SessionAccess(
        HttpContext http,
        AccessGateFeature gate,
        bool evaluate
    )
    {
        _http = http;
        _gate = gate;
        _evaluate = evaluate;
    }

    /// <summary>The check of /refresh: null when access is not registered. With ReevaluateOnRefresh off only a session a remembered factor admitted is checked. Throws Authentication.AccessPolicyUnavailable when access is registered and the gate did not run.</summary>
    internal static Func<
        RefreshAccessContext,
        CancellationToken,
        ValueTask<RefreshAccessOutcome>
    >? RefreshCheck(HttpContext http)
    {
        AccessGateFeature? gate = http.RequireAccessGate();
        if (gate is null)
        {
            return null;
        }
        TasselliAccessOptions options = http
            .RequestServices.GetRequiredService<
                IOptions<TasselliAccessOptions>
            >()
            .Value;
        // A session a remembered factor admitted is bounded by the zone of its
        // grant even with the re-evaluation off: it is the only bound on a
        // stolen one outside that zone. It ends too once RememberedFactor is
        // switched off, so the check runs whatever the options say now.
        return new SessionAccess(
            http,
            gate,
            options.ReevaluateOnRefresh
        ).RefreshAsync;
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
        return new SessionAccess(http, gate, true).ElevateAsync;
    }

    /// <summary>The Refresh point. A block that matched since the gate looked answers InvalidSession and revokes nothing; a host Deny revokes; a host RequireMultiFactor (RequireFreshStepUp folds to it) revokes a session below MultiFactor, except a SetupRequired session, which that outcome admitted; a tenant Deny, or a tenant factor on a session below MultiFactor, clears the selected context; an unreadable policy, or an evaluated row that cannot be written for a refresh that would rotate, is Unavailable.</summary>
    internal async ValueTask<RefreshAccessOutcome> RefreshAsync(
        RefreshAccessContext context,
        CancellationToken cancellationToken
    )
    {
        SessionState session = context.Session;
        if (!_evaluate)
        {
            return session.Authentication.RememberedFactorId is null
                ? RefreshAccessOutcome.Unjudged
                : await RememberedAsync(session, context.Roles)
                    ?? RefreshAccessOutcome.Unjudged;
        }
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
        bool remembered = session.Authentication.RememberedFactorId is not null;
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
        // A session a remembered factor admitted is held to its grant first:
        // outside the zone of the grant, with the zone gone or edited, with an
        // excluded role now or with the grant revoked, it ends as a host
        // RequireMultiFactor does. The refresh is the only bound a stolen
        // remembered session has outside its zone.
        if (
            remembered
            && await RememberedAsync(session, context.Roles) is { } ended
        )
        {
            return ended;
        }
        // A SetupRequired session is what RequireMultiFactor gives a subject
        // without a factor at login: it can only enroll one, so the same
        // outcome at refresh leaves it to finish. A remembered session is
        // below MultiFactor for a host factor, as relaxations never survive a
        // non-Allow outcome.
        if (
            host.Outcome != AccessOutcome.Allow
            && (belowMultiFactor || remembered)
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
        // the host's, and keeps its context. A remembered session is below
        // MultiFactor for a tenant's factor too, whether or not the tenant
        // opted in: a non-Allow outcome voids every relaxation.
        if (
            tenant is not null
            && (
                tenant.Outcome == AccessOutcome.Deny
                || tenant.Outcome != AccessOutcome.Allow
                    && (belowMultiFactor || remembered)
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
        string? chosenTenant = ReferenceEquals(chosen, tenant)
            ? session.ContextId
            : null;
        AccessEvaluatedThrottle? throttle =
            _http.RequestServices.GetService<AccessEvaluatedThrottle>();
        if (
            throttle is not null
            && !throttle.TryTake(
                AccessPoint.Refresh,
                session.Id,
                chosenTenant,
                chosen.Outcome
            )
        )
        {
            return RefreshAccessOutcome.Continue;
        }
        if (
            await AuditAsync(AccessPoint.Refresh, session, chosen, chosenTenant)
        )
        {
            return RefreshAccessOutcome.Continue;
        }
        throttle?.Release(
            AccessPoint.Refresh,
            session.Id,
            chosenTenant,
            chosen.Outcome
        );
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

    // What a refresh of a session a remembered factor admitted decides on its
    // own: null when the grant still holds, RequireMultiFactor when it does
    // not (the session ends and the client signs in again with a factor) and
    // Unavailable when the gate or the store cannot be trusted. One indexed
    // read of the grant by its id.
    private async Task<RefreshAccessOutcome?> RememberedAsync(
        SessionState session,
        ImmutableArray<string> roles
    )
    {
        SessionAuthentication login = session.Authentication;
        IServiceProvider services = _http.RequestServices;
        RememberedFactorOptions? options = services
            .GetRequiredService<IOptions<TasselliAccessOptions>>()
            .Value.RememberedFactor;
        AccessPolicySnapshot snapshot = services
            .GetRequiredService<AccessGateState>()
            .Snapshot;
        if (
            options is null
            || services.GetService<IRememberedFactorStore>() is not { } store
            || login.RememberedFactorId is not { } id
        )
        {
            // The option was switched off since: no weaker session stays.
            return RefreshAccessOutcome.RequireMultiFactor;
        }
        if (_gate.Faulted)
        {
            return RefreshAccessOutcome.Unavailable;
        }
        TimeProvider clock = services.GetService<TimeProvider>()
            ?? TimeProvider.System;
        RememberedFactorGrant? grant;
        AuthenticationAccount account;
        try
        {
            grant = await store.FindByIdAsync(id, CancellationToken.None);
            account = await services
                .GetRequiredService<IStrongAuthenticationStore>()
                .ReadAsync(login.Subject, CancellationToken.None)
                ?? AuthenticationRules.Empty(login.Subject);
        }
#pragma warning disable CA1031 // A grant that cannot be read leaves the refresh to retry: nothing rotates and nothing is revoked.
        catch (Exception)
#pragma warning restore CA1031
        {
            return RefreshAccessOutcome.Unavailable;
        }
        if (
            grant is null
            || grant.RevokedAt is not null
            || grant.Subject != login.Subject
        )
        {
            // Revoked, evicted (written as Revoked by the issue that evicted
            // it) or erased: already audited where it happened.
            return RefreshAccessOutcome.RequireMultiFactor;
        }
        // A network-free grant has no zone to hold the session to, and lives
        // only while the option that issued it is on. The session lives no
        // longer than its grant, and no longer than the versions of the
        // account the grant was issued at.
        string? zone = login.RememberedFactorZoneId;
        RememberedFactorRejection reason =
            grant.ExpiresAt <= clock.GetUtcNow()
                ? RememberedFactorRejection.Expired
            : account.SecurityVersion != grant.SecurityVersion
            || account.CredentialVersion != grant.CredentialVersion
                ? RememberedFactorRejection.Version
            : zone is null && !options.AnyNetwork
            || zone is not null
                && snapshot.RelaxationZoneFingerprint(zone)
                    != login.RememberedFactorZoneFingerprint
            || options.ExcludedRoles.Any(role =>
                roles.Contains(role, StringComparer.Ordinal)
            )
                ? RememberedFactorRejection.Policy
            : zone is not null
            && !snapshot.RelaxationZoneContains(zone, _gate.Address)
                ? RememberedFactorRejection.OutsideZone
            : RememberedFactorRejection.None;
        if (reason == RememberedFactorRejection.None)
        {
            return null;
        }
        AccessTelemetry.Relaxation(
            AccessRelaxation.RememberedFactor,
            RelaxationResult.Rejected
        );
        if (reason == RememberedFactorRejection.OutsideZone)
        {
            RememberedFactorAccess.SignalOutside(
                services.GetService<ISecuritySignalWriter>(),
                clock,
                login.Subject
            );
        }
        try
        {
            // The revoke does not wait on the row.
            await store.RecordRejectedAsync(
                grant,
                reason,
                clock.GetUtcNow(),
                CancellationToken.None
            );
        }
#pragma warning disable CA1031 // A row that cannot be written never stops the session from ending.
        catch (Exception)
#pragma warning restore CA1031
        {
            AccessTelemetry.AuditError("remembered_rejected");
        }
        return RefreshAccessOutcome.RequireMultiFactor;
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
        // The tenant first, so a store or source outage never shows before
        // the membership of the context is known.
        AccessTenant tenant = await AccessSessionRequest.ContextTenantAsync(
            services,
            session,
            actor,
            cancellationToken
        );
        if (tenant.Unavailable)
        {
            return Evaluation.Failed();
        }
        (AccessDecision host, AccessDecision? tenantDecision) =
            await AccessSessionRequest.DecideAsync(
                services,
                AccessSessionRequest.Build(
                    point,
                    session,
                    _gate.Address,
                    roles,
                    actor,
                    actorRoles
                ),
                tenant,
                cancellationToken
            );
        return new(host, tenantDecision);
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

// What every access point of a session request gives the evaluator, shared by
// refresh, /elevate, the step-up checks and the tenant entry points, so a
// host's own IAccessPolicyEvaluator sees the same inputs at each of them: the
// subject with its roles, the address and, in an impersonation session, the
// staff actor with its own roles. Only the built-in evaluator is given a
// tenant: a host's own evaluator folds what it knows into one decision, which
// stands for the host's, so no tenant policy or tenant source is read for it
// beyond the membership an explicit tenant needs.
internal static class AccessSessionRequest
{
    internal static AccessRequest Build(
        AccessPoint point,
        SessionState session,
        System.Net.IPAddress? address,
        ImmutableArray<string> roles,
        AuthenticationSubject? actor,
        ImmutableArray<string> actorRoles
    ) =>
        Build(
            point,
            session.Authentication.Subject,
            address,
            roles,
            actor,
            actorRoles
        );

    // The subject a session request acts on, when it is not the session's
    // own: the target of an impersonation start.
    internal static AccessRequest Build(
        AccessPoint point,
        AuthenticationSubject subject,
        System.Net.IPAddress? address,
        ImmutableArray<string> roles,
        AuthenticationSubject? actor,
        ImmutableArray<string> actorRoles
    ) =>
        new(point, subject, address, LoginMethods.None, roles)
        {
            Actor = actor,
            ActorRoles = actorRoles,
        };

    // Whether tenants are evaluated at all: only by the built-in evaluator.
    internal static bool EvaluatesTenants(IServiceProvider services) =>
        services.GetRequiredService<IAccessPolicyEvaluator>()
        is AccessPolicyEvaluator;

    /// <summary>
    /// The selected context as a tenant: only with the built-in evaluator and
    /// AllowTenantZones, where a context is selected, the claims source lets
    /// this subject select it (the actor named in an impersonation session),
    /// and the product knows the subject's roles in it; Refused when the
    /// product knows no facts for a context it admitted, Unavailable when a
    /// source failed.
    /// </summary>
    internal static async Task<AccessTenant> ContextTenantAsync(
        IServiceProvider services,
        SessionState session,
        AuthenticationSubject? actor,
        CancellationToken cancellationToken
    )
    {
        if (
            session.ContextId is not { } contextId
            || !EvaluatesTenants(services)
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
            return await FactsAsync(
                services,
                session.Authentication.Subject,
                contextId,
                cancellationToken
            );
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
            return AccessTenant.Failed;
        }
    }

    /// <summary>The tenant of a context the subject may enter, with its roles; Refused when the product knows no facts for it. Without AddTasselliIdentity the tenant has no roles.</summary>
    internal static async Task<AccessTenant> FactsAsync(
        IServiceProvider services,
        AuthenticationSubject subject,
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        if (
            services.GetService<AuthenticationPolicyEvaluator>()
            is not { } principals
        )
        {
            return new(tenantId, [], false, false);
        }
        AuthenticationTenantFacts? facts = await principals.TenantAsync(
            subject,
            tenantId,
            cancellationToken
        );
        return facts is null
            ? new(null, [], true, false)
            : new(tenantId, facts.Roles, false, false);
    }

    /// <summary>The host decision and the tenant's, null when no tenant applies. A Refused tenant is a tenant Deny, and the host's decision still holds. A host's own evaluator is asked once, without a tenant.</summary>
    internal static async Task<(
        AccessDecision Host,
        AccessDecision? Tenant
    )> DecideAsync(
        IServiceProvider services,
        AccessRequest request,
        AccessTenant tenant,
        CancellationToken cancellationToken
    )
    {
        IAccessPolicyEvaluator evaluator =
            services.GetRequiredService<IAccessPolicyEvaluator>();
        if (evaluator is not AccessPolicyEvaluator split || tenant.Id is null)
        {
            return (
                await evaluator.EvaluateAsync(request, cancellationToken),
                tenant.Refused
                    ? new AccessDecision(
                        AccessOutcome.Deny,
                        null,
                        null,
                        AccessReason.None,
                        null
                    )
                    : null
            );
        }
        return await split.EvaluateSplitAsync(
            request with
            {
                TenantId = tenant.Id,
                TenantRoles = tenant.Roles,
            },
            cancellationToken
        );
    }
}

/// <summary>The tenant of an access point: Id null when no tenant applies; Refused when the product knows no facts for a context it admitted; Unavailable when a source failed.</summary>
internal readonly record struct AccessTenant(
    string? Id,
    ImmutableArray<string> Roles,
    bool Refused,
    bool Unavailable
)
{
    internal static AccessTenant Failed => new(null, [], false, true);
}
