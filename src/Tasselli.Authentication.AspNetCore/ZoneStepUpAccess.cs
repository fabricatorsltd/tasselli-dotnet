using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.AspNetCore;

// The longer step-up age inside a zone (RFC 0002, Weaker: longer step-up
// inside a zone). The assurance wrapper asks for it once every access
// decision of the request is Allow; the longer age then measures the
// session's own authentication time, and the start of an elevation window,
// each only when it happened inside a listed zone that holds the request's
// address too. It is never asked for an impersonation session, a session a
// remembered factor or a recovery code admitted, or an endpoint marked
// NoZoneStepUp (the start of an impersonation).
internal static partial class ZoneStepUpAccess
{
    /// <summary>The longer age of the request, or null when it does not apply. The caller has seen every decision Allow; the tenant, when one was evaluated, must have opted in to relaxations.</summary>
    internal static async ValueTask<ZoneStepUpAge?> LongerAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        string? tenantId,
        CancellationToken cancellationToken
    )
    {
        IServiceProvider services = http.RequestServices;
        if (
            services.GetService<IOptions<TasselliAccessOptions>>()?.Value
                is not { ZoneStepUp: { } options }
            || http.GetEndpoint()?.Metadata.GetMetadata<NoZoneStepUp>()
                is not null
            || http.GetAccessGate() is not { Faulted: false } gate
        )
        {
            return null;
        }
        return await Eligible(
            services,
            options,
            feature.Identity.Session,
            gate,
            tenantId,
            cancellationToken
        );
    }

    /// <summary>The listed zone the request's address is inside, for the start of an elevation window; null when the option is off, the evaluator is not the built-in one, the address is outside every listed zone or the gate did not run.</summary>
    internal static string? ZoneOf(HttpContext http) =>
        http
            .RequestServices.GetService<IOptions<TasselliAccessOptions>>()
            ?.Value.ZoneStepUp
            is not null
        && BuiltIn(http.RequestServices)
        && http.GetAccessGate() is { Faulted: false } gate
        && http.RequestServices.GetService<AccessGateState>() is { } state
            ? state.Snapshot.StepUpZoneOf(gate.Address)
            : null;

    /// <summary>Whether a step-up of this session at the gate's address would get the longer age, without any audit: for /state. The caller has judged the StepUp decision Allow.</summary>
    internal static async ValueTask<bool> AppliesAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        AccessGateFeature gate,
        string? tenantId,
        CancellationToken cancellationToken
    ) =>
        !gate.Faulted
        && http
            .RequestServices.GetService<IOptions<TasselliAccessOptions>>()
            ?.Value
            is { ZoneStepUp: { } options }
        && await Eligible(
            http.RequestServices,
            options,
            feature.Identity.Session,
            gate,
            tenantId,
            cancellationToken
        )
            is not null;

    /// <summary>
    /// The row and the count of a check that passed only because of the
    /// longer age: an Allow evaluated row of the StepUp point, with the zone,
    /// written at most once per session and tenant per clock hour on this
    /// node, as the factor outcomes a session meets are. False, counted and
    /// logged, when the row could not be written: the caller refuses the
    /// request, as for any decision that lets a request go on without its row.
    /// </summary>
    internal static async Task<bool> UsedAsync(
        HttpContext http,
        SessionState session,
        ZoneStepUpAge longer
    )
    {
        string? tenantId = longer.TenantId;
        AccessTelemetry.Relaxation(
            AccessRelaxation.ZoneStepUp,
            RelaxationResult.Used
        );
        IServiceProvider services = http.RequestServices;
        if (services.GetService<IStrongAuthenticationStore>() is not { } store)
        {
            return true;
        }
        AccessEvaluatedThrottle? throttle =
            services.GetService<AccessEvaluatedThrottle>();
        if (
            throttle is not null
            && !throttle.TryTake(
                AccessPoint.StepUp,
                session.Id,
                tenantId,
                AccessOutcome.Allow
            )
        )
        {
            return true;
        }
        string? zone = longer.SessionAuthenticatedAt is not null
            ? session.Authentication.StepUpZoneId
            : session.Elevation?.ZoneId;
        try
        {
            await store.RecordAccessEvaluatedAsync(
                session.Authentication.Subject.Authority,
                session.Authentication.Subject,
                new AccessEvaluation(
                    AccessTelemetry.PointName(AccessPoint.StepUp),
                    "allow",
                    AccessTelemetry.ReasonName(AccessReason.None),
                    null,
                    zone,
                    tenantId,
                    null
                ),
                (
                    services.GetService<TimeProvider>() ?? TimeProvider.System
                ).GetUtcNow(),
                CancellationToken.None
            );
            return true;
        }
#pragma warning disable CA1031 // A row that cannot be written refuses the request that relied on the relaxation; it never lets it through.
        catch (Exception error)
#pragma warning restore CA1031
        {
            throttle?.Release(
                AccessPoint.StepUp,
                session.Id,
                tenantId,
                AccessOutcome.Allow
            );
            AccessTelemetry.AuditError("access_evaluated");
            LogAuditFailed(
                services
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger(typeof(ZoneStepUpAccess)),
                session.Id,
                error
            );
            return false;
        }
    }

    private static async ValueTask<ZoneStepUpAge?> Eligible(
        IServiceProvider services,
        ZoneStepUpOptions options,
        SessionState session,
        AccessGateFeature gate,
        string? tenantId,
        CancellationToken cancellationToken
    )
    {
        SessionAuthentication login = session.Authentication;
        // A remembered login carries a backdated time and a recovery one is
        // no live factor; an impersonation session copies the staff's own.
        // Only the built-in evaluator records a zone at login, so only it
        // measures one, as for the remembered factor.
        if (
            !BuiltIn(services)
            || session.Actor is not null
            || login.RememberedFactorId is not null
            || login.Assurance == AuthenticationAssurance.Recovery
        )
        {
            return null;
        }
        // A tenant that has not opted in applies no host relaxation.
        if (
            !string.IsNullOrEmpty(tenantId)
            && !(
                services.GetService<RelaxedAssurance>() is { } relaxed
                && await relaxed.AppliesAsync(tenantId, cancellationToken)
            )
        )
        {
            return null;
        }
        AccessPolicySnapshot snapshot = services
            .GetRequiredService<AccessGateState>()
            .Snapshot;
        DateTimeOffset? sessionAt =
            login.StepUpZoneId is { } zone
            && snapshot.StepUpZoneContains(zone, gate.Address)
                ? login.AuthenticatedAt
                : null;
        DateTimeOffset? windowAt =
            session.Elevation is { ZoneId: { } windowZone } elevation
            && snapshot.StepUpZoneContains(windowZone, gate.Address)
                ? elevation.AuthenticatedAt
                : null;
        return sessionAt is null && windowAt is null
            ? null
            : new ZoneStepUpAge(
                options.MaximumAge,
                services
                    .GetService<IOptions<TasselliIdentityOptions>>()
                    ?.Value.StepUpMaximumAge
                    ?? new TasselliIdentityOptions().StepUpMaximumAge,
                sessionAt,
                windowAt
            )
            {
                TenantId = tenantId,
            };
    }

    private static bool BuiltIn(IServiceProvider services) =>
        services.GetService<IAccessPolicyEvaluator>() is AccessPolicyEvaluator;

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The access evaluated row of the longer step-up of session {SessionId} could not be written."
    )]
    private static partial void LogAuditFailed(
        ILogger logger,
        Guid sessionId,
        Exception error
    );
}

// Endpoint metadata: the endpoint never gets the longer step-up age, whatever
// the session (the start of an impersonation).
internal sealed class NoZoneStepUp
{
    internal static NoZoneStepUp Instance { get; } = new();
}
