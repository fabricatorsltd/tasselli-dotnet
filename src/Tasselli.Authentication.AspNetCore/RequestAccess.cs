using System.Collections.Immutable;
using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.AspNetCore;

// The access check of each request a session authenticates
// (EvaluateEveryRequest, RFC 0002, Session behavior when the address changes).
// It refuses what the host would refuse at a refresh from the same address, and
// revokes nothing: the same session works again from an address the policy
// allows. The session scheme runs it, so no order of middleware skips it. It
// sends no database command: the blocks, zones and rules are in memory, and a
// tenant's rules, which need the product's membership facts, are left to
// refresh, step-up and tenant entry.
internal static class RequestAccess
{
    /// <summary>Null when the request may go on or the option is off; otherwise the code and status to refuse with. A gate that is missing, late or not to be trusted, and a policy that cannot be read, are 503.</summary>
    internal static async Task<(string Code, int Status)?> RefusalAsync(
        HttpContext http,
        SessionIdentity identity
    )
    {
        IServiceProvider services = http.RequestServices;
        if (
            services.GetService<AccessGateState>()
                is not { EveryRequest: true } state
            // The registry's check of a live hub connection is no request and
            // has no gate: the handshake was checked, and an open socket keeps
            // its peer.
            || http.Features.Get<SessionReauthenticationFeature>() is not null
        )
        {
            return null;
        }
        AccessGateFeature? gate = http.LookupAccessGate().Gate;
        AccessDecision decision;
        try
        {
            decision = gate is null or { Faulted: true }
                ? StepUpAccess.Failed()
                : await DecideAsync(services, state, gate, http, identity);
        }
        catch (OperationCanceledException)
            when (http.RequestAborted.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A policy that cannot be read refuses the request; it never lets it through.
        catch (Exception)
#pragma warning restore CA1031
        {
            decision = StepUpAccess.Failed();
        }
        // Counted, not audited one by one: a client that polls would write a
        // row per request. A block or a country counts for its hourly row.
        AccessTelemetry.Decision(AccessTelemetry.RequestPoint, decision);
        gate?.RefuseRequest(decision);
        (string Code, int Status)? refusal =
            decision.Unavailable
                ? (
                    AccessPolicyUnavailableError.DefaultCode,
                    StatusCodes.Status503ServiceUnavailable
                )
            : Refuses(decision, identity.Session)
                ? (
                    AuthenticationPolicyEvaluator.Denied().Code,
                    StatusCodes.Status403Forbidden
                )
            : null;
        if (refusal is { } refused && state.Refusals is { } reporter)
        {
            await ReportAsync(
                reporter,
                state,
                http,
                identity,
                decision,
                refused
            );
        }
        return refusal;
    }

    // What the options and the address say of a remembered session, without a
    // read of its grant. A network-free grant has no zone to hold the session
    // to, and lives only while the option that issued it is on.
    internal static RememberedFactorRejection RememberedPolicy(
        RememberedFactorOptions options,
        AccessPolicySnapshot snapshot,
        SessionAuthentication login,
        ImmutableArray<string> roles,
        IPAddress? address
    )
    {
        string? zone = login.RememberedFactorZoneId;
        return zone is null && !options.AnyNetwork
            || zone is not null
                && snapshot.RelaxationZoneFingerprint(zone)
                    != login.RememberedFactorZoneFingerprint
            || options.ExcludedRoles.Any(role =>
                roles.Contains(role, StringComparer.Ordinal)
            )
                ? RememberedFactorRejection.Policy
            : zone is not null
            && !snapshot.RelaxationZoneContains(zone, address)
                ? RememberedFactorRejection.OutsideZone
            : RememberedFactorRejection.None;
    }

    // The endpoint by its name and pattern: the path of the request can hold
    // personal data, and one session would make a new key of every path.
    private static Task ReportAsync(
        RequestRefusalReporter reporter,
        AccessGateState state,
        HttpContext http,
        SessionIdentity identity,
        AccessDecision decision,
        (string Code, int Status) refused
    )
    {
        Endpoint? endpoint = http.GetEndpoint();
        return reporter.ReportAsync(
            new RequestRefusal(
                identity.Session.Authentication.Subject,
                identity.Session.Id,
                decision,
                refused.Code,
                refused.Status,
                state.Time.GetUtcNow()
            )
            {
                Actor = identity.Session.Actor?.Subject,
                Endpoint = endpoint?.DisplayName,
                RoutePattern = (endpoint as RouteEndpoint)
                    ?.RoutePattern
                    .RawText,
            }
        );
    }

    private static async Task<AccessDecision> DecideAsync(
        IServiceProvider services,
        AccessGateState state,
        AccessGateFeature gate,
        HttpContext http,
        SessionIdentity identity
    )
    {
        // As at the other points: without an access address the blocks match
        // the socket peer, and a match wins whatever else would.
        if (
            gate.Address is null
            && gate.BlockPeer is { } peer
            && gate.MatchBlocks(peer)
                is { Status: PreSessionStatus.Deny, Decision: { } blocked }
        )
        {
            return blocked;
        }
        SessionState session = identity.Session;
        AccessDecision decision = await services
            .GetRequiredService<IAccessPolicyEvaluator>()
            .EvaluateAsync(
                AccessSessionRequest.Build(
                    AccessPoint.Refresh,
                    session,
                    gate.Address,
                    identity.Roles,
                    session.Actor?.Subject,
                    identity.ActorRoles
                ),
                http.RequestAborted
            );
        if (
            decision.Unavailable
            || decision.Outcome == AccessOutcome.Deny
            || session.Authentication.RememberedFactorId is null
        )
        {
            return decision;
        }
        // The part of a remembered session's bound that needs no read of its
        // grant; the refresh judges the rest.
        RememberedFactorOptions? remembered = services
            .GetRequiredService<IOptions<TasselliAccessOptions>>()
            .Value.RememberedFactor;
        RememberedFactorRejection rejection = remembered is null
            ? RememberedFactorRejection.Policy
            : RememberedPolicy(
                remembered,
                state.Snapshot,
                session.Authentication,
                identity.Roles,
                gate.Address
            );
        return rejection switch
        {
            RememberedFactorRejection.None => decision,
            RememberedFactorRejection.OutsideZone => Denied(
                AccessReason.OutsideZone
            ),
            _ => Denied(AccessReason.Rule),
        };
    }

    // A factor outcome refuses the sessions a refresh would end for it, and no
    // other: one that presented a factor meets it, whatever its age, since a
    // step-up on every request could not be met, and a session that exists to
    // set a factor up is left to finish.
    private static bool Refuses(
        AccessDecision decision,
        SessionState session
    ) =>
        decision.Outcome == AccessOutcome.Deny
        || decision.Outcome != AccessOutcome.Allow
            && session.Restriction?.Kind != SessionRestrictionKind.SetupRequired
            && (
                session.Authentication.RememberedFactorId is not null
                || !AuthenticationRules.Meets(
                    session.Authentication.Assurance,
                    AuthenticationAssurance.MultiFactor
                )
            );

    private static AccessDecision Denied(AccessReason reason) =>
        new(AccessOutcome.Deny, null, null, reason, null);
}
