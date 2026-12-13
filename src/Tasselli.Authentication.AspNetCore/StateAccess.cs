using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.AspNetCore;

// The access member of /state (RFC 0002, HTTP and wire changes). It is set by
// the identity route from the request's resolved address, as features is,
// and only when AddTasselliAccess is registered. /state is not an evaluation
// point: a missing or untrusted gate never answers 503 here, it leaves the
// zone and the reason null, and reading the state is not counted or audited
// as a decision.
internal static class StateAccess
{
    internal static async Task<AuthenticationStateV2> WithAccessAsync(
        HttpContext http,
        SessionIdentity identity,
        string? tenantId,
        AuthenticationStateV2 state
    )
    {
        AccessGateLookup lookup = http.LookupAccessGate();
        if (lookup.Status == AccessGateStatus.NotRegistered)
        {
            return state;
        }
        if (lookup.Gate is not { Faulted: false } gate)
        {
            return state with { Access = new(null, null) };
        }
        IPAddress? address = gate.Address;
        NetworkZone? zone = http
            .RequestServices.GetRequiredService<AccessGateState>()
            .Snapshot.HostIndex.Inside(address)
            ?.Zone;
        string? reason = string.IsNullOrEmpty(tenantId)
            ? null
            : await ReasonAsync(http, identity, tenantId, address);
        return state with
        {
            Access = new(
                zone is null ? null : new(zone.Id, zone.DisplayName),
                reason
            ),
        };
    }

    // The tenant entry decision for this session. Only a refusal has a
    // reason: a Deny, or a factor the session does not have. The caller read
    // the tenant facts first, so membership is already proven.
    private static async Task<string?> ReasonAsync(
        HttpContext http,
        SessionIdentity identity,
        string tenantId,
        IPAddress? address
    )
    {
        CancellationToken cancel = http.RequestAborted;
        IAccessPolicyEvaluator? evaluator =
            http.RequestServices.GetService<IAccessPolicyEvaluator>();
        AuthenticationPolicyEvaluator principals =
            http.RequestServices.GetRequiredService<AuthenticationPolicyEvaluator>();
        SessionState session = identity.Session;
        AuthenticationSubject subject = session.Authentication.Subject;
        try
        {
            AuthenticationPrincipalFacts? facts =
                await principals.PrincipalAsync(subject, cancel);
            AuthenticationTenantFacts? tenant = await principals.TenantAsync(
                subject,
                tenantId,
                cancel
            );
            AuthenticationPrincipalFacts? actor = session.Actor is { } staff
                ? await principals.PrincipalAsync(staff.Subject, cancel)
                : null;
            if (
                evaluator is null
                || facts is null
                || tenant is null
                || session.Actor is not null && actor is null
            )
            {
                return null;
            }
            AccessDecision decision = await evaluator.EvaluateAsync(
                new AccessRequest(
                    AccessPoint.TenantEntry,
                    subject,
                    address,
                    LoginMethods.None,
                    facts.Roles
                )
                {
                    TenantId = tenantId,
                    TenantRoles = tenant.Roles,
                    Actor = session.Actor?.Subject,
                    ActorRoles = actor?.Roles ?? [],
                },
                cancel
            );
            bool refused =
                decision.Outcome == AccessOutcome.Deny
                || decision.Outcome
                    is AccessOutcome.RequireMultiFactor
                        or AccessOutcome.RequireFreshStepUp
                    && !AuthenticationRules.Meets(
                        session.Authentication.Assurance,
                        AuthenticationAssurance.MultiFactor
                    );
            return decision.Unavailable || !refused
                ? null
                : decision.Reason switch
                {
                    AccessReason.OutsideZone => "outsideZone",
                    AccessReason.UnknownAddress => "unknownAddress",
                    AccessReason.Rule => "rule",
                    AccessReason.Country => "country",
                    _ => null,
                };
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A policy that cannot be read gives no reason; the entry itself answers 503.
        catch (Exception)
#pragma warning restore CA1031
        {
            return null;
        }
    }
}
