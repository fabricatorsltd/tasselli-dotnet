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
        SessionHttpIdentityFeature feature,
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
        NetworkZone? zone = http
            .RequestServices.GetRequiredService<AccessGateState>()
            .Snapshot.HostIndex.Inside(gate.Address)
            ?.Zone;
        string? reason = string.IsNullOrEmpty(tenantId)
            ? null
            : await ReasonAsync(http, feature, gate, tenantId);
        return state with
        {
            Access = new(
                zone is null ? null : new(zone.Id, zone.DisplayName),
                reason
            ),
        };
    }

    // The tenant entry decision for this session, asked as the tenant entry
    // points ask it (StepUpAccess.JudgeAsync), so a host's own principal
    // source or evaluator sees the same inputs here. Only a refusal has a
    // reason: a Deny, or a factor the session does not have. The caller read
    // the tenant facts first, so membership is already proven.
    private static async Task<string?> ReasonAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        AccessGateFeature gate,
        string tenantId
    )
    {
        CancellationToken cancel = http.RequestAborted;
        SessionState session = feature.Identity.Session;
        try
        {
            AuthenticationTenantFacts? tenant = await http
                .RequestServices.GetRequiredService<AuthenticationPolicyEvaluator>()
                .TenantAsync(session.Authentication.Subject, tenantId, cancel);
            if (tenant is null)
            {
                return null;
            }
            AccessDecision decision = await StepUpAccess.JudgeAsync(
                http,
                feature,
                gate,
                AccessPoint.TenantEntry,
                tenantId,
                tenant,
                cancel
            );
            bool refused = StepUpAccess.EntryRefused(
                decision,
                session.Authentication.Assurance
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
