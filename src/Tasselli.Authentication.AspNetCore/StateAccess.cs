using System.Collections.Immutable;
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
        TasselliAccessOptions options = http
            .RequestServices.GetRequiredService<Microsoft.Extensions.Options.IOptions<TasselliAccessOptions>>()
            .Value;
        return state with
        {
            Access = new(
                zone is null ? null : new(zone.Id, zone.DisplayName),
                reason
            )
            {
                RememberedFactor = options.RememberedFactor is null
                    ? null
                    : await RememberedAsync(http, feature),
                Relaxations =
                    options.RememberedFactor is null
                    && options.ZoneStepUp is null
                        ? null
                        : await RelaxationsAsync(
                            http,
                            feature,
                            gate,
                            options,
                            tenantId
                        ),
            },
        };
    }

    // Whether a remembered factor is in effect for this request: the session
    // was admitted by one (its grant gives the expiry), or the request
    // presents a grant of this subject that could still be used. A store that
    // cannot answer leaves it inactive: /state is not an evaluation point.
    private static async Task<AuthenticationRememberedFactorStateV2> RememberedAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature
    )
    {
        CancellationToken cancel = http.RequestAborted;
        IServiceProvider services = http.RequestServices;
        SessionAuthentication login = feature.Identity.Session.Authentication;
        DateTimeOffset now = (
            services.GetService<TimeProvider>() ?? TimeProvider.System
        ).GetUtcNow();
        try
        {
            if (services.GetService<IRememberedFactorStore>() is not { } store)
            {
                return new(false, null);
            }
            if (login.RememberedFactorId is { } id)
            {
                // The grant that admitted the session, while it still holds:
                // a revoked, expired or deleted one is in effect no more,
                // and the next refresh ends the session.
                return
                    await store.FindByIdAsync(id, cancel) is { } admitting
                    && admitting.Subject == login.Subject
                    && admitting.RevokedAt is null
                    && admitting.ExpiresAt > now
                    ? new(true, admitting.ExpiresAt)
                    {
                        Scope = Scope(admitting),
                    }
                    : new(false, null);
            }
            if (
                services
                    .GetRequiredService<SessionHttpTransport>()
                    .ReadRememberedFactor(http)
                    is not { } secret
                || await store.FindAsync(
                    RememberedFactorAccess.Hash(secret),
                    cancel
                )
                    is not { } grant
                || grant.Subject != login.Subject
                || grant.RevokedAt is not null
                || grant.ExpiresAt <= now
            )
            {
                return new(false, null);
            }
            AuthenticationAccount account = await services
                .GetRequiredService<IStrongAuthenticationStore>()
                .ReadAsync(login.Subject, cancel)
                ?? AuthenticationRules.Empty(login.Subject);
            return
                account.SecurityVersion == grant.SecurityVersion
                && account.CredentialVersion == grant.CredentialVersion
                ? new(true, grant.ExpiresAt) { Scope = Scope(grant) }
                : new(false, null);
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A store that cannot answer shows no remembered factor; reading the state never fails for it.
        catch (Exception)
#pragma warning restore CA1031
        {
            return new(false, null);
        }
    }

    private static string Scope(RememberedFactorGrant grant) =>
        grant.ZoneId is null
            ? RememberedFactorAccess.AnyNetworkScope
            : RememberedFactorAccess.ZoneScope;

    // The relaxations this session would get now, in a fixed order.
    private static async Task<ImmutableArray<string>> RelaxationsAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        AccessGateFeature gate,
        TasselliAccessOptions options,
        string? tenantId
    )
    {
        List<string> applied = [];
        if (
            await RememberedAppliesAsync(http, feature, gate, options, tenantId)
        )
        {
            applied.Add("rememberedFactor");
        }
        if (
            await ZoneStepUpAppliesAsync(http, feature, gate, options, tenantId)
        )
        {
            applied.Add("zoneStepUp");
        }
        return [.. applied];
    }

    // Whether the longer step-up age would apply to a step-up of this session
    // at this address now: the option is on, the session or its elevation
    // window was recorded in a listed zone that holds the address, the host
    // (and, with a tenant, that tenant's) StepUp decision is Allow, and with
    // a tenant that tenant accepts relaxations. A policy that cannot be read
    // advertises none.
    private static async Task<bool> ZoneStepUpAppliesAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        AccessGateFeature gate,
        TasselliAccessOptions options,
        string? tenantId
    )
    {
        CancellationToken cancel = http.RequestAborted;
        IServiceProvider services = http.RequestServices;
        SessionState session = feature.Identity.Session;
        try
        {
            if (options.ZoneStepUp is null || session.Actor is not null)
            {
                return false;
            }
            AccessDecision decision;
            if (string.IsNullOrEmpty(tenantId))
            {
                if (
                    services.GetService<IAccessPolicyEvaluator>()
                    is not { } evaluator
                )
                {
                    return false;
                }
                decision = await evaluator.EvaluateAsync(
                    new AccessRequest(
                        AccessPoint.StepUp,
                        session.Authentication.Subject,
                        gate.Address,
                        LoginMethods.None,
                        feature.Identity.Roles
                    ),
                    cancel
                );
            }
            else
            {
                AuthenticationTenantFacts? tenant = await services
                    .GetRequiredService<AuthenticationPolicyEvaluator>()
                    .TenantAsync(
                        session.Authentication.Subject,
                        tenantId,
                        cancel
                    );
                if (tenant is null)
                {
                    return false;
                }
                decision = await StepUpAccess.JudgeAsync(
                    http,
                    feature,
                    gate,
                    AccessPoint.StepUp,
                    tenantId,
                    tenant,
                    cancel
                );
            }
            return decision
                    is { Outcome: AccessOutcome.Allow, Unavailable: false }
                && await ZoneStepUpAccess.AppliesAsync(
                    http,
                    feature,
                    gate,
                    tenantId,
                    cancel
                );
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A policy that cannot be read advertises no relaxation.
        catch (Exception)
#pragma warning restore CA1031
        {
            return false;
        }
    }

    // Whether a login from this address would get a remembered factor now: the address
    // is inside a listed zone, the host decision for a login is Allow, the
    // subject has no excluded role and, with a tenant, that tenant accepts
    // relaxations. A policy that cannot be read gives none.
    private static async Task<bool> RememberedAppliesAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        AccessGateFeature gate,
        TasselliAccessOptions options,
        string? tenantId
    )
    {
        CancellationToken cancel = http.RequestAborted;
        IServiceProvider services = http.RequestServices;
        AccessPolicySnapshot snapshot = services
            .GetRequiredService<AccessGateState>()
            .Snapshot;
        SessionAuthentication login = feature.Identity.Session.Authentication;
        try
        {
            if (
                options.RememberedFactor is not { } remembered
                || snapshot.RelaxationZoneOf(gate.Address) is null
                    && !remembered.AnyNetwork
                || feature.Identity.Roles.Any(role =>
                    remembered.ExcludedRoles.Contains(
                        role,
                        StringComparer.Ordinal
                    )
                )
                // Only the built-in evaluator lets a login use a remembered
                // factor, so only it advertises one.
                || services.GetService<IAccessPolicyEvaluator>()
                    is not AccessPolicyEvaluator evaluator
                || await evaluator.EvaluateAsync(
                    new AccessRequest(
                        AccessPoint.Login,
                        login.Subject,
                        gate.Address,
                        LoginMethods.None,
                        feature.Identity.Roles
                    ),
                    cancel
                )
                    is not { Outcome: AccessOutcome.Allow, Unavailable: false }
            )
            {
                return false;
            }
            if (!string.IsNullOrEmpty(tenantId))
            {
                // A tenant that has not opted in applies no relaxation.
                return services.GetService<IAccessTenantSnapshots>()
                        is { } tenants
                    && await tenants.GetAsync(tenantId, cancel)
                        is { RelaxationsApply: true };
            }
            return true;
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A policy that cannot be read advertises no relaxation.
        catch (Exception)
#pragma warning restore CA1031
        {
            return false;
        }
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
            // The session's own login in that tenant: below MultiFactor when a
            // remembered factor admitted it and the decision is not Allow or
            // the tenant did not opt in, as at the entry itself.
            bool refused = StepUpAccess.EntryRefused(
                decision,
                session.Authentication.RememberedFactorId is not null
                    && decision.Outcome != AccessOutcome.Allow
                        ? AuthenticationAssurance.Primary
                    : http.RequestServices.GetService<RelaxedAssurance>()
                        is { } relaxed
                        ? await relaxed.InTenantAsync(
                            session.Authentication,
                            tenantId,
                            cancel
                        )
                    : session.Authentication.Assurance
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
