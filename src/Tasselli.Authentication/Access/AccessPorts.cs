using System.Collections.Immutable;
using System.Net;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.Access;

/// <summary>Host supplied country lookup; no geolocation database is bundled.</summary>
public interface ICountryResolver
{
    /// <summary>The ISO 3166-1 alpha-2 country of the address, or null for none. An exception or a timeout is a failed resolution, which is not the same as no country.</summary>
    ValueTask<string?> ResolveAsync(
        IPAddress address,
        CancellationToken cancellationToken
    );
}

/// <summary>Optional product source of tenant zones; it replaces the store for tenant zones.</summary>
public interface IAccessZoneSource
{
    /// <summary>The zones of a tenant with bare ids. Null or default means unavailable; empty means no zones, also for an unknown tenant.</summary>
    ValueTask<ImmutableArray<TenantNetworkZone>?> GetZonesAsync(
        string tenantId,
        CancellationToken cancellationToken
    );
}

/// <summary>Evaluates the access policy for one request. A host that registers its own evaluator gets no tenant policy at refresh and /elevate: the evaluator is given no tenant there, and its decision stands for the host's.</summary>
public interface IAccessPolicyEvaluator
{
    /// <summary>Folds every matching rule, block, deny zone and country condition into one decision. The decision is Unavailable when the policy could not be read.</summary>
    ValueTask<AccessDecision> EvaluateAsync(
        AccessRequest request,
        CancellationToken cancellationToken
    );
}

/// <summary>What the host rules say about personal access tokens.</summary>
public interface IAccessCoverage
{
    /// <summary>True when at least one host rule could cover some owner.</summary>
    bool AnyCoverage { get; }

    /// <summary>Null when no host rule covers an owner with these roles; otherwise the host zones that every covering rule admits.</summary>
    ImmutableArray<NetworkZone>? CoveringZones(ImmutableArray<string> roles);
}

/// <summary>Prepared tenant policy by tenant id, as the evaluator reads it.</summary>
public interface IAccessTenantSnapshots
{
    /// <summary>The snapshot of a tenant, or null when it cannot be had (a failed read, an invalid or stale snapshot, a dangling reference). Null fails the tenant closed with 503.</summary>
    ValueTask<AccessTenantSnapshot?> GetAsync(
        string tenantId,
        CancellationToken cancellationToken
    );
}

/// <summary>Who makes a change through the store.</summary>
public sealed record AccessChangeContext(AuthenticationSubject? Actor);

/// <summary>The stored zones, rules, country lists and relaxation setting of one tenant. AcceptRelaxations is false for a tenant that never opted in; it only lets host relaxations apply in the tenant, it never creates one.</summary>
public sealed record AccessTenantPolicy(
    ImmutableArray<TenantNetworkZone> Zones,
    ImmutableArray<AccessRule> Rules,
    CountryConditions? Countries,
    bool AcceptRelaxations = false
);

/// <summary>The settings of one tenant that are not zones, rules or country lists.</summary>
/// <param name="AcceptRelaxations">True when the tenant lets host relaxations (a remembered factor, a longer step-up age in a listed zone) apply to its members. False by default; only the tenant's own administrator changes it, and it has no effect unless the host sets TasselliAccessOptions.AllowTenantRelaxation.</param>
public sealed record AccessTenantSettings(bool AcceptRelaxations);

/// <summary>The durable tenant policy and the runtime blocks. Implementations validate with AccessPolicyValidator and audit every change.</summary>
public interface IAccessPolicyStore
{
    /// <summary>The zones, rules and country lists of a tenant; empty for an unknown tenant.</summary>
    Task<AccessTenantPolicy> GetTenantPolicyAsync(
        string tenantId,
        CancellationToken cancellationToken
    );

    /// <summary>The settings of a tenant; the defaults for an unknown tenant.</summary>
    Task<AccessTenantSettings> GetTenantSettingsAsync(
        string tenantId,
        CancellationToken cancellationToken
    );

    /// <summary>Replaces the settings of a tenant. The change is audited as a rule change with the old and the new value, and enabling AcceptRelaxations raises tasselli.access.zone.widened.</summary>
    Task PutTenantSettingsAsync(
        string tenantId,
        AccessTenantSettings settings,
        AccessChangeContext change,
        CancellationToken cancellationToken
    );

    /// <summary>Creates or replaces a tenant zone.</summary>
    Task PutZoneAsync(
        string tenantId,
        TenantNetworkZone zone,
        AccessChangeContext change,
        CancellationToken cancellationToken
    );

    /// <summary>Deletes a tenant zone; false when it does not exist. Refused when a rule of the tenant references it.</summary>
    Task<bool> DeleteZoneAsync(
        string tenantId,
        string zoneId,
        AccessChangeContext change,
        CancellationToken cancellationToken
    );

    /// <summary>Creates or replaces a tenant rule.</summary>
    Task PutRuleAsync(
        string tenantId,
        AccessRule rule,
        AccessChangeContext change,
        CancellationToken cancellationToken
    );

    /// <summary>Deletes a tenant rule; false when it does not exist.</summary>
    Task<bool> DeleteRuleAsync(
        string tenantId,
        string ruleId,
        AccessChangeContext change,
        CancellationToken cancellationToken
    );

    /// <summary>Replaces the country lists of a tenant.</summary>
    Task PutCountriesAsync(
        string tenantId,
        CountryConditions countries,
        AccessChangeContext change,
        CancellationToken cancellationToken
    );

    /// <summary>Every runtime block, expired ones not yet deleted included.</summary>
    Task<ImmutableArray<SourceBlock>> ListBlocksAsync(
        CancellationToken cancellationToken
    );

    /// <summary>Creates or replaces a runtime block.</summary>
    Task PutBlockAsync(
        SourceBlock block,
        AccessChangeContext change,
        CancellationToken cancellationToken
    );

    /// <summary>Deletes a runtime block; false when it does not exist.</summary>
    Task<bool> DeleteBlockAsync(
        string blockId,
        AccessChangeContext change,
        CancellationToken cancellationToken
    );
}

/// <summary>How a route without a session may proceed.</summary>
public enum PreSessionStatus
{
    /// <summary>Nothing refuses the request.</summary>
    Allow = 0,

    /// <summary>A block, a country or a rule refuses it.</summary>
    Deny = 1,

    /// <summary>The policy could not be read; the answer is 503.</summary>
    Unavailable = 2,
}

/// <summary>The decision before a session exists.</summary>
public sealed record PreSessionResult(
    PreSessionStatus Status,
    AccessDecision? Decision
);

/// <summary>The request's access facts, filled by the transport once per request and read by the login flow and the password service.</summary>
public interface IAccessRequestContext
{
    /// <summary>False when the transport supplied no gate result; callers fail closed with 503 Authentication.AccessPolicyUnavailable when access is registered.</summary>
    bool IsAvailable { get; }

    /// <summary>The resolved access address, or null.</summary>
    IPAddress? Address { get; }

    /// <summary>The point of the route.</summary>
    AccessPoint Point { get; }

    /// <summary>The pre-session decision for the point.</summary>
    ValueTask<PreSessionResult> PreSessionAsync(
        CancellationToken cancellationToken
    );
}

/// <summary>The limits the subject erasure needs without referencing the transport options.</summary>
public sealed class AccessLimitOptions
{
    /// <summary>The attempt-limit key of the zone test route, followed by the caller's account key.</summary>
    public const string ZoneTestKey = "access.zone-test.subject";

    /// <summary>The zone test route limit per caller; 30 a minute by default.</summary>
    public AttemptLimit ZoneTestLimit { get; set; } =
        new(TimeSpan.FromMinutes(1), 30);
}
