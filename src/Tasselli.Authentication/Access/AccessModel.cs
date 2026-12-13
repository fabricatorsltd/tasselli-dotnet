using System.Collections.Immutable;
using System.Net;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.Access;

/// <summary>What a matching rule asks of the request, ordered by strength: the fold keeps the strongest.</summary>
public enum AccessOutcome
{
    /// <summary>No extra friction.</summary>
    Allow = 0,

    /// <summary>A second factor is required.</summary>
    RequireMultiFactor = 1,

    /// <summary>A step-up proof no older than the rule age is required.</summary>
    RequireFreshStepUp = 2,

    /// <summary>The request is refused.</summary>
    Deny = 3,
}

/// <summary>How a rule tests the request address against zones.</summary>
public enum ZoneCondition
{
    /// <summary>The address does not matter.</summary>
    Any = 0,

    /// <summary>The address is inside at least one zone.</summary>
    InsideAny = 1,

    /// <summary>The address is inside no zone; a missing address qualifies.</summary>
    OutsideAll = 2,

    /// <summary>The address is inside the zone named by ZoneId.</summary>
    InsideZone = 3,

    /// <summary>The address is not inside the zone named by ZoneId; a missing address qualifies.</summary>
    OutsideZone = 4,
}

/// <summary>The places where access is evaluated. A rule may name several; a request names one. None names no point and is invalid on a rule.</summary>
[Flags]
public enum AccessPoint
{
    /// <summary>No point.</summary>
    None = 0,

    /// <summary>A sign-in.</summary>
    Login = 1,

    /// <summary>A session refresh.</summary>
    Refresh = 2,

    /// <summary>Entering a tenant.</summary>
    TenantEntry = 4,

    /// <summary>A step-up, or an endpoint requirement checked with its proof.</summary>
    StepUp = 8,

    /// <summary>A route without a session.</summary>
    Anonymous = 16,
}

/// <summary>Why a decision is not a plain Allow.</summary>
public enum AccessReason
{
    /// <summary>No rule or condition applied.</summary>
    None = 0,

    /// <summary>A rule matched because the address is outside the zone or zones it names.</summary>
    OutsideZone = 1,

    /// <summary>A rule matched because the address is missing, outside every zone.</summary>
    UnknownAddress = 2,

    /// <summary>A rule matched on its other conditions.</summary>
    Rule = 3,

    /// <summary>A source block matched the address.</summary>
    Block = 4,

    /// <summary>A country condition denied the request.</summary>
    Country = 5,
}

/// <summary>A named set of networks. A host zone is referenced by its bare Id.</summary>
public sealed record NetworkZone(
    string Id,
    string DisplayName,
    ImmutableArray<string> Networks
)
{
    /// <summary>Host zones only: true lets tenant rules reference the zone; false keeps it invisible to tenants.</summary>
    public bool TenantReferable { get; init; }
}

/// <summary>A tenant zone with its bare Id; Deny turns it into a zone that refuses the tenant's entry, step-up and refresh from inside it.</summary>
public sealed record TenantNetworkZone(NetworkZone Zone, bool Deny);

/// <summary>One access rule: where it applies, what it asks, and the conditions that select a request.</summary>
public sealed record AccessRule(
    string Id,
    AccessPoint Points,
    AccessOutcome Outcome
)
{
    /// <summary>The address condition.</summary>
    public ZoneCondition Zone { get; init; }

    /// <summary>The zone for InsideZone and OutsideZone; null for the other conditions.</summary>
    public string? ZoneId { get; init; }

    /// <summary>Subject roles, at most 50; empty matches every subject, and a rule with roles never matches a request without a subject.</summary>
    public ImmutableArray<string> SubjectRoles { get; init; } = [];

    /// <summary>Tenant roles, at most 50; needs a tenant and a point other than Login and Anonymous.</summary>
    public ImmutableArray<string> TenantRoles { get; init; } = [];

    /// <summary>Primary login methods the rule applies to, Login point only; None matches any.</summary>
    public LoginMethods Methods { get; init; }

    /// <summary>The age a RequireFreshStepUp step-up must have, from 30 seconds to the host step-up maximum; null for every other outcome.</summary>
    public TimeSpan? StepUpMaximumAge { get; init; }
}

/// <summary>The result of an evaluation.</summary>
public sealed record AccessDecision(
    AccessOutcome Outcome,
    string? RuleId,
    string? ZoneId,
    AccessReason Reason,
    TimeSpan? StepUpMaximumAge
)
{
    /// <summary>The policy could not be evaluated (a failed country resolution under AllowOnlyCountries, a tenant snapshot that is unavailable or invalid). Outcome is Deny so a caller that ignores this still refuses; the transport answers 503 Authentication.AccessPolicyUnavailable and revokes nothing.</summary>
    public bool Unavailable { get; init; }

    /// <summary>For Reason Country: the country code, "unknown" for no country or "unresolved" for a failed resolution.</summary>
    public string? Country { get; init; }

    /// <summary>For Reason Country: the tenant whose country lists decided, or null for the host lists.</summary>
    public string? CountryTenantId { get; init; }

    /// <summary>The decision of a request that no rule touched.</summary>
    public static AccessDecision Allowed { get; } =
        new(AccessOutcome.Allow, null, null, AccessReason.None, null);
}

/// <summary>What the transport knows about the request. Built by the transport, never from client JSON.</summary>
public sealed record AccessRequest(
    AccessPoint Point,
    AuthenticationSubject? Subject,
    IPAddress? Address,
    LoginMethods Method,
    ImmutableArray<string> SubjectRoles
)
{
    /// <summary>The tenant of the point, or null.</summary>
    public string? TenantId { get; init; }

    /// <summary>The subject's roles in that tenant.</summary>
    public ImmutableArray<string> TenantRoles { get; init; } = [];

    /// <summary>The staff actor of an impersonation.</summary>
    public AuthenticationSubject? Actor { get; init; }

    /// <summary>The staff actor's roles.</summary>
    public ImmutableArray<string> ActorRoles { get; init; } = [];
}

/// <summary>A runtime source block: networks refused on routes without a session, at login and at refresh.</summary>
public sealed record SourceBlock(
    string Id,
    ImmutableArray<string> Networks,
    string Reason,
    DateTimeOffset? ExpiresAt
)
{
    /// <summary>True for a block with no expiry; ExpiresAt is null exactly then.</summary>
    public bool Permanent { get; init; }

    /// <summary>Set by the server from the actor, never from the request body.</summary>
    public string? Author { get; init; }
}

/// <summary>A block that changes only by deploy, with no expiry and no count cap.</summary>
public sealed record StandingBlock(
    string Id,
    string Reason,
    ImmutableArray<string> Networks
);

/// <summary>Host or tenant country lists as uppercase ISO 3166-1 alpha-2 codes: DenyCountries denies a known country in the list, a non-empty AllowOnlyCountries denies every other country and an unknown one.</summary>
public sealed record CountryConditions(
    ImmutableArray<string> DenyCountries,
    ImmutableArray<string> AllowOnlyCountries
);

/// <summary>The references of zones: a host zone is its bare id, a tenant zone is t:{tenantId}:{id}, a block is b:{id}.</summary>
public static class AccessZoneReferences
{
    /// <summary>The reference of a tenant zone.</summary>
    public static string Tenant(string tenantId, string zoneId)
    {
        ArgumentNullException.ThrowIfNull(tenantId);
        ArgumentNullException.ThrowIfNull(zoneId);
        return "t:" + tenantId + ":" + zoneId;
    }

    /// <summary>The reference of a source block.</summary>
    public static string Block(string blockId)
    {
        ArgumentNullException.ThrowIfNull(blockId);
        return "b:" + blockId;
    }

    /// <summary>Splits a tenant reference at its last colon, since a tenant id may contain colons; false for anything else.</summary>
    public static bool TryParseTenant(
        string? reference,
        out string tenantId,
        out string zoneId
    )
    {
        tenantId = "";
        zoneId = "";
        if (
            reference is null
            || !reference.StartsWith("t:", StringComparison.Ordinal)
        )
        {
            return false;
        }
        int last = reference.LastIndexOf(':');
        if (last <= 2 || last == reference.Length - 1)
        {
            return false;
        }
        tenantId = reference[2..last];
        zoneId = reference[(last + 1)..];
        return true;
    }
}
