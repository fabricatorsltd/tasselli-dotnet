using System.Collections.Immutable;
using System.Net;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.Access;

/// <summary>The access policy over a snapshot: source blocks, host and tenant rules, tenant deny zones and country conditions, folded deterministically.</summary>
public sealed class AccessPolicyEvaluator
    : IAccessPolicyEvaluator,
        IAccessCoverage
{
    private const AccessPoint BlockPoints =
        AccessPoint.Anonymous | AccessPoint.Login | AccessPoint.Refresh;
    private const AccessPoint TenantPoints =
        AccessPoint.TenantEntry | AccessPoint.StepUp | AccessPoint.Refresh;

    private readonly AccessPolicySnapshot _snapshot;
    private readonly IAccessTenantSnapshots? _tenants;
    private readonly ICountryResolver? _resolver;
    private readonly TimeProvider _time;

    /// <inheritdoc />
    public bool AnyCoverage => _snapshot.HostRules.Any(rule => Covers(rule));

    /// <summary>Builds the evaluator. Tenants null means no tenant policy exists (tenant zones are off). A country list in the snapshot needs a resolver.</summary>
    public AccessPolicyEvaluator(
        AccessPolicySnapshot snapshot,
        IAccessTenantSnapshots? tenants = null,
        ICountryResolver? resolver = null,
        TimeProvider? time = null
    )
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (HasLists(snapshot.Countries) && resolver is null)
        {
            throw new ArgumentException(
                "A country list needs an ICountryResolver.",
                nameof(resolver)
            );
        }
        _snapshot = snapshot;
        _tenants = tenants;
        _resolver = resolver;
        _time = time ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public ImmutableArray<NetworkZone>? CoveringZones(
        ImmutableArray<string> roles
    )
    {
        if (roles.IsDefault)
        {
            roles = [];
        }
        AccessRule[] covering =
        [
            .. _snapshot.HostRules.Where(rule =>
                Covers(rule)
                && (
                    rule.SubjectRoles.Length == 0
                    || Intersects(rule.SubjectRoles, roles)
                )
            ),
        ];
        if (covering.Length == 0)
        {
            return null;
        }
        // OutsideAll admits every host zone, OutsideZone z admits z; a
        // network must be admitted by every covering rule.
        IEnumerable<NetworkZone> admitted = _snapshot.HostZones;
        foreach (AccessRule rule in covering)
        {
            if (rule.Zone == ZoneCondition.OutsideZone)
            {
                admitted = admitted.Where(zone => zone.Id == rule.ZoneId);
            }
        }
        return [.. admitted];
    }

    /// <inheritdoc />
    public async ValueTask<AccessDecision> EvaluateAsync(
        AccessRequest request,
        CancellationToken cancellationToken
    )
    {
        (List<AccessDecision> host, List<AccessDecision> tenant) =
            await MatchAsync(request, cancellationToken);
        return AccessFold.Fold([.. host, .. tenant]);
    }

    // The same evaluation with the host's matches and the tenant's folded
    // apart, so a caller that treats them differently (a refresh, where only
    // the host may end a session) sees which one decided. Tenant is null when
    // no tenant policy applied to the request.
    internal async ValueTask<(
        AccessDecision Host,
        AccessDecision? Tenant
    )> EvaluateSplitAsync(
        AccessRequest request,
        CancellationToken cancellationToken
    )
    {
        (List<AccessDecision> host, List<AccessDecision> tenant) =
            await MatchAsync(request, cancellationToken);
        return (
            AccessFold.Fold(host),
            tenant.Count == 0 ? null : AccessFold.Fold(tenant)
        );
    }

    // The host zone the address is inside, by reference; the first by
    // reference order when zones overlap. Null outside every host zone.
    internal string? HostZoneOf(IPAddress? address) =>
        _snapshot.HostIndex.Inside(address)?.Reference;

    private async ValueTask<(
        List<AccessDecision> Host,
        List<AccessDecision> Tenant
    )> MatchAsync(AccessRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        IPAddress? address = request.Address;
        List<AccessDecision> matches = [];
        List<AccessDecision> tenantMatches = [];
        DateTimeOffset now = _time.GetUtcNow();

        bool blocked = false;
        if ((request.Point & BlockPoints) != 0)
        {
            AccessBlockMatch block = _snapshot.Blocks.Match(address, now);
            if (block.Status == AccessBlockStatus.Blocked)
            {
                blocked = true;
                matches.Add(
                    new AccessDecision(
                        AccessOutcome.Deny,
                        null,
                        AccessZoneReferences.Block(block.BlockId!),
                        AccessReason.Block,
                        null
                    )
                );
            }
            else if (block.Status == AccessBlockStatus.Unavailable)
            {
                matches.Add(Unavailable(AccessReason.Block, null));
            }
        }

        foreach (AccessRule rule in _snapshot.HostRules)
        {
            if (
                RuleMatch(
                    rule,
                    request,
                    address,
                    _snapshot.HostIndex,
                    host: true
                ) is
                { } hit
            )
            {
                matches.Add(hit);
            }
        }

        AccessTenantSnapshot? tenant = null;
        bool tenantApplies =
            _tenants is not null
            && request.TenantId is not null
            && (request.Point & TenantPoints) != 0;
        if (tenantApplies)
        {
            tenant = await _tenants!.GetAsync(
                request.TenantId!,
                cancellationToken
            );
            if (tenant is null)
            {
                tenantMatches.Add(Unavailable(AccessReason.None, null));
            }
            else
            {
                AddTenant(tenantMatches, tenant, request, address);
            }
        }

        // A matched block wins the fold whatever else matched, so the
        // resolver is not asked about a blocked address.
        CountryConditions? tenantCountries = tenant?.Countries;
        if (
            !blocked
            && (HasLists(_snapshot.Countries) || HasLists(tenantCountries))
        )
        {
            CountryResolution resolution = await AccessCountries.ResolveAsync(
                _resolver,
                address,
                cancellationToken
            );
            AddCountry(matches, _snapshot.Countries, resolution, null);
            AddCountry(
                tenantMatches,
                tenantCountries,
                resolution,
                tenant?.TenantId
            );
        }
        return (matches, tenantMatches);
    }

    private static void AddTenant(
        List<AccessDecision> matches,
        AccessTenantSnapshot tenant,
        AccessRequest request,
        IPAddress? address
    )
    {
        foreach (AccessRule rule in tenant.Rules)
        {
            if (
                RuleMatch(rule, request, address, tenant.Index, host: false) is
                { } hit
            )
            {
                matches.Add(hit);
            }
        }
        // A deny zone is a tenant Deny rule at the tenant points, inside it.
        foreach (PreparedZone zone in tenant.Index.All)
        {
            if (zone.Deny && zone.Networks.Contains(address))
            {
                matches.Add(
                    new AccessDecision(
                        AccessOutcome.Deny,
                        "deny:" + zone.Zone.Id,
                        zone.Reference,
                        AccessReason.Rule,
                        null
                    )
                );
            }
        }
    }

    private static void AddCountry(
        List<AccessDecision> matches,
        CountryConditions? conditions,
        CountryResolution resolution,
        string? tenantId
    )
    {
        switch (AccessCountries.Judge(conditions, resolution))
        {
            case CountryVerdict.Deny:
                matches.Add(
                    new AccessDecision(
                        AccessOutcome.Deny,
                        null,
                        null,
                        AccessReason.Country,
                        null
                    )
                    {
                        Country = resolution.Label,
                        CountryTenantId = tenantId,
                    }
                );
                break;
            case CountryVerdict.Unavailable:
                matches.Add(
                    Unavailable(AccessReason.Country, resolution.Label) with
                    {
                        CountryTenantId = tenantId,
                    }
                );
                break;
        }
    }

    private static AccessDecision Unavailable(
        AccessReason reason,
        string? country
    ) =>
        new(AccessOutcome.Deny, null, null, reason, null)
        {
            Unavailable = true,
            Country = country,
        };

    private static bool HasLists(CountryConditions? conditions) =>
        conditions is not null
        && (
            !conditions.DenyCountries.IsDefaultOrEmpty
            || !conditions.AllowOnlyCountries.IsDefaultOrEmpty
        );

    private static AccessDecision? RuleMatch(
        AccessRule rule,
        AccessRequest request,
        IPAddress? address,
        ZoneIndex zones,
        bool host
    )
    {
        if (
            (rule.Points & request.Point) == 0
            || rule.Methods != LoginMethods.None
                && (rule.Methods & request.Method) == 0
            || rule.TenantRoles.Length > 0
                && (
                    request.TenantId is null
                    || !Intersects(rule.TenantRoles, request.TenantRoles)
                )
            || rule.SubjectRoles.Length > 0
                && !SubjectMatches(rule, request, host)
        )
        {
            return null;
        }
        bool known = AccessRange.TryValue(address, out _, out _);
        string? zoneId = null;
        AccessReason reason = AccessReason.Rule;
        switch (rule.Zone)
        {
            case ZoneCondition.Any:
                break;
            case ZoneCondition.InsideAny:
                if (zones.Inside(address) is not { } inside)
                {
                    return null;
                }
                zoneId = inside.Reference;
                break;
            case ZoneCondition.OutsideAll:
                if (zones.Inside(address) is not null)
                {
                    return null;
                }
                reason = known
                    ? AccessReason.OutsideZone
                    : AccessReason.UnknownAddress;
                break;
            case ZoneCondition.InsideZone:
            case ZoneCondition.OutsideZone:
                if (
                    rule.ZoneId is null
                    || zones.Find(rule.ZoneId) is not { } named
                )
                {
                    // A reference that no longer resolves fails closed.
                    return Unavailable(AccessReason.None, null);
                }
                bool contains = named.Networks.Contains(address);
                if (contains == (rule.Zone == ZoneCondition.OutsideZone))
                {
                    return null;
                }
                if (rule.Zone == ZoneCondition.InsideZone)
                {
                    zoneId = named.Reference;
                }
                else
                {
                    reason = known
                        ? AccessReason.OutsideZone
                        : AccessReason.UnknownAddress;
                }
                break;
        }
        return new AccessDecision(
            rule.Outcome,
            rule.Id,
            zoneId,
            reason,
            rule.Outcome == AccessOutcome.RequireFreshStepUp
                ? rule.StepUpMaximumAge
                : null
        );
    }

    // A rule with roles never matches without a subject. A host rule is
    // matched once against each role set: the subject's and the staff actor's.
    private static bool SubjectMatches(
        AccessRule rule,
        AccessRequest request,
        bool host
    ) =>
        request.Subject is not null
            && Intersects(rule.SubjectRoles, request.SubjectRoles)
        || host
            && request.Actor is not null
            && Intersects(rule.SubjectRoles, request.ActorRoles);

    private static bool Intersects(
        ImmutableArray<string> wanted,
        ImmutableArray<string> roles
    ) =>
        !roles.IsDefaultOrEmpty
        && wanted.Any(role => roles.Contains(role, StringComparer.Ordinal));

    // A host Deny rule covers a personal access token when its zone condition
    // keeps people out of a network; a rule that denies inside a zone does not.
    private static bool Covers(AccessRule rule) =>
        rule.Outcome == AccessOutcome.Deny
        && (
            rule.Points
            & (AccessPoint.Login | AccessPoint.Refresh | AccessPoint.StepUp)
        ) != 0
        && rule.Zone is ZoneCondition.OutsideAll or ZoneCondition.OutsideZone;
}
