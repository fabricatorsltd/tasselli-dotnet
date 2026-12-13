using System.Collections.Immutable;
using System.Net;

namespace Tasselli.Authentication.Access;

/// <summary>Whether a block lookup found a block.</summary>
public enum AccessBlockStatus
{
    /// <summary>No block matches.</summary>
    None = 0,

    /// <summary>A block matches.</summary>
    Blocked = 1,

    /// <summary>The runtime block snapshot is older than five minutes; routes without a session answer 503.</summary>
    Unavailable = 2,
}

/// <summary>The result of a block lookup: BlockId is the runtime block id or "standing" when Status is Blocked.</summary>
public readonly record struct AccessBlockMatch(
    AccessBlockStatus Status,
    string? BlockId
);

/// <summary>Standing and runtime blocks as one in-memory lookup.</summary>
public sealed class AccessBlockSet
{
    private readonly RuntimeBlock[] _runtime;

    /// <summary>How old the runtime snapshot may be before the lookup is Unavailable.</summary>
    public static TimeSpan StaleAfter { get; } = TimeSpan.FromMinutes(5);

    /// <summary>The standing blocks.</summary>
    public StandingBlockSet Standing { get; }

    /// <summary>The number of runtime blocks still in force at RefreshedAt.</summary>
    public int RuntimeCount => _runtime.Length;

    /// <summary>When the runtime blocks were read; null while no runtime snapshot was ever loaded.</summary>
    public DateTimeOffset? RefreshedAt { get; }

    // Where staleness counts from: RefreshedAt once a runtime snapshot
    // loaded, before that the instant the policy snapshot was created with a
    // runtime block source, and null without one, which never goes stale.
    internal DateTimeOffset? StaleFrom { get; }

    internal AccessBlockSet(
        StandingBlockSet standing,
        RuntimeBlock[] runtime,
        DateTimeOffset? refreshedAt,
        DateTimeOffset? staleFrom
    )
    {
        Standing = standing;
        _runtime = runtime;
        RefreshedAt = refreshedAt;
        StaleFrom = refreshedAt ?? staleFrom;
    }

    /// <summary>Looks the address up. A standing or runtime block matches first; a runtime block with ExpiresAt at or before now does not match. Without a match the lookup is Unavailable when the runtime snapshot is stale. A missing address is blocked by nothing.</summary>
    public AccessBlockMatch Match(IPAddress? address, DateTimeOffset now)
    {
        if (Standing.Contains(address))
        {
            return new AccessBlockMatch(
                AccessBlockStatus.Blocked,
                StandingBlockSet.BlockId
            );
        }
        foreach (RuntimeBlock block in _runtime)
        {
            if (
                (block.ExpiresAt is null || block.ExpiresAt > now)
                && block.Networks.Contains(address)
            )
            {
                return new AccessBlockMatch(
                    AccessBlockStatus.Blocked,
                    block.Id
                );
            }
        }
        return StaleFrom is { } at && now - at > StaleAfter
            ? new AccessBlockMatch(AccessBlockStatus.Unavailable, null)
            : default;
    }

    internal sealed record RuntimeBlock(
        string Id,
        AccessNetworkSet Networks,
        DateTimeOffset? ExpiresAt
    );
}

/// <summary>The host policy the evaluator reads: host zones, host rules, the block set, host country lists and the zones of the relaxations. Built from the options at startup; only the runtime blocks change afterwards.</summary>
public sealed class AccessPolicySnapshot
{
    private readonly RelaxationZone[] _relaxation;
    private readonly RelaxationZone[] _stepUp;
    private AccessBlockSet _blocks;

    /// <summary>The host zones.</summary>
    public ImmutableArray<NetworkZone> HostZones { get; }

    /// <summary>The host rules.</summary>
    public ImmutableArray<AccessRule> HostRules { get; }

    /// <summary>The host country lists, or null.</summary>
    public CountryConditions? Countries { get; }

    /// <summary>The limits the snapshot and every tenant snapshot are validated with.</summary>
    public AccessValidationOptions Options { get; }

    /// <summary>The ids of the host zones the remembered factor is allowed in, in the configured order; empty when no relaxation is configured.</summary>
    public ImmutableArray<string> RelaxationZones { get; }

    /// <summary>The ids of the host zones the longer step-up (ZoneStepUp.Zones) is allowed in, in the configured order; empty when it is off. Kept apart from RelaxationZones, so a zone listed for one relaxation never serves the other.</summary>
    public ImmutableArray<string> StepUpZones { get; }

    /// <summary>True when the remembered factor also remembers devices outside every listed zone (RememberedFactor.AnyNetwork).</summary>
    public bool RelaxationAnyNetwork { get; }

    /// <summary>True when tenants may opt in to relaxations (AllowTenantRelaxation).</summary>
    public bool AllowTenantRelaxation { get; }

    /// <summary>The current block set; replaced as a whole by ReplaceRuntimeBlocks.</summary>
    public AccessBlockSet Blocks => Volatile.Read(ref _blocks);

    internal ZoneIndex HostIndex { get; }

    // True when the snapshot was created with a runtime block source; the
    // access store registration checks it at start.
    internal bool HasRuntimeSource { get; }

    private AccessPolicySnapshot(
        ImmutableArray<NetworkZone> zones,
        ImmutableArray<AccessRule> rules,
        CountryConditions? countries,
        AccessValidationOptions options,
        StandingBlockSet standing,
        DateTimeOffset? runtimeSourceSince,
        ImmutableArray<string> relaxationZones,
        bool allowTenantRelaxation,
        bool relaxationAnyNetwork,
        ImmutableArray<string> stepUpZones
    )
    {
        RelaxationAnyNetwork = relaxationAnyNetwork;
        StepUpZones = stepUpZones.IsDefault ? [] : stepUpZones;
        _stepUp = Prepare(zones, StepUpZones);
        HasRuntimeSource = runtimeSourceSince is not null;
        AllowTenantRelaxation = allowTenantRelaxation;
        RelaxationZones = relaxationZones.IsDefault ? [] : relaxationZones;
        _relaxation = Prepare(zones, RelaxationZones);
        HostZones = zones;
        HostRules = rules;
        Countries = countries;
        Options = options;
        HostIndex = new ZoneIndex(
            zones.Select(zone => new PreparedZone(
                zone,
                zone.Id,
                AccessNetworkSet.Create(zone.Networks),
                false
            ))
        );
        _blocks = new AccessBlockSet(standing, [], null, runtimeSourceSince);
    }

    /// <summary>Validates zones, rules, standing blocks, country lists and the relaxation zone ids (default means no relaxation) and builds the snapshot. Any invalid part throws the exception of its validator. A host with a runtime block source passes the creation instant as runtimeSourceSince, so a source that never loads turns the block lookup Unavailable after StaleAfter, as a stale one does; null means no runtime source.</summary>
    public static AccessPolicySnapshot Create(
        ImmutableArray<NetworkZone> hostZones,
        ImmutableArray<AccessRule> hostRules,
        ImmutableArray<StandingBlock> standingBlocks,
        CountryConditions? countries,
        AccessValidationOptions options,
        DateTimeOffset? runtimeSourceSince = null,
        ImmutableArray<string> relaxationZones = default,
        bool allowTenantRelaxation = false,
        bool relaxationAnyNetwork = false,
        ImmutableArray<string> stepUpZones = default
    )
    {
        AccessPolicyValidator.ValidateHostZones(hostZones, options);
        AccessPolicyValidator.ValidateHostRules(hostRules, hostZones, options);
        AccessPolicyValidator.ValidateRelaxationZones(
            relaxationZones,
            hostZones
        );
        AccessPolicyValidator.ValidateRelaxationZones(stepUpZones, hostZones);
        if (countries is not null)
        {
            AccessPolicyValidator.ValidateCountries(countries);
        }
        var standing = StandingBlockSet.Create(
            standingBlocks,
            hostZones,
            options
        );
        return new AccessPolicySnapshot(
            hostZones,
            hostRules,
            countries,
            options,
            standing,
            runtimeSourceSince,
            relaxationZones,
            allowTenantRelaxation,
            relaxationAnyNetwork,
            stepUpZones
        );
    }

    /// <summary>The fingerprint of a relaxation zone: the SHA-256 of its canonical network list as 64 lowercase hex characters, which changes whenever the networks it covers change. Null when the id is not a relaxation zone. Host zones change only by deploy, so a grant stores the fingerprint at issue and is void when it differs.</summary>
    public string? RelaxationZoneFingerprint(string zoneId) =>
        Array.Find(_relaxation, zone => zone.Id == zoneId)?.Fingerprint;

    /// <summary>True when the id is a relaxation zone and the address is inside it. A missing address is outside.</summary>
    public bool RelaxationZoneContains(string zoneId, IPAddress? address) =>
        Array.Find(_relaxation, zone => zone.Id == zoneId) is { } found
        && found.Networks.Contains(address);

    /// <summary>The first relaxation zone, in the configured order, that holds the address; null for none. It is not the first host zone that matches: host zones may overlap, and a relaxation zone is found among the listed ones only.</summary>
    public string? RelaxationZoneOf(IPAddress? address) =>
        Array.Find(_relaxation, zone => zone.Networks.Contains(address))?.Id;

    /// <summary>True when the id is a ZoneStepUp zone and the address is inside it. A missing address is outside.</summary>
    public bool StepUpZoneContains(string zoneId, IPAddress? address) =>
        Array.Find(_stepUp, zone => zone.Id == zoneId) is { } found
        && found.Networks.Contains(address);

    /// <summary>The first ZoneStepUp zone, in the configured order, that holds the address; null for none. Like RelaxationZoneOf it is never the first host zone that matches.</summary>
    public string? StepUpZoneOf(IPAddress? address) =>
        Array.Find(_stepUp, zone => zone.Networks.Contains(address))?.Id;

    /// <summary>Validates the runtime blocks (unique ids, expired ones allowed, at most 256 still in force at refreshedAt) and replaces the set with the ones still in force at refreshedAt, stamped refreshedAt. On an invalid list the previous set stays, and a list read before the installed one (refreshedAt earlier than RefreshedAt) is ignored, so a slow reader never puts back an older list.</summary>
    public void ReplaceRuntimeBlocks(
        ImmutableArray<SourceBlock> blocks,
        DateTimeOffset refreshedAt
    )
    {
        AccessPolicyValidator.ValidateBlocks(
            blocks,
            HostZones,
            Options,
            refreshedAt
        );
        // A block expired at refreshedAt never matches again; the store keeps
        // it until the purge, the set does not.
        AccessBlockSet.RuntimeBlock[] runtime =
        [
            .. blocks
                .Where(block =>
                    block.ExpiresAt is not { } expires || expires > refreshedAt
                )
                .OrderBy(block => block.Id, StringComparer.Ordinal)
                .Select(block => new AccessBlockSet.RuntimeBlock(
                    block.Id,
                    AccessNetworkSet.Create(block.Networks),
                    block.ExpiresAt
                )),
        ];
        AccessBlockSet current = Blocks;
        while (
            current.RefreshedAt is not { } installed || refreshedAt >= installed
        )
        {
            AccessBlockSet next = new(
                current.Standing,
                runtime,
                refreshedAt,
                null
            );
            AccessBlockSet seen = Interlocked.CompareExchange(
                ref _blocks,
                next,
                current
            );
            if (ReferenceEquals(seen, current))
            {
                return;
            }
            current = seen;
        }
    }

    private static RelaxationZone[] Prepare(
        ImmutableArray<NetworkZone> zones,
        ImmutableArray<string> ids
    ) =>
        [
            .. ids.Select(id =>
            {
                NetworkZone zone = zones.First(candidate => candidate.Id == id);
                var networks = AccessNetworkSet.Create(zone.Networks);
                return new RelaxationZone(id, networks, networks.Fingerprint());
            }),
        ];

    private sealed record RelaxationZone(
        string Id,
        AccessNetworkSet Networks,
        string Fingerprint
    );
}

/// <summary>A tenant's policy validated and prepared for matching. Its zones are the tenant's own plus the TenantReferable host zones.</summary>
public sealed class AccessTenantSnapshot
{
    /// <summary>The tenant id.</summary>
    public string TenantId { get; }

    /// <summary>The tenant's zones with bare ids.</summary>
    public ImmutableArray<TenantNetworkZone> Zones { get; }

    /// <summary>The tenant's rules.</summary>
    public ImmutableArray<AccessRule> Rules { get; }

    /// <summary>The tenant's country lists, or null.</summary>
    public CountryConditions? Countries { get; }

    /// <summary>True when the tenant opted in to host relaxations. It only takes effect when the host snapshot allows tenant relaxation; consult RelaxationsApply for the answer that applies.</summary>
    public bool AcceptRelaxations { get; }

    /// <summary>True when host relaxations apply in this tenant: the tenant opted in and the host allows it (AllowTenantRelaxation). Everything else counts as not opted in.</summary>
    public bool RelaxationsApply { get; }

    internal ZoneIndex Index { get; }

    private AccessTenantSnapshot(
        string tenantId,
        AccessTenantPolicy policy,
        ZoneIndex index,
        bool allowRelaxation
    )
    {
        TenantId = tenantId;
        Zones = policy.Zones;
        Rules = policy.Rules;
        Countries = policy.Countries;
        AcceptRelaxations = policy.AcceptRelaxations;
        RelaxationsApply = policy.AcceptRelaxations && allowRelaxation;
        Index = index;
    }

    /// <summary>Validates the tenant policy against the host snapshot, as the store and a zone source snapshot are validated, and prepares it. A rule that references a zone that no longer resolves, such as a host zone that lost TenantReferable, throws Authentication.InvalidAccessRule: the tenant's snapshot is invalid and the tenant fails closed.</summary>
    public static AccessTenantSnapshot Create(
        string tenantId,
        AccessTenantPolicy policy,
        AccessPolicySnapshot host
    )
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(host);
        AccessPolicyValidator.ValidateTenantId(tenantId);
        AccessPolicyValidator.ValidateTenantZones(policy.Zones, host.Options);
        AccessPolicyValidator.ValidateTenantRules(
            tenantId,
            policy.Rules,
            policy.Zones,
            host.HostZones,
            host.Options
        );
        if (policy.Countries is not null)
        {
            AccessPolicyValidator.ValidateCountries(policy.Countries);
        }
        IEnumerable<PreparedZone> own = policy.Zones.Select(
            tenantZone => new PreparedZone(
                tenantZone.Zone,
                AccessZoneReferences.Tenant(tenantId, tenantZone.Zone.Id),
                AccessNetworkSet.Create(tenantZone.Zone.Networks),
                tenantZone.Deny
            )
        );
        IEnumerable<PreparedZone> referable = host.HostIndex.All.Where(zone =>
            zone.Zone.TenantReferable
        );
        return new AccessTenantSnapshot(
            tenantId,
            policy,
            new ZoneIndex(own.Concat(referable)),
            host.AllowTenantRelaxation
        );
    }
}
