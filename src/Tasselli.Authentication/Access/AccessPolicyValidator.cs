using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.ActionConfirmation;

namespace Tasselli.Authentication.Access;

/// <summary>Validation of zones, rules, blocks and country lists. Every method throws a StrongAuthenticationException with Authentication.InvalidNetworkZone (zones, networks, blocks) or Authentication.InvalidAccessRule (rules, country lists); a rule that names an unknown zone and one that names an unmarked host zone throw the same exception.</summary>
public static class AccessPolicyValidator
{
    /// <summary>The most host zones.</summary>
    public const int MaximumHostZones = 32;

    /// <summary>The most zones of one tenant.</summary>
    public const int MaximumTenantZones = 16;

    /// <summary>The most host rules.</summary>
    public const int MaximumHostRules = 64;

    /// <summary>The most rules of one tenant.</summary>
    public const int MaximumTenantRules = 32;

    /// <summary>The most runtime blocks, permanent ones included.</summary>
    public const int MaximumRuntimeBlocks = 256;

    /// <summary>The most networks of a zone or a block.</summary>
    public const int MaximumNetworks = 64;

    /// <summary>The most countries of one list.</summary>
    public const int MaximumCountries = 250;

    /// <summary>The longest expiry of a runtime block after its write.</summary>
    public static TimeSpan MaximumBlockLifetime { get; } =
        TimeSpan.FromDays(90);

    /// <summary>The shortest age of a RequireFreshStepUp rule.</summary>
    public static TimeSpan MinimumStepUpAge { get; } = TimeSpan.FromSeconds(30);

    /// <summary>Validates the host zones: at most 32, unique ids, no overlap with the infrastructure networks.</summary>
    public static void ValidateHostZones(
        ImmutableArray<NetworkZone> zones,
        AccessValidationOptions options
    )
    {
        AccessNetworkRules rules = new(options);
        if (zones.IsDefault || zones.Length > MaximumHostZones)
        {
            throw ZoneError();
        }
        HashSet<string> ids = new(StringComparer.Ordinal);
        foreach (NetworkZone zone in zones)
        {
            ValidateZone(zone, rules);
            if (!ids.Add(zone.Id))
            {
                throw ZoneError();
            }
        }
    }

    /// <summary>Validates the zone ids of the relaxations: each one a bare id of a host zone, none twice. A tenant reference, an unknown id and a repeated one throw the same exception. The list may be empty; whether a relaxation needs at least one zone is the options' check.</summary>
    public static void ValidateRelaxationZones(
        ImmutableArray<string> zoneIds,
        ImmutableArray<NetworkZone> hostZones
    )
    {
        if (zoneIds.IsDefault)
        {
            return;
        }
        if (hostZones.IsDefault)
        {
            throw ZoneError();
        }
        HashSet<string> seen = new(StringComparer.Ordinal);
        foreach (string id in zoneIds)
        {
            // Host zone ids are bare ids already, so a tenant or block
            // reference, which holds a colon, finds no zone.
            if (!hostZones.Any(zone => zone.Id == id) || !seen.Add(id))
            {
                throw ZoneError();
            }
        }
    }

    /// <summary>Validates the zones of one tenant: at most 16, unique bare ids, TenantReferable false.</summary>
    public static void ValidateTenantZones(
        ImmutableArray<TenantNetworkZone> zones,
        AccessValidationOptions options
    )
    {
        AccessNetworkRules rules = new(options);
        if (zones.IsDefault || zones.Length > MaximumTenantZones)
        {
            throw ZoneError();
        }
        HashSet<string> ids = new(StringComparer.Ordinal);
        foreach (TenantNetworkZone tenantZone in zones)
        {
            if (tenantZone is null || tenantZone.Zone.TenantReferable)
            {
                throw ZoneError();
            }
            ValidateZone(tenantZone.Zone, rules);
            if (!ids.Add(tenantZone.Zone.Id))
            {
                throw ZoneError();
            }
        }
    }

    /// <summary>Validates the host rules against the host zones: at most 64, unique ids.</summary>
    public static void ValidateHostRules(
        ImmutableArray<AccessRule> rules,
        ImmutableArray<NetworkZone> hostZones,
        AccessValidationOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        if (rules.IsDefault || rules.Length > MaximumHostRules)
        {
            throw RuleError();
        }
        HashSet<string> ids = new(StringComparer.Ordinal);
        foreach (AccessRule rule in rules)
        {
            ValidateRule(rule, null, hostZones, [], options);
            if (!ids.Add(rule.Id))
            {
                throw RuleError();
            }
        }
    }

    /// <summary>Validates the rules of one tenant: at most 32, unique ids, no Login or Anonymous point, references only to the tenant's own zones (t:{tenantId}:{id}) and to TenantReferable host zones.</summary>
    public static void ValidateTenantRules(
        string tenantId,
        ImmutableArray<AccessRule> rules,
        ImmutableArray<TenantNetworkZone> tenantZones,
        ImmutableArray<NetworkZone> hostZones,
        AccessValidationOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        ValidateTenantId(tenantId);
        if (
            rules.IsDefault
            || rules.Length > MaximumTenantRules
            || tenantZones.IsDefault
        )
        {
            throw RuleError();
        }
        HashSet<string> ids = new(StringComparer.Ordinal);
        foreach (AccessRule rule in rules)
        {
            ValidateRule(rule, tenantId, hostZones, tenantZones, options);
            if (!ids.Add(rule.Id))
            {
                throw RuleError();
            }
        }
    }

    /// <summary>Validates a runtime block at its write: id, reason, networks (no overlap with the host zones, BffPeers and the infrastructure networks, IPv6 at least a /64) and an expiry in the future and at most 90 days away, unless Permanent, which needs no expiry.</summary>
    public static void ValidateBlock(
        SourceBlock block,
        DateTimeOffset now,
        ImmutableArray<NetworkZone> hostZones,
        AccessValidationOptions options
    )
    {
        AccessNetworkRules rules = new(options);
        ValidateBlockShape(block, rules, HostRanges(hostZones));
        if (!block.Permanent)
        {
            DateTimeOffset expires = block.ExpiresAt!.Value;
            if (expires <= now || expires > now + MaximumBlockLifetime)
            {
                throw ZoneError();
            }
        }
    }

    /// <summary>Validates a list of runtime blocks as a snapshot: unique ids, every block valid except that an expiry already past is allowed, and at most 256 blocks still in force at now. An expired block no longer matches, so it does not count against the cap until it is purged.</summary>
    public static void ValidateBlocks(
        ImmutableArray<SourceBlock> blocks,
        ImmutableArray<NetworkZone> hostZones,
        AccessValidationOptions options,
        DateTimeOffset now
    )
    {
        AccessNetworkRules rules = new(options);
        if (
            blocks.IsDefault
            || blocks.Count(block =>
                block.ExpiresAt is not { } expires || expires > now
            ) > MaximumRuntimeBlocks
        )
        {
            throw ZoneError();
        }
        AccessNetworkSet host = HostRanges(hostZones);
        HashSet<string> ids = new(StringComparer.Ordinal);
        foreach (SourceBlock block in blocks)
        {
            ValidateBlockShape(block, rules, host);
            if (!ids.Add(block.Id))
            {
                throw ZoneError();
            }
        }
    }

    /// <summary>Validates country lists: at most 250 uppercase two-letter codes each.</summary>
    public static void ValidateCountries(CountryConditions conditions)
    {
        ArgumentNullException.ThrowIfNull(conditions);
        ValidateCountryList(conditions.DenyCountries);
        ValidateCountryList(conditions.AllowOnlyCountries);
    }

    /// <summary>Validates a tenant id: 1 to 128 characters of valid UTF-16 without control, format (Cf) or line and paragraph separator characters.</summary>
    public static void ValidateTenantId(string? tenantId)
    {
        // A control character or a line separator could forge an entry in a
        // text log wherever the id is logged, and a format character, such as
        // a bidirectional control or a tag character, hides or reorders it.
        if (
            !IsText(tenantId, 128, plain: false)
            || tenantId!
                .EnumerateRunes()
                .Any(rune =>
                    Rune.GetUnicodeCategory(rune)
                        is UnicodeCategory.Control
                            or UnicodeCategory.Format
                            or UnicodeCategory.LineSeparator
                            or UnicodeCategory.ParagraphSeparator
                )
        )
        {
            throw RuleError();
        }
    }

    internal static StrongAuthenticationException ZoneError() =>
        new("Authentication.InvalidNetworkZone");

    internal static StrongAuthenticationException RuleError() =>
        new("Authentication.InvalidAccessRule");

    internal static bool IsId(string? value)
    {
        if (value is null || value.Length is 0 or > 64)
        {
            return false;
        }
        foreach (char c in value)
        {
            if (!(c is >= 'a' and <= 'z' || c is >= '0' and <= '9' || c == '-'))
            {
                return false;
            }
        }
        return true;
    }

    // 1 to maximum characters of valid UTF-16; plain text also refuses
    // control characters and whitespace only, as ActionRecords.IsText does.
    internal static bool IsText(string? value, int maximum, bool plain) =>
        value is not null
        && value.Length >= 1
        && value.Length <= maximum
        && CanonicalJson.IsValidUtf16(value)
        && (
            !plain
            || !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl)
        );

    internal static AccessNetworkSet HostRanges(
        ImmutableArray<NetworkZone> hostZones
    )
    {
        if (hostZones.IsDefault)
        {
            return AccessNetworkSet.Empty;
        }
        return AccessNetworkSet.Create(
            hostZones.SelectMany(zone => zone.Networks)
        );
    }

    // The ids of the blocks with a network inside a host zone, a BFF peer or
    // the infrastructure networks: stored before the host options changed,
    // each one makes ValidateBlocks refuse the whole list.
    internal static List<string> OverlappingBlockIds(
        ImmutableArray<SourceBlock> blocks,
        ImmutableArray<NetworkZone> hostZones,
        AccessValidationOptions options
    )
    {
        List<string> ids = [];
        if (blocks.IsDefault)
        {
            return ids;
        }
        AccessNetworkRules rules = new(options);
        AccessNetworkSet host = HostRanges(hostZones);
        foreach (SourceBlock block in blocks)
        {
            if (block is null || !IsId(block.Id) || block.Networks.IsDefault)
            {
                continue;
            }
            if (
                block.Networks.Any(network =>
                    rules.TryRange(network, block: true, out AccessRange range)
                    && (
                        host.Overlaps(range)
                        || rules.Peers.Overlaps(range)
                        || rules.Infrastructure.Overlaps(range)
                    )
                )
            )
            {
                ids.Add(block.Id);
            }
        }
        return ids;
    }

    internal static void ValidateBlockShape(
        SourceBlock block,
        AccessNetworkRules rules,
        AccessNetworkSet hostZones
    )
    {
        if (
            block is null
            || !IsId(block.Id)
            || !IsText(block.Reason, 200, plain: true)
            || block.Permanent != block.ExpiresAt is null
        )
        {
            throw ZoneError();
        }
        ValidateBlockNetworks(block.Networks, rules, hostZones);
    }

    internal static void ValidateBlockNetworks(
        ImmutableArray<string> networks,
        AccessNetworkRules rules,
        AccessNetworkSet hostZones
    )
    {
        if (networks.IsDefault || networks.Length is 0 or > MaximumNetworks)
        {
            throw ZoneError();
        }
        foreach (string network in networks)
        {
            if (!rules.TryRange(network, block: true, out AccessRange range))
            {
                throw ZoneError();
            }
            if (
                hostZones.Overlaps(range)
                || rules.Peers.Overlaps(range)
                || rules.Infrastructure.Overlaps(range)
            )
            {
                throw ZoneError();
            }
        }
    }

    // True when a rule of the tenant names a zone that no longer resolves: a
    // deleted tenant zone, or a host zone that is gone or lost TenantReferable.
    // Any other fault of the policy is not a dangling reference.
    internal static bool HasDanglingReference(
        string tenantId,
        ImmutableArray<AccessRule> rules,
        ImmutableArray<TenantNetworkZone> tenantZones,
        ImmutableArray<NetworkZone> hostZones
    )
    {
        if (rules.IsDefault || tenantZones.IsDefault || hostZones.IsDefault)
        {
            return false;
        }
        foreach (AccessRule? rule in rules)
        {
            if (
                rule?.ZoneId is null
                || rule.Zone
                    is not (
                        ZoneCondition.InsideZone
                        or ZoneCondition.OutsideZone
                    )
            )
            {
                continue;
            }
            try
            {
                ValidateReference(rule, tenantId, hostZones, tenantZones);
            }
            catch (StrongAuthenticationException)
            {
                return true;
            }
        }
        return false;
    }

    private static void ValidateZone(NetworkZone zone, AccessNetworkRules rules)
    {
        if (
            zone is null
            || !IsId(zone.Id)
            || !IsText(zone.DisplayName, 80, plain: true)
            || zone.Networks.IsDefault
            || zone.Networks.Length is 0 or > MaximumNetworks
        )
        {
            throw ZoneError();
        }
        foreach (string network in zone.Networks)
        {
            if (
                !rules.TryRange(network, block: false, out AccessRange range)
                || rules.Infrastructure.Overlaps(range)
            )
            {
                throw ZoneError();
            }
        }
    }

    private static void ValidateRule(
        AccessRule rule,
        string? tenantId,
        ImmutableArray<NetworkZone> hostZones,
        ImmutableArray<TenantNetworkZone> tenantZones,
        AccessValidationOptions options
    )
    {
        const AccessPoint all =
            AccessPoint.Login
            | AccessPoint.Refresh
            | AccessPoint.TenantEntry
            | AccessPoint.StepUp
            | AccessPoint.Anonymous;
        const LoginMethods methods =
            LoginMethods.Password
            | LoginMethods.Passkey
            | LoginMethods.ExternalProvider
            | LoginMethods.EmailLink;
        if (
            rule is null
            || !IsId(rule.Id)
            || rule.Points == AccessPoint.None
            || (rule.Points & ~all) != 0
            || !Enum.IsDefined(rule.Outcome)
            || !Enum.IsDefined(rule.Zone)
            || (rule.Methods & ~methods) != 0
            || !RolesAreValid(rule.SubjectRoles)
            || !RolesAreValid(rule.TenantRoles)
        )
        {
            throw RuleError();
        }
        AccessPoint noSession = AccessPoint.Login | AccessPoint.Anonymous;
        if (
            // A request without a session has no factor to ask for.
            rule.Points.HasFlag(AccessPoint.Anonymous)
                && rule.Outcome != AccessOutcome.Deny
            // Login and routes without a session have no tenant, and a tenant
            // must not shape every tenant's login.
            || tenantId is not null && (rule.Points & noSession) != 0
            || rule.TenantRoles.Length > 0 && (rule.Points & noSession) != 0
            // LoginMethods names primary login methods only.
            || rule.Methods != LoginMethods.None
                && rule.Points != AccessPoint.Login
        )
        {
            throw RuleError();
        }
        if (rule.Outcome == AccessOutcome.RequireFreshStepUp)
        {
            if (
                rule.StepUpMaximumAge is not { } age
                || age < MinimumStepUpAge
                || age > options.MaximumStepUpAge
            )
            {
                throw RuleError();
            }
        }
        else if (rule.StepUpMaximumAge is not null)
        {
            throw RuleError();
        }
        ValidateReference(rule, tenantId, hostZones, tenantZones);
    }

    private static void ValidateReference(
        AccessRule rule,
        string? tenantId,
        ImmutableArray<NetworkZone> hostZones,
        ImmutableArray<TenantNetworkZone> tenantZones
    )
    {
        bool named =
            rule.Zone is ZoneCondition.InsideZone or ZoneCondition.OutsideZone;
        if (!named)
        {
            if (rule.ZoneId is not null)
            {
                throw RuleError();
            }
            return;
        }
        string? reference = rule.ZoneId;
        if (reference is null || hostZones.IsDefault)
        {
            throw RuleError();
        }
        if (
            tenantId is not null
            && reference.StartsWith("t:", StringComparison.Ordinal)
        )
        {
            if (
                AccessZoneReferences.TryParseTenant(
                    reference,
                    out string owner,
                    out string id
                )
                && string.Equals(owner, tenantId, StringComparison.Ordinal)
                && tenantZones.Any(zone => zone.Zone.Id == id)
            )
            {
                return;
            }
            throw RuleError();
        }
        // An unknown id and an unmarked host zone fail alike, so a tenant
        // admin cannot probe which host zones exist.
        if (
            !IsId(reference)
            || !hostZones.Any(zone =>
                zone.Id == reference
                && (tenantId is null || zone.TenantReferable)
            )
        )
        {
            throw RuleError();
        }
    }

    private static bool RolesAreValid(ImmutableArray<string> roles) =>
        TasselliMfaOptions.ValidRoles(roles);

    private static void ValidateCountryList(ImmutableArray<string> codes)
    {
        if (codes.IsDefault || codes.Length > MaximumCountries)
        {
            throw RuleError();
        }
        foreach (string code in codes)
        {
            if (!AccessCountries.IsCode(code))
            {
                throw RuleError();
            }
        }
    }
}
