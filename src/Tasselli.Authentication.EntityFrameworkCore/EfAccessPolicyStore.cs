using System.Collections.Immutable;
using System.Globalization;
using System.Runtime.ExceptionServices;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.EntityFrameworkCore;

// IAccessPolicyStore on authentication_network_zones and
// authentication_access_rules.
//
// Every write follows one pattern, so the stored set always passes the
// validators the snapshots use (a set that would not leaves a tenant, or the
// runtime blocks of the whole host, unreadable):
//   1. validate the input without a connection;
//   2. in one transaction, claim the scope with a no-op update of a reserved
//      row (:lock of the tenant, :blocks of the runtime blocks), which
//      serializes the writers of that scope on every provider and holds the
//      row lock until the commit;
//   3. read the whole scope, apply the change and validate the full result
//      with AccessPolicyValidator (a delete only refuses a zone a rule
//      references, so an administrator can always remove what is broken);
//   4. write the rows and the audit event, with its detail and chain rows,
//      in that same transaction.
// A failed attempt rolls back and the execution strategy retries the whole
// transaction on a transient failure.
internal sealed class EfAccessPolicyStore<TContext>
    : IAccessPolicyStore,
        IAccessHostedStore
    where TContext : DbContext
{
    internal static readonly TimeSpan SourceBudget = TimeSpan.FromSeconds(1);

    private const string Savepoint = "access_claim";
    private const int ClaimAttempts = 3;
    private const int SourceAttempts = 4;
    private const int ProtectedSourcesLimit = 8192;

    // The room the networks of a source snapshot take in the 16384
    // characters of its row, next to the hash.
    private const int SourceNetworkCharacters = 16_000;
    private const int FaultLimit = 100;
    private static readonly TimeSpan SourceRetention = TimeSpan.FromDays(30);
    private static readonly TimeSpan BlockKeptAfterExpiry = TimeSpan.FromDays(
        30
    );

    private readonly IDbContextFactory<TContext> _factory;
    private readonly AccessPolicySnapshot _host;
    private readonly string _authority;
    private readonly TimeProvider _time;
    private readonly bool _hasResolver;
    private readonly IAccessZoneSource? _source;
    private readonly EfStrongAuthenticationStore<TContext> _audit;
    private readonly IAuthenticationStateProtector _protector;
    private readonly ISecuritySignalWriter? _signals;
    private readonly TimeSpan _sourceRetention;
    private readonly AccessIpPrecision _ipPrecision;

    // Raised with the tenant id when a write of its policy ends, however it
    // ends: the snapshots of this node read the tenant again.
    internal event Action<string>? TenantWritten;

    // True when the access context captures client addresses, so the hourly
    // refusal rows get their source partition side rows.
    public bool CapturesSources { get; }

    // True when the captured addresses are truncated (IPv4 /24, IPv6 /48).
    public bool TruncatesSources =>
        CapturesSources && _ipPrecision == AccessIpPrecision.Truncated;

    // True when an IAccessZoneSource supplies the tenant zones: the store
    // then holds none, and its zone writes are refused.
    internal bool HasSource => _source is not null;

    internal EfAccessPolicyStore(
        IDbContextFactory<TContext> factory,
        AccessPolicySnapshot host,
        IOptions<InteractiveSessionOptions> session,
        IAuthenticationStateProtector protector,
        ICountryResolver? resolver = null,
        IAccessZoneSource? source = null,
        TimeProvider? time = null,
        IAccessContextAccessor? accessContext = null,
        IOptions<AccessContextOptions>? accessContextOptions = null,
        IEnumerable<IAccessContextObserver>? accessObservers = null,
        IAuditPartitionResolver? partitionResolver = null,
        IOptions<AccessChainOptions>? accessChainOptions = null,
        ISecuritySignalWriter? signals = null
    )
    {
        ArgumentNullException.ThrowIfNull(factory);
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(protector);
        _factory = factory;
        _host = host;
        _authority = AuthenticationRules.Hash(
            AuthenticationRules.Text(session.Value.Authority, 128)
        );
        _time = time ?? TimeProvider.System;
        _hasResolver = resolver is not null;
        _source = source;
        _protector = protector;
        _signals = signals;
        // The side rows follow the access context: addresses only when it
        // captures them, and no longer than its retention.
        AccessContextOptions context = accessContext is null
            ? new()
            : accessContextOptions?.Value ?? new();
        CapturesSources = accessContext is not null && context.CaptureIpAddress;
        _ipPrecision = context.IpPrecision;
        _sourceRetention =
            context.Retention < SourceRetention
                ? context.Retention
                : SourceRetention;
        _audit = new EfStrongAuthenticationStore<TContext>(
            factory,
            protector,
            accessContext,
            accessContextOptions,
            accessObservers,
            _time,
            partitionResolver,
            accessChainOptions
        );
    }

    public async Task<AccessTenantPolicy> GetTenantPolicyAsync(
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        AccessPolicyValidator.ValidateTenantId(tenantId);
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        List<NetworkZoneRecord> zones = await context
            .Set<NetworkZoneRecord>()
            .AsNoTracking()
            .Where(row =>
                row.AuthorityHash == _authority
                && row.TenantId == tenantId
                && (
                    row.Kind == AccessRowKinds.Zone
                    || row.Kind == AccessRowKinds.Deny
                )
            )
            .OrderBy(row => row.ZoneId)
            .ToListAsync(cancellationToken);
        zones.ForEach(row => RefuseOther(row.TenantId, tenantId));
        List<AccessRuleRecord> rows = await context
            .Set<AccessRuleRecord>()
            .AsNoTracking()
            .Where(row =>
                row.AuthorityHash == _authority
                && row.TenantId == tenantId
                && (
                    row.Kind == AccessRowKinds.Rule
                    || row.Kind == AccessRowKinds.Countries
                    || row.Kind == AccessRowKinds.Settings
                )
            )
            .OrderBy(row => row.RuleId)
            .ToListAsync(cancellationToken);
        rows.ForEach(row => RefuseOther(row.TenantId, tenantId));
        AccessRuleRecord? settings = rows.SingleOrDefault(row =>
            row.Kind == AccessRowKinds.Settings
        );
        AccessRuleRecord? countries = rows.SingleOrDefault(row =>
            row.Kind == AccessRowKinds.Countries
        );
        return new AccessTenantPolicy(
            [.. zones.Select(ReadZone)],
            [
                .. rows.Where(row => row.Kind == AccessRowKinds.Rule)
                    .Select(ReadRule),
            ],
            countries is null
                ? null
                : AccessPolicyJson.ReadCountries(countries.RuleJson),
            settings is not null
                && AccessPolicyJson
                    .ReadSettings(settings.RuleJson)
                    .AcceptRelaxations
        );
    }

    public async Task<AccessTenantSettings> GetTenantSettingsAsync(
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        AccessPolicyValidator.ValidateTenantId(tenantId);
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        var stored = await context
            .Set<AccessRuleRecord>()
            .AsNoTracking()
            .Where(row =>
                row.AuthorityHash == _authority
                && row.TenantId == tenantId
                && row.RuleId == AccessRowKinds.SettingsId
            )
            .Select(row => new { row.TenantId, row.RuleJson })
            .SingleOrDefaultAsync(cancellationToken);
        RefuseOther(stored?.TenantId, tenantId);
        return stored is null
            ? new AccessTenantSettings(false)
            : AccessPolicyJson.ReadSettings(stored.RuleJson);
    }

    public async Task PutTenantSettingsAsync(
        string tenantId,
        AccessTenantSettings settings,
        AccessChangeContext change,
        CancellationToken cancellationToken
    )
    {
        AccessPolicyValidator.ValidateTenantId(tenantId);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(change);
        string? author = AuthorKey(change);
        bool enabled = false;
        bool written = await WriteAsync(
            tenantId,
            async (context, now) =>
            {
                enabled = false;
                AccessRuleRecord? row = await context
                    .Set<AccessRuleRecord>()
                    .SingleOrDefaultAsync(
                        value =>
                            value.AuthorityHash == _authority
                            && value.TenantId == tenantId
                            && value.RuleId == AccessRowKinds.SettingsId,
                        cancellationToken
                    );
                RefuseOther(row?.TenantId, tenantId);
                AccessTenantSettings old = row is null
                    ? new AccessTenantSettings(false)
                    : AccessPolicyJson.ReadSettings(row.RuleJson);
                // The default is no row: a value that does not change, an
                // opt-in stored again or a tenant that never opted in and
                // stays out, writes nothing, so there is nothing to audit.
                if (old.AcceptRelaxations == settings.AcceptRelaxations)
                {
                    return false;
                }
                enabled = settings.AcceptRelaxations && !old.AcceptRelaxations;
                if (!settings.AcceptRelaxations)
                {
                    context.Remove(row!);
                }
                else if (row is null)
                {
                    context.Add(
                        new AccessRuleRecord
                        {
                            AuthorityHash = _authority,
                            TenantId = tenantId,
                            RuleId = AccessRowKinds.SettingsId,
                            Kind = AccessRowKinds.Settings,
                            RuleJson = AccessPolicyJson.Settings(settings),
                            Version = 1,
                            UpdatedUtcTicks = now.UtcTicks,
                        }
                    );
                }
                else
                {
                    row.RuleJson = AccessPolicyJson.Settings(settings);
                    row.Version++;
                    row.UpdatedUtcTicks = now.UtcTicks;
                }
                await AuditAsync(
                    context,
                    author,
                    now,
                    RuleDetails(tenantId, AccessRowKinds.SettingsId),
                    Change(
                        "put",
                        author,
                        tenantId,
                        AccessPolicyJson.SettingsDocument(settings),
                        AccessPolicyJson.SettingsDocument(old)
                    ),
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
        // After the commit: the body above runs again on a retry.
        if (written && enabled)
        {
            SignalWidened(
                "t:" + tenantId,
                author,
                "A tenant accepted host relaxations."
            );
        }
    }

    public async Task PutZoneAsync(
        string tenantId,
        TenantNetworkZone zone,
        AccessChangeContext change,
        CancellationToken cancellationToken
    )
    {
        AccessPolicyValidator.ValidateTenantId(tenantId);
        ArgumentNullException.ThrowIfNull(change);
        RefuseWithSource();
        AccessPolicyValidator.ValidateTenantZones([zone], _host.Options);
        string? author = AuthorKey(change);
        string kind = zone.Deny ? AccessRowKinds.Deny : AccessRowKinds.Zone;
        bool widened = false;
        await WriteAsync(
            tenantId,
            async (context, now) =>
            {
                widened = false;
                List<NetworkZoneRecord> rows = await TenantZonesAsync(
                    context,
                    tenantId,
                    cancellationToken
                );
                NetworkZoneRecord? existing = rows.SingleOrDefault(row =>
                    row.ZoneId == zone.Zone.Id
                );
                ImmutableArray<TenantNetworkZone> next =
                [
                    .. rows.Where(row => row.ZoneId != zone.Zone.Id)
                        .Select(ReadZone),
                    zone,
                ];
                AccessPolicyValidator.ValidateTenantZones(next, _host.Options);
                AccessPolicyValidator.ValidateTenantRules(
                    tenantId,
                    [
                        .. (
                            await TenantRulesAsync(
                                context,
                                tenantId,
                                cancellationToken
                            )
                        ).Select(ReadRule),
                    ],
                    next,
                    _host.HostZones,
                    _host.Options
                );
                IReadOnlyDictionary<string, object?>? before = existing is null
                    ? null
                    : AccessPolicyJson.ZoneDocument(ReadZone(existing));
                // A deny zone only adds friction; a zone that was a deny
                // zone has no networks to keep, so all of its are added.
                widened =
                    !zone.Deny
                    && AccessZoneWidening.Widens(
                        existing is not null && existing.Kind == kind
                            ? ReadZone(existing).Zone.Networks
                            : [],
                        zone.Zone.Networks
                    );
                if (existing is not null && existing.Kind == kind)
                {
                    existing.DisplayName = zone.Zone.DisplayName;
                    existing.Networks = AccessPolicyJson.Networks(
                        zone.Zone.Networks
                    );
                    existing.Version++;
                    existing.UpdatedUtcTicks = now.UtcTicks;
                }
                else
                {
                    if (existing is not null)
                    {
                        // The same id changes between a zone and a deny
                        // zone: the kind is part of the key.
                        context.Remove(existing);
                    }
                    context.Add(
                        new NetworkZoneRecord
                        {
                            AuthorityHash = _authority,
                            TenantId = tenantId,
                            Kind = kind,
                            ZoneId = zone.Zone.Id,
                            DisplayName = zone.Zone.DisplayName,
                            Networks = AccessPolicyJson.Networks(
                                zone.Zone.Networks
                            ),
                            Version = 1,
                            UpdatedUtcTicks = now.UtcTicks,
                        }
                    );
                }
                await AuditAsync(
                    context,
                    author,
                    now,
                    new AccessPolicyDetails(
                        AccessAuditKinds.ZoneChanged,
                        null,
                        null,
                        null,
                        null,
                        AccessZoneReferences.Tenant(tenantId, zone.Zone.Id),
                        tenantId,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null
                    ),
                    Change(
                        "put",
                        author,
                        tenantId,
                        AccessPolicyJson.ZoneDocument(zone),
                        before
                    ),
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
        // After the commit: the body above runs again on a retry.
        if (widened)
        {
            SignalWidened(
                AccessZoneReferences.Tenant(tenantId, zone.Zone.Id),
                author
            );
        }
    }

    public async Task<bool> DeleteZoneAsync(
        string tenantId,
        string zoneId,
        AccessChangeContext change,
        CancellationToken cancellationToken
    )
    {
        AccessPolicyValidator.ValidateTenantId(tenantId);
        ArgumentNullException.ThrowIfNull(change);
        RefuseWithSource();
        if (!AccessPolicyValidator.IsId(zoneId))
        {
            return false;
        }
        string? author = AuthorKey(change);
        return await WriteAsync(
            tenantId,
            async (context, now) =>
            {
                NetworkZoneRecord? row = (
                    await TenantZonesAsync(context, tenantId, cancellationToken)
                ).SingleOrDefault(value => value.ZoneId == zoneId);
                if (row is null)
                {
                    return false;
                }
                // A rule that names the zone would dangle, and its tenant
                // would answer 503 until someone fixed it.
                string reference = AccessZoneReferences.Tenant(
                    tenantId,
                    zoneId
                );
                foreach (
                    AccessRuleRecord rule in await TenantRulesAsync(
                        context,
                        tenantId,
                        cancellationToken
                    )
                )
                {
                    if (ReadRule(rule).ZoneId == reference)
                    {
                        throw AccessPolicyValidator.ZoneError();
                    }
                }
                TenantNetworkZone old = ReadZone(row);
                context.Remove(row);
                await AuditAsync(
                    context,
                    author,
                    now,
                    new AccessPolicyDetails(
                        AccessAuditKinds.ZoneChanged,
                        null,
                        null,
                        null,
                        null,
                        reference,
                        tenantId,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null
                    ),
                    Change(
                        "delete",
                        author,
                        tenantId,
                        null,
                        AccessPolicyJson.ZoneDocument(old)
                    ),
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    public async Task PutRuleAsync(
        string tenantId,
        AccessRule rule,
        AccessChangeContext change,
        CancellationToken cancellationToken
    )
    {
        AccessPolicyValidator.ValidateTenantId(tenantId);
        ArgumentNullException.ThrowIfNull(change);
        string? author = AuthorKey(change);
        // The shape alone, before a connection; the reference and the count
        // are checked against the stored set below.
        if (rule is null)
        {
            throw AccessPolicyValidator.RuleError();
        }
        await WriteAsync(
            tenantId,
            async (context, now) =>
            {
                List<AccessRuleRecord> rows = await TenantRulesAsync(
                    context,
                    tenantId,
                    cancellationToken
                );
                AccessRuleRecord? existing = rows.SingleOrDefault(row =>
                    row.RuleId == rule.Id
                );
                ImmutableArray<TenantNetworkZone> zones =
                    await ZonesForRulesAsync(
                        context,
                        tenantId,
                        cancellationToken
                    );
                AccessPolicyValidator.ValidateTenantRules(
                    tenantId,
                    [
                        .. rows.Where(row => row.RuleId != rule.Id)
                            .Select(ReadRule),
                        rule,
                    ],
                    zones,
                    _host.HostZones,
                    _host.Options
                );
                string json = AccessPolicyJson.Rule(rule);
                IReadOnlyDictionary<string, object?>? before = existing is null
                    ? null
                    : AccessPolicyJson.RuleDocument(ReadRule(existing));
                if (existing is null)
                {
                    context.Add(
                        new AccessRuleRecord
                        {
                            AuthorityHash = _authority,
                            TenantId = tenantId,
                            RuleId = rule.Id,
                            Kind = AccessRowKinds.Rule,
                            RuleJson = json,
                            Version = 1,
                            UpdatedUtcTicks = now.UtcTicks,
                        }
                    );
                }
                else
                {
                    existing.RuleJson = json;
                    existing.Version++;
                    existing.UpdatedUtcTicks = now.UtcTicks;
                }
                await AuditAsync(
                    context,
                    author,
                    now,
                    RuleDetails(tenantId, rule.Id),
                    Change(
                        "put",
                        author,
                        tenantId,
                        AccessPolicyJson.RuleDocument(rule),
                        before
                    ),
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    public async Task<bool> DeleteRuleAsync(
        string tenantId,
        string ruleId,
        AccessChangeContext change,
        CancellationToken cancellationToken
    )
    {
        AccessPolicyValidator.ValidateTenantId(tenantId);
        ArgumentNullException.ThrowIfNull(change);
        if (!AccessPolicyValidator.IsId(ruleId))
        {
            return false;
        }
        string? author = AuthorKey(change);
        return await WriteAsync(
            tenantId,
            async (context, now) =>
            {
                AccessRuleRecord? row = (
                    await TenantRulesAsync(context, tenantId, cancellationToken)
                ).SingleOrDefault(value => value.RuleId == ruleId);
                if (row is null)
                {
                    return false;
                }
                AccessRule old = ReadRule(row);
                context.Remove(row);
                await AuditAsync(
                    context,
                    author,
                    now,
                    RuleDetails(tenantId, ruleId),
                    Change(
                        "delete",
                        author,
                        tenantId,
                        null,
                        AccessPolicyJson.RuleDocument(old)
                    ),
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    public async Task PutCountriesAsync(
        string tenantId,
        CountryConditions countries,
        AccessChangeContext change,
        CancellationToken cancellationToken
    )
    {
        AccessPolicyValidator.ValidateTenantId(tenantId);
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(countries);
        AccessPolicyValidator.ValidateCountries(countries);
        bool lists =
            !countries.DenyCountries.IsDefaultOrEmpty
            || !countries.AllowOnlyCountries.IsDefaultOrEmpty;
        // A list the host cannot resolve would never apply (a deny list) or
        // would answer 503 for the whole tenant (an allow-only list). Two
        // empty lists clear the row and stay possible, so lists written
        // while a resolver existed can be removed after it is gone.
        if (lists && !_hasResolver)
        {
            throw AccessPolicyValidator.RuleError();
        }
        CountryConditions normalized = new(
            countries.DenyCountries.IsDefault ? [] : countries.DenyCountries,
            countries.AllowOnlyCountries.IsDefault
                ? []
                : countries.AllowOnlyCountries
        );
        string? author = AuthorKey(change);
        await WriteAsync(
            tenantId,
            async (context, now) =>
            {
                AccessRuleRecord? row = await context
                    .Set<AccessRuleRecord>()
                    .SingleOrDefaultAsync(
                        value =>
                            value.AuthorityHash == _authority
                            && value.TenantId == tenantId
                            && value.RuleId == AccessRowKinds.CountriesId,
                        cancellationToken
                    );
                RefuseOther(row?.TenantId, tenantId);
                if (row is null && !lists)
                {
                    return false;
                }
                CountryConditions? old = row is null
                    ? null
                    : AccessPolicyJson.ReadCountries(row.RuleJson);
                if (!lists)
                {
                    context.Remove(row!);
                }
                else if (row is null)
                {
                    context.Add(
                        new AccessRuleRecord
                        {
                            AuthorityHash = _authority,
                            TenantId = tenantId,
                            RuleId = AccessRowKinds.CountriesId,
                            Kind = AccessRowKinds.Countries,
                            RuleJson = AccessPolicyJson.Countries(normalized),
                            Version = 1,
                            UpdatedUtcTicks = now.UtcTicks,
                        }
                    );
                }
                else
                {
                    row.RuleJson = AccessPolicyJson.Countries(normalized);
                    row.Version++;
                    row.UpdatedUtcTicks = now.UtcTicks;
                }
                await AuditAsync(
                    context,
                    author,
                    now,
                    RuleDetails(tenantId, AccessRowKinds.CountriesId),
                    Change(
                        "put",
                        author,
                        tenantId,
                        lists
                            ? AccessPolicyJson.CountriesDocument(normalized)
                            : null,
                        old is null
                            ? null
                            : AccessPolicyJson.CountriesDocument(old)
                    ),
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    public async Task<ImmutableArray<SourceBlock>> ListBlocksAsync(
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        List<NetworkZoneRecord> rows = await context
            .Set<NetworkZoneRecord>()
            .AsNoTracking()
            .Where(row =>
                row.AuthorityHash == _authority
                && row.TenantId == ""
                && row.Kind == AccessRowKinds.Block
            )
            .OrderBy(row => row.ZoneId)
            .ToListAsync(cancellationToken);
        return [.. rows.Select(ReadBlock)];
    }

    public async Task PutBlockAsync(
        SourceBlock block,
        AccessChangeContext change,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(change);
        AccessPolicyValidator.ValidateBlock(
            block,
            _time.GetUtcNow(),
            _host.HostZones,
            _host.Options
        );
        string? author = AuthorKey(change);
        // The author comes from the actor, never from the block the caller
        // built.
        SourceBlock written = block with { Author = author };
        await WriteAsync(
            "",
            async (context, now) =>
            {
                List<NetworkZoneRecord> rows = await BlocksAsync(
                    context,
                    cancellationToken
                );
                NetworkZoneRecord? existing = rows.SingleOrDefault(row =>
                    row.ZoneId == written.Id
                );
                // The snapshot validates the whole list as this does: an
                // expired row stays until it is purged, and only the blocks
                // still in force count against the cap of 256.
                AccessPolicyValidator.ValidateBlocks(
                    [
                        .. rows.Where(row => row.ZoneId != written.Id)
                            .Select(ReadBlock),
                        written,
                    ],
                    _host.HostZones,
                    _host.Options,
                    now
                );
                if (existing is null)
                {
                    existing = new NetworkZoneRecord
                    {
                        AuthorityHash = _authority,
                        TenantId = "",
                        Kind = AccessRowKinds.Block,
                        ZoneId = written.Id,
                        Version = 1,
                    };
                    context.Add(existing);
                    Fill(existing, written, now);
                    await SaveBlockAsync(
                        context,
                        author,
                        now,
                        AccessAuditKinds.BlockAdded,
                        written,
                        null,
                        cancellationToken
                    );
                    return true;
                }
                SourceBlock old = ReadBlock(existing);
                Fill(existing, written, now);
                existing.Version++;
                await SaveBlockAsync(
                    context,
                    author,
                    now,
                    AccessAuditKinds.BlockAdded,
                    written,
                    old,
                    cancellationToken
                );
                return true;
            },
            cancellationToken
        );
    }

    public async Task<bool> DeleteBlockAsync(
        string blockId,
        AccessChangeContext change,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(change);
        if (!AccessPolicyValidator.IsId(blockId))
        {
            return false;
        }
        string? author = AuthorKey(change);
        return await WriteAsync(
            "",
            async (context, now) =>
            {
                NetworkZoneRecord? row = (
                    await BlocksAsync(context, cancellationToken)
                ).SingleOrDefault(value => value.ZoneId == blockId);
                if (row is null)
                {
                    return false;
                }
                SourceBlock old = ReadBlock(row);
                context.Remove(row);
                await SaveBlockAsync(
                    context,
                    author,
                    now,
                    AccessAuditKinds.BlockRemoved,
                    null,
                    old,
                    cancellationToken
                );
                return true;
            },
            cancellationToken
        );
    }

    // The access hosted work (IAccessHostedStore).

    // One hourly refusal row. Its hashed detail is the block id or the
    // country, the hour bounds, the hits and the overflow; the chain fields
    // are an authority, no account or actor, no access context row and the
    // write instant. The source partitions go to the side table, outside the
    // hash, protected, only when the access context captures addresses. The
    // audit row id is the row's own, so a retry after a commit whose
    // acknowledgement was lost writes nothing.
    public Task WriteRefusedHourAsync(
        RefusedHour hour,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(hour);
        return _audit.AccessPolicyTransactionAsync(
            async context =>
            {
                if (
                    await context
                        .Set<AuthenticationAuditRecord>()
                        .AnyAsync(
                            row => row.Id == hour.AuditId,
                            cancellationToken
                        )
                )
                {
                    return false;
                }
                Guid id = await _audit.AddAccessAuditAsync(
                    context,
                    hour.AuditId,
                    _authority,
                    null,
                    now,
                    null,
                    null,
                    null,
                    false,
                    new AccessPolicyDetails(
                        AccessAuditKinds.RefusedHour,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        hour.BlockId,
                        hour.Country,
                        hour.Start.UtcTicks,
                        hour.End.UtcTicks,
                        hour.Hits,
                        hour.Overflow,
                        null
                    ),
                    null,
                    cancellationToken
                );
                if (
                    CapturesSources
                    && !hour.Sources.IsDefaultOrEmpty
                    && SourcesMapped(context)
                    && SourcePayload(id, hour) is { } payload
                )
                {
                    context.Add(
                        new AuthenticationAuditAccessSourceRecord
                        {
                            AuditId = id,
                            ProtectedPayload = payload,
                            ExpiresUtcTicks = checked(
                                now.UtcTicks + _sourceRetention.Ticks
                            ),
                        }
                    );
                }
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    // The standing blocks as built at start: count, build time and list hash.
    // Counts are strings in the change, which holds no numbers.
    public Task WriteStandingSnapshotAsync(
        StandingSnapshot snapshot,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return _audit.AccessPolicyTransactionAsync(
            async context =>
            {
                await AuditAsync(
                    context,
                    null,
                    now,
                    new AccessPolicyDetails(
                        AccessAuditKinds.StandingSnapshot,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        StandingBlockSet.BlockId,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null
                    ),
                    new Dictionary<string, object?>
                    {
                        ["action"] = "snapshot",
                        ["author"] = "options",
                        ["buildTimeMilliseconds"] = (
                            (long)snapshot.BuildTime.TotalMilliseconds
                        ).ToString(CultureInfo.InvariantCulture),
                        ["count"] = snapshot.Count.ToString(
                            CultureInfo.InvariantCulture
                        ),
                        ["hash"] = snapshot.Hash,
                    },
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
    }

    // Runtime blocks stay in the table for 30 days after they expire,
    // without counting against the cap of 256; then they go, under the
    // same claim that serializes block writes, each with a block-removed
    // event that has no author.
    public async Task<int> PurgeExpiredBlocksAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        long cutoff = (now - BlockKeptAfterExpiry).UtcTicks;
        await using (
            TContext probe = await _factory.CreateDbContextAsync(
                cancellationToken
            )
        )
        {
            if (!await ExpiredBlocks(probe, cutoff).AnyAsync(cancellationToken))
            {
                return 0;
            }
        }
        return await WriteAsync(
            "",
            async (context, at) =>
            {
                List<NetworkZoneRecord> rows = await ExpiredBlocks(
                        context,
                        cutoff
                    )
                    .OrderBy(row => row.ZoneId)
                    .ToListAsync(cancellationToken);
                foreach (NetworkZoneRecord row in rows)
                {
                    SourceBlock old = ReadBlock(row);
                    context.Remove(row);
                    await SaveBlockAsync(
                        context,
                        null,
                        at,
                        AccessAuditKinds.BlockRemoved,
                        null,
                        old,
                        cancellationToken,
                        "expire"
                    );
                }
                return rows.Count;
            },
            cancellationToken
        );
    }

    public async Task<int> PruneSourcesAsync(
        DateTimeOffset now,
        int batchSize,
        CancellationToken cancellationToken
    )
    {
        if (batchSize is < 1 or > 1000)
        {
            throw new ArgumentOutOfRangeException(nameof(batchSize));
        }
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        if (!SourcesMapped(context))
        {
            return 0;
        }
        Guid[] expired = await context
            .Set<AuthenticationAuditAccessSourceRecord>()
            .Where(row => row.ExpiresUtcTicks <= now.UtcTicks)
            .OrderBy(row => row.ExpiresUtcTicks)
            .Select(row => row.AuditId)
            .Take(batchSize)
            .ToArrayAsync(cancellationToken);
        if (expired.Length == 0)
        {
            return 0;
        }
        return await context
            .Set<AuthenticationAuditAccessSourceRecord>()
            .Where(row => expired.Contains(row.AuditId))
            .ExecuteDeleteAsync(cancellationToken);
    }

    public async Task<ImmutableArray<string>> ListPermanentBlockIdsAsync(
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        return
        [
            .. await context
                .Set<NetworkZoneRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.AuthorityHash == _authority
                    && row.TenantId == ""
                    && row.Kind == AccessRowKinds.Block
                    && row.Permanent
                )
                .OrderBy(row => row.ZoneId)
                .Select(row => row.ZoneId)
                .ToListAsync(cancellationToken),
        ];
    }

    // Tenant rules that name a host zone that is gone or not TenantReferable:
    // the tenant answers 503 until someone fixes it. The first FaultLimit.
    public async Task<
        ImmutableArray<(string TenantId, string RuleId)>
    > ListUnreferableHostReferencesAsync(CancellationToken cancellationToken)
    {
        await using TContext context = await _factory.CreateDbContextAsync(
            cancellationToken
        );
        List<(string, string)> faults = [];
        await foreach (
            var row in context
                .Set<AccessRuleRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.AuthorityHash == _authority
                    && row.Kind == AccessRowKinds.Rule
                    && row.TenantId != ""
                )
                .Select(row => new
                {
                    row.TenantId,
                    row.RuleId,
                    row.RuleJson,
                })
                .AsAsyncEnumerable()
                .WithCancellation(cancellationToken)
        )
        {
            AccessRule? rule;
            try
            {
                rule = AccessPolicyJson.ReadRule(row.RuleJson);
            }
#pragma warning disable CA1031 // A stored rule that cannot be read is another fault; the tenant snapshot reports it.
            catch (Exception)
#pragma warning restore CA1031
            {
                continue;
            }
            if (
                rule.ZoneId is { } reference
                && !reference.StartsWith("t:", StringComparison.Ordinal)
                && !_host.HostZones.Any(zone =>
                    zone.Id == reference && zone.TenantReferable
                )
            )
            {
                faults.Add((row.TenantId, row.RuleId));
                if (faults.Count >= FaultLimit)
                {
                    break;
                }
            }
        }
        return [.. faults];
    }

    // The zones of a tenant from the source, within the one second budget of
    // each call. Null or default is the source's own "unavailable".
    internal async Task<ImmutableArray<TenantNetworkZone>?> ReadSourceAsync(
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        budget.CancelAfter(SourceBudget);
        return await _source!
            .GetZonesAsync(tenantId, budget.Token)
            .AsTask()
            .WaitAsync(SourceBudget, _time, cancellationToken);
    }

    // The audited snapshot hash of a zone source (see the RFC, Zones). Each
    // round rereads the row in a context of its own: after a lost insert
    // PostgreSQL has aborted the failed transaction, so the loser rereads
    // elsewhere. Returns true when this call wrote the change event, false
    // when the hash was already audited, by this node or another.
    internal async Task<bool> RecordSourceSnapshotAsync(
        string tenantId,
        ImmutableArray<TenantNetworkZone> zones,
        string hash,
        CancellationToken cancellationToken
    )
    {
        AccessPolicyValidator.ValidateTenantId(tenantId);
        for (int attempt = 0; attempt < SourceAttempts; attempt++)
        {
            AccessRuleRecord? stored;
            await using (
                TContext read = await _factory.CreateDbContextAsync(
                    cancellationToken
                )
            )
            {
                stored = await read.Set<AccessRuleRecord>()
                    .AsNoTracking()
                    .SingleOrDefaultAsync(
                        row =>
                            row.AuthorityHash == _authority
                            && row.TenantId == tenantId
                            && row.RuleId == AccessRowKinds.SourceHashId,
                        cancellationToken
                    );
            }
            RefuseOther(stored?.TenantId, tenantId);
            if (
                stored is not null
                && AccessPolicyJson.ReadSourceHash(stored.RuleJson) == hash
            )
            {
                return false;
            }
            try
            {
                if (
                    await WriteSourceSnapshotAsync(
                        tenantId,
                        zones,
                        hash,
                        stored,
                        cancellationToken
                    )
                )
                {
                    return true;
                }
            }
            catch (DbUpdateException) when (attempt < SourceAttempts - 1)
            {
                // Another node inserted the first row, or the audit insert
                // lost a race: reread and compare.
            }
        }
        return false;
    }

    // One attempt: inserts the first row, or updates the row this node read
    // while it still has that version, and audits the change in the same
    // transaction. False when the row moved on (another node audited a
    // change first); the insert of a row another node inserted first throws
    // DbUpdateException.
    internal async Task<bool> WriteSourceSnapshotAsync(
        string tenantId,
        ImmutableArray<TenantNetworkZone> zones,
        string hash,
        AccessRuleRecord? stored,
        CancellationToken cancellationToken
    )
    {
        // The allow networks of the whole snapshot, compared with those the
        // row of the previous snapshot keeps: the added space is summed over
        // every zone. Without a previous snapshot (the first one, or a row
        // written without networks) only a wide network counts.
        ImmutableArray<string> allow =
        [
            .. zones
                .Where(zone => !zone.Deny)
                .SelectMany(zone => zone.Zone.Networks),
        ];
        ImmutableArray<string>? before = stored is null
            ? null
            : AccessPolicyJson.ReadSourceNetworks(stored.RuleJson);
        bool widened = before is { } previousNetworks
            ? AccessZoneWidening.Widens(previousNetworks, allow)
            : AccessZoneWidening.UsesWideNetwork([], allow);
        string json = AccessPolicyJson.SourceHash(
            hash,
            AccessZoneWidening.Compact(allow, SourceNetworkCharacters)
        );
        bool written = await _audit.AccessPolicyTransactionAsync(
            async context =>
            {
                DateTimeOffset now = _time.GetUtcNow();
                string? previous = stored is null
                    ? null
                    : AccessPolicyJson.ReadSourceHash(stored.RuleJson);
                if (stored is null)
                {
                    context.Add(
                        new AccessRuleRecord
                        {
                            AuthorityHash = _authority,
                            TenantId = tenantId,
                            RuleId = AccessRowKinds.SourceHashId,
                            Kind = AccessRowKinds.SourceHash,
                            RuleJson = json,
                            Version = 1,
                            UpdatedUtcTicks = now.UtcTicks,
                        }
                    );
                }
                else
                {
                    // The version guard: the row changes only when it is
                    // still the one this node read.
                    long version = stored.Version;
                    int updated = await context
                        .Set<AccessRuleRecord>()
                        .Where(row =>
                            row.AuthorityHash == _authority
                            && row.TenantId == tenantId
                            && row.RuleId == AccessRowKinds.SourceHashId
                            && row.Version == version
                        )
                        .ExecuteUpdateAsync(
                            update =>
                                update
                                    .SetProperty(row => row.RuleJson, json)
                                    .SetProperty(
                                        row => row.Version,
                                        version + 1
                                    )
                                    .SetProperty(
                                        row => row.UpdatedUtcTicks,
                                        now.UtcTicks
                                    ),
                            cancellationToken
                        );
                    if (updated == 0)
                    {
                        return false;
                    }
                }
                Dictionary<string, object?> document = new()
                {
                    ["action"] = "source",
                    ["author"] = "source",
                    ["hash"] = hash,
                    ["previousHash"] = previous,
                    ["tenant"] = tenantId,
                    ["zones"] = AccessPolicyJson.ZoneDocuments(zones),
                };
                await AuditAsync(
                    context,
                    null,
                    now,
                    new AccessPolicyDetails(
                        AccessAuditKinds.ZoneChanged,
                        null,
                        null,
                        null,
                        null,
                        null,
                        tenantId,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null
                    ),
                    document,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return true;
            },
            cancellationToken
        );
        if (written && widened)
        {
            SignalWidened("t:" + tenantId, null);
        }
        return written;
    }

    private async Task<T> WriteAsync<T>(
        string tenantId,
        Func<TContext, DateTimeOffset, Task<T>> body,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await _audit.AccessPolicyTransactionAsync(
                async context =>
                {
                    DateTimeOffset now = _time.GetUtcNow();
                    await ClaimAsync(context, tenantId, now, cancellationToken);
                    return await body(context, now);
                },
                cancellationToken
            );
        }
        finally
        {
            // Also after a failure: a commit whose acknowledgement was lost,
            // or whose caller went away, may have landed.
            if (tenantId.Length > 0)
            {
                TenantWritten?.Invoke(tenantId);
            }
        }
    }

    // A no-op update of the scope's reserved row locks it until the commit,
    // so concurrent writers of one scope run one after the other and each
    // reads what the last one wrote. The row is created by the first writer;
    // the loser of that insert goes round again and updates it.
    private async Task ClaimAsync(
        TContext context,
        string tenantId,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        string id =
            tenantId.Length == 0
                ? AccessRowKinds.BlocksLockId
                : AccessRowKinds.TenantLockId;
        for (int attempt = 0; attempt < ClaimAttempts; attempt++)
        {
            int claimed = await context
                .Set<AccessRuleRecord>()
                .Where(row =>
                    row.AuthorityHash == _authority
                    && row.TenantId == tenantId
                    && row.RuleId == id
                )
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            row => row.Version,
                            row => row.Version + 1
                        ),
                    cancellationToken
                );
            if (claimed == 1)
            {
                RefuseOther(
                    await context
                        .Set<AccessRuleRecord>()
                        .Where(row =>
                            row.AuthorityHash == _authority
                            && row.TenantId == tenantId
                            && row.RuleId == id
                        )
                        .Select(row => row.TenantId)
                        .SingleAsync(cancellationToken),
                    tenantId
                );
                return;
            }
            IDbContextTransaction transaction = context
                .Database
                .CurrentTransaction
                ?? throw new InvalidOperationException(
                    "The access policy claim needs a transaction."
                );
            // A failed INSERT aborts a PostgreSQL transaction unless it runs
            // in a savepoint.
            await transaction.CreateSavepointAsync(
                Savepoint,
                cancellationToken
            );
            var row = new AccessRuleRecord
            {
                AuthorityHash = _authority,
                TenantId = tenantId,
                RuleId = id,
                Kind = AccessRowKinds.Lock,
                RuleJson = "",
                Version = 1,
                UpdatedUtcTicks = now.UtcTicks,
            };
            context.Add(row);
            try
            {
                await context.SaveChangesAsync(cancellationToken);
                return;
            }
            catch (DbUpdateException inserted)
            {
                // When the transaction itself is gone, for example a
                // deadlock victim, the rollback throws; the insert error is
                // rethrown instead, so a retrying execution strategy still
                // sees it.
                try
                {
                    await transaction.RollbackToSavepointAsync(
                        Savepoint,
                        cancellationToken
                    );
                }
                catch (Exception)
                    when (!cancellationToken.IsCancellationRequested)
                {
                    ExceptionDispatchInfo.Throw(inserted);
                }
            }
            finally
            {
                context.Entry(row).State = EntityState.Detached;
            }
        }
        throw new InvalidOperationException(
            "The access policy claim did not settle."
        );
    }

    private async Task SaveBlockAsync(
        TContext context,
        string? author,
        DateTimeOffset now,
        string kind,
        SourceBlock? added,
        SourceBlock? old,
        CancellationToken cancellationToken,
        string? action = null
    )
    {
        string id = (added ?? old)!.Id;
        await AuditAsync(
            context,
            author,
            now,
            new AccessPolicyDetails(
                kind,
                null,
                null,
                null,
                null,
                null,
                null,
                id,
                null,
                null,
                null,
                null,
                null,
                null
            ),
            Change(
                action ?? (added is null ? "delete" : "put"),
                author,
                null,
                added is null ? null : AccessPolicyJson.BlockDocument(added),
                old is null ? null : AccessPolicyJson.BlockDocument(old)
            ),
            cancellationToken
        );
        await context.SaveChangesAsync(cancellationToken);
    }

    private static void Fill(
        NetworkZoneRecord row,
        SourceBlock block,
        DateTimeOffset now
    )
    {
        row.Networks = AccessPolicyJson.Networks(block.Networks);
        row.Reason = block.Reason;
        row.AuthorKey = block.Author;
        row.ExpiresUtcTicks = block.ExpiresAt?.UtcTicks;
        row.Permanent = block.Permanent;
        row.UpdatedUtcTicks = now.UtcTicks;
    }

    private Task<Guid> AuditAsync(
        TContext context,
        string? actorKey,
        DateTimeOffset now,
        AccessPolicyDetails details,
        IReadOnlyDictionary<string, object?> change,
        CancellationToken cancellationToken
    ) =>
        _audit.AddAccessAuditAsync(
            context,
            _authority,
            null,
            now,
            null,
            actorKey,
            null,
            actorKey is not null,
            details,
            change,
            cancellationToken
        );

    private static AccessPolicyDetails RuleDetails(
        string tenantId,
        string ruleId
    ) =>
        new(
            AccessAuditKinds.RuleChanged,
            null,
            null,
            null,
            ruleId,
            null,
            tenantId,
            null,
            null,
            null,
            null,
            null,
            null,
            null
        );

    private static Dictionary<string, object?> Change(
        string action,
        string? author,
        string? tenantId,
        object? added,
        object? old
    ) =>
        new()
        {
            ["action"] = action,
            ["author"] = author,
            ["new"] = added,
            ["old"] = old,
            ["tenant"] = tenantId,
        };

    // The top source partitions of one row, at the precision of the access
    // context. A payload that does not fit the column, or that the protector
    // fails to protect, is dropped rather than failing the row, as an access
    // context row is; a failed protection is counted on
    // tasselli.access.audit.errors (operation sources).
    private string? SourcePayload(Guid auditId, RefusedHour hour)
    {
        Dictionary<string, long> merged = new(StringComparer.Ordinal);
        foreach (RefusedSource source in hour.Sources)
        {
            string partition =
                _ipPrecision == AccessIpPrecision.Truncated
                    ? AccessRefusals.Truncate(source.Partition)
                    : source.Partition;
            merged[partition] =
                merged.GetValueOrDefault(partition) + source.Hits;
        }
        string payload;
        try
        {
            payload = Protect(auditId, merged);
        }
#pragma warning disable CA1031 // The side row is optional; the chained row is written without it.
        catch (Exception)
#pragma warning restore CA1031
        {
            AccessTelemetry.AuditError("sources");
            return null;
        }
        return payload.Length > ProtectedSourcesLimit ? null : payload;
    }

    private string Protect(Guid auditId, Dictionary<string, long> merged) =>
        _protector.Protect(
            "access-source:" + auditId.ToString("N"),
            JsonSerializer.Serialize(
                new
                {
                    sources = merged
                        .OrderByDescending(pair => pair.Value)
                        .ThenBy(pair => pair.Key, StringComparer.Ordinal)
                        .Select(pair => new
                        {
                            partition = pair.Key,
                            hits = pair.Value,
                        }),
                }
            )
        );

    private static bool SourcesMapped(TContext context) =>
        context.Model.FindEntityType(
            typeof(AuthenticationAuditAccessSourceRecord)
        )
            is not null;

    private IQueryable<NetworkZoneRecord> ExpiredBlocks(
        TContext context,
        long cutoff
    ) =>
        context
            .Set<NetworkZoneRecord>()
            .Where(row =>
                row.AuthorityHash == _authority
                && row.TenantId == ""
                && row.Kind == AccessRowKinds.Block
                && row.ExpiresUtcTicks != null
                && row.ExpiresUtcTicks < cutoff
            );

    // tasselli.access.zone.widened (High). The placement is the zone, or the
    // tenant for a source snapshot; no network list goes into the signal.
    private void SignalWidened(
        string placement,
        string? actorKey,
        string detail =
            "A zone change added address space or used AllowWideZones."
    )
    {
        if (_signals is null)
        {
            return;
        }
        try
        {
            _signals.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    SecurityRules.AccessZoneWidened,
                    SecuritySeverity.High,
                    _time.GetUtcNow()
                )
                {
                    PlacementKey = placement,
                    ActorKey = actorKey,
                    Detail = detail,
                }
            );
        }
#pragma warning disable CA1031 // A broken writer never changes the result of a write; the writer counts what it refuses.
        catch (Exception)
#pragma warning restore CA1031
        { }
    }

    private static string? AuthorKey(AccessChangeContext change) =>
        change.Actor is { } actor
            ? AuthenticationRules.SubjectKey(actor)
            : null;

    private void RefuseWithSource()
    {
        if (_source is not null)
        {
            throw new InvalidOperationException(
                "The tenant zones come from the IAccessZoneSource."
            );
        }
    }

    // The zones a rule may name: the stored ones, or with a source the
    // source's own, read while the tenant claim is held. A source that does
    // not answer fails the write as unavailable, never as an invalid rule.
    private async Task<ImmutableArray<TenantNetworkZone>> ZonesForRulesAsync(
        TContext context,
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        if (_source is null)
        {
            return
            [
                .. (
                    await TenantZonesAsync(context, tenantId, cancellationToken)
                ).Select(ReadZone),
            ];
        }
        try
        {
            if (
                await ReadSourceAsync(tenantId, cancellationToken) is
                { IsDefault: false } zones
            )
            {
                return zones;
            }
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            // Falls through to the unavailable answer.
        }
        AccessTelemetry.ZoneStoreError();
        throw new StrongAuthenticationException(
            "Authentication.AccessPolicyUnavailable"
        );
    }

    // Some databases compare ids without letter case or trailing spaces, so a
    // row of a tenant is compared again. One of another tenant fails a read as
    // well as a write: without it a policy would have fewer rules and no error.
    private static void RefuseOther(string? stored, string tenantId)
    {
        if (
            stored is not null
            && !string.Equals(stored, tenantId, StringComparison.Ordinal)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.AccessPolicyUnavailable"
            );
        }
    }

    private async Task<List<NetworkZoneRecord>> TenantZonesAsync(
        TContext context,
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        List<NetworkZoneRecord> rows = await context
            .Set<NetworkZoneRecord>()
            .Where(row =>
                row.AuthorityHash == _authority
                && row.TenantId == tenantId
                && (
                    row.Kind == AccessRowKinds.Zone
                    || row.Kind == AccessRowKinds.Deny
                )
            )
            .OrderBy(row => row.ZoneId)
            .ToListAsync(cancellationToken);
        rows.ForEach(row => RefuseOther(row.TenantId, tenantId));
        return rows;
    }

    private async Task<List<AccessRuleRecord>> TenantRulesAsync(
        TContext context,
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        List<AccessRuleRecord> rows = await context
            .Set<AccessRuleRecord>()
            .Where(row =>
                row.AuthorityHash == _authority
                && row.TenantId == tenantId
                && row.Kind == AccessRowKinds.Rule
            )
            .OrderBy(row => row.RuleId)
            .ToListAsync(cancellationToken);
        rows.ForEach(row => RefuseOther(row.TenantId, tenantId));
        return rows;
    }

    private Task<List<NetworkZoneRecord>> BlocksAsync(
        TContext context,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<NetworkZoneRecord>()
            .Where(row =>
                row.AuthorityHash == _authority
                && row.TenantId == ""
                && row.Kind == AccessRowKinds.Block
            )
            .OrderBy(row => row.ZoneId)
            .ToListAsync(cancellationToken);

    private static TenantNetworkZone ReadZone(NetworkZoneRecord row) =>
        new(
            new NetworkZone(
                row.ZoneId,
                row.DisplayName,
                AccessPolicyJson.ReadNetworks(row.Networks)
            ),
            row.Kind == AccessRowKinds.Deny
        );

    private static AccessRule ReadRule(AccessRuleRecord row) =>
        AccessPolicyJson.ReadRule(row.RuleJson);

    private static SourceBlock ReadBlock(NetworkZoneRecord row) =>
        new(
            row.ZoneId,
            AccessPolicyJson.ReadNetworks(row.Networks),
            row.Reason,
            row.ExpiresUtcTicks is { } ticks
                ? new DateTimeOffset(ticks, TimeSpan.Zero)
                : null
        )
        {
            Permanent = row.Permanent,
            Author = row.AuthorKey,
        };
}
