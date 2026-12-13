using System.Collections.Immutable;
using System.Runtime.ExceptionServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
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
internal sealed class EfAccessPolicyStore<TContext> : IAccessPolicyStore
    where TContext : DbContext
{
    internal static readonly TimeSpan SourceBudget = TimeSpan.FromSeconds(1);

    private const string Savepoint = "access_claim";
    private const int ClaimAttempts = 3;
    private const int SourceAttempts = 4;

    private readonly IDbContextFactory<TContext> _factory;
    private readonly AccessPolicySnapshot _host;
    private readonly string _authority;
    private readonly TimeProvider _time;
    private readonly bool _hasResolver;
    private readonly IAccessZoneSource? _source;
    private readonly EfStrongAuthenticationStore<TContext> _audit;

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
        IOptions<AccessChainOptions>? accessChainOptions = null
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
        List<AccessRuleRecord> rows = await context
            .Set<AccessRuleRecord>()
            .AsNoTracking()
            .Where(row =>
                row.AuthorityHash == _authority
                && row.TenantId == tenantId
                && (
                    row.Kind == AccessRowKinds.Rule
                    || row.Kind == AccessRowKinds.Countries
                )
            )
            .OrderBy(row => row.RuleId)
            .ToListAsync(cancellationToken);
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
                : AccessPolicyJson.ReadCountries(countries.RuleJson)
        );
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
        await WriteAsync(
            tenantId,
            async (context, now) =>
            {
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
    internal Task<bool> WriteSourceSnapshotAsync(
        string tenantId,
        ImmutableArray<TenantNetworkZone> zones,
        string hash,
        AccessRuleRecord? stored,
        CancellationToken cancellationToken
    ) =>
        _audit.AccessPolicyTransactionAsync(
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
                            RuleJson = AccessPolicyJson.SourceHash(hash),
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
                                    .SetProperty(
                                        row => row.RuleJson,
                                        AccessPolicyJson.SourceHash(hash)
                                    )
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

    private Task<T> WriteAsync<T>(
        string tenantId,
        Func<TContext, DateTimeOffset, Task<T>> body,
        CancellationToken cancellationToken
    ) =>
        _audit.AccessPolicyTransactionAsync(
            async context =>
            {
                DateTimeOffset now = _time.GetUtcNow();
                await ClaimAsync(context, tenantId, now, cancellationToken);
                return await body(context, now);
            },
            cancellationToken
        );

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
        CancellationToken cancellationToken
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
                added is null ? "delete" : "put",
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

    private Task<List<NetworkZoneRecord>> TenantZonesAsync(
        TContext context,
        string tenantId,
        CancellationToken cancellationToken
    ) =>
        context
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

    private Task<List<AccessRuleRecord>> TenantRulesAsync(
        TContext context,
        string tenantId,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<AccessRuleRecord>()
            .Where(row =>
                row.AuthorityHash == _authority
                && row.TenantId == tenantId
                && row.Kind == AccessRowKinds.Rule
            )
            .OrderBy(row => row.RuleId)
            .ToListAsync(cancellationToken);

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
