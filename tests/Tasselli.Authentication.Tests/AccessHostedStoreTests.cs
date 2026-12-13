using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;
using AuditRow = (
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditRecord Event,
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditAccessRecord Detail
);

namespace Tasselli.Integrations.Tests;

// The store side of the access hosted work: the hourly refusal rows and
// their protected side rows, the standing snapshot, the purge of long-expired
// blocks, the zone widening and dangling signals.
public sealed class AccessHostedStoreTests
{
    private const string Tenant = AccessStoreFixture.Tenant;

    private static DateTimeOffset Start => Now;

    [Fact]
    public Task SqliteAnHourlyRowHoldsOnlyTheBlockOrCountryAndItsCounts() =>
        HourAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnHourlyRowHoldsOnlyTheBlockOrCountryAndItsCounts() =>
        HourAsync(postgres: true);

    [Fact]
    public Task SqliteSourcePartitionsAreProtectedBoundedAndExpire() =>
        SourcesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresSourcePartitionsAreProtectedBoundedAndExpire() =>
        SourcesAsync(postgres: true);

    [Fact]
    public async Task TheSideRowsKeepTheShorterOfThirtyDaysAndTheContextRetention()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            context: new AccessContextOptions
            {
                CaptureIpAddress = true,
                Retention = TimeSpan.FromDays(7),
            }
        );

        await store.WriteRefusedHourAsync(
            BlockHour(sources: [new RefusedSource("ip:203.0.113.7", 1)]),
            Start,
            default
        );

        await using AccessStoreContext context = f.CreateDbContext();
        Assert.Equal(
            Start.AddDays(7).UtcTicks,
            (
                await context
                    .Set<AuthenticationAuditAccessSourceRecord>()
                    .SingleAsync()
            ).ExpiresUtcTicks
        );
    }

    [Fact]
    public async Task TruncatedPrecisionKeepsAnIpv4Slash24AndAnIpv6Slash48()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            context: new AccessContextOptions
            {
                CaptureIpAddress = true,
                IpPrecision = AccessIpPrecision.Truncated,
            }
        );

        await store.WriteRefusedHourAsync(
            BlockHour(
                sources:
                [
                    new RefusedSource("ip:203.0.113.7", 4),
                    new RefusedSource("ip:203.0.113.8", 3),
                    new RefusedSource("ip:2001:db8:1:2::/64", 2),
                ]
            ),
            Start,
            default
        );

        await using AccessStoreContext context = f.CreateDbContext();
        AuthenticationAuditAccessSourceRecord row = await context
            .Set<AuthenticationAuditAccessSourceRecord>()
            .SingleAsync();
        using var document = JsonDocument.Parse(
            f.Protector.Unprotect(
                "access-source:" + row.AuditId.ToString("N"),
                row.ProtectedPayload
            )
        );
        Assert.Equal(
            [("ip:203.0.113.0/24", 7L), ("ip:2001:db8:1::/48", 2L)],
            document
                .RootElement.GetProperty("sources")
                .EnumerateArray()
                .Select(source =>
                    (
                        source.GetProperty("partition").GetString()!,
                        source.GetProperty("hits").GetInt64()
                    )
                )
        );
    }

    [Fact]
    public async Task AFailedWriteLeavesNoRowAndTheStoreThatIsDownThrows()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            context: new AccessContextOptions { CaptureIpAddress = true }
        );

        f.FailCommit = true;
        await Assert.ThrowsAnyAsync<Exception>(() =>
            store.WriteRefusedHourAsync(
                BlockHour(sources: [new RefusedSource("ip:203.0.113.7", 1)]),
                Start,
                default
            )
        );
        f.FailCommit = false;
        Assert.Empty(await f.EventsAsync());
        Assert.Equal(
            0,
            await f.CountAsync<AuthenticationAuditAccessSourceRecord>()
        );
        f.Down = true;
        await Assert.ThrowsAnyAsync<Exception>(() =>
            store.WriteRefusedHourAsync(BlockHour(), Start, default)
        );
    }

    [Fact]
    public async Task AProtectorThatFailsLeavesTheRowWithoutItsSideRowAndIsCounted()
    {
        using var metrics = new AccessMetrics();
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            context: new AccessContextOptions { CaptureIpAddress = true },
            protector: new BrokenProtector()
        );

        await store.WriteRefusedHourAsync(
            BlockHour(sources: [new RefusedSource("ip:203.0.113.7", 1)]),
            Start,
            default
        );

        Assert.Equal(
            "scanner",
            Assert.Single(await f.EventsAsync()).Detail.BlockId
        );
        Assert.Equal(
            0,
            await f.CountAsync<AuthenticationAuditAccessSourceRecord>()
        );
        Assert.Contains(
            ("tasselli.access.audit.errors", "operation=sources"),
            metrics.Seen
        );
    }

    [Fact]
    public async Task ARowWrittenTwiceIsStoredOnce()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        RefusedHour hour = BlockHour();

        await store.WriteRefusedHourAsync(hour, Start, default);
        await store.WriteRefusedHourAsync(hour, Start.AddMinutes(1), default);
        await store.WriteRefusedHourAsync(
            hour with
            {
                AuditId = Guid.NewGuid(),
            },
            Start.AddMinutes(2),
            default
        );

        List<AuditRow> events = await f.EventsAsync();
        Assert.Equal(2, events.Count);
        Assert.Equal(hour.AuditId, events[0].Event.Id);
    }

    [Fact]
    public async Task TheStandingSnapshotIsAnAuditedEventWithItsCountAndHash()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();

        await store.WriteStandingSnapshotAsync(
            new StandingSnapshot(2, TimeSpan.FromMilliseconds(12.6), "ab"),
            Start,
            default
        );

        AuditRow row = Assert.Single(
            await f.EventsAsync("Authentication.StandingBlocksSnapshot")
        );
        Assert.Equal("standing-snapshot", row.Detail.Kind);
        Assert.Equal("standing", row.Detail.BlockId);
        Assert.Null(row.Event.ActorKey);
        Assert.Equal(
            """{"action":"snapshot","author":"options","buildTimeMilliseconds":"12","count":"2","hash":"ab"}""",
            row.Detail.Change
        );
    }

    [Fact]
    public Task SqliteBlocksExpiredForMoreThan30DaysArePurgedAndAudited() =>
        PurgeAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresBlocksExpiredForMoreThan30DaysArePurgedAndAudited() =>
        PurgeAsync(postgres: true);

    [Fact]
    public async Task APurgeThatFailsToCommitKeepsTheBlocks()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        await f.AddRowsAsync(f.BlockRow("long-gone", Start.AddDays(-31)));

        f.FailCommit = true;
        await Assert.ThrowsAnyAsync<Exception>(() =>
            store.PurgeExpiredBlocksAsync(Start, default)
        );
        f.FailCommit = false;

        Assert.Equal(
            ["long-gone"],
            (await f.ZoneRowsAsync())
                .Where(r => r.Kind == "block")
                .Select(row => row.ZoneId)
        );
        Assert.Empty(await f.EventsAsync());
    }

    [Fact]
    public async Task PruneRefusesABatchOutsideItsBounds()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            store.PruneSourcesAsync(Start, 0, default)
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            store.PruneSourcesAsync(Start, 1001, default)
        );
        Assert.Equal(0, await store.PruneSourcesAsync(Start, 1, default));
        Assert.Equal(0, await store.PruneSourcesAsync(Start, 1000, default));
    }

    [Fact]
    public async Task APruneBatchTakesTheEarliestExpiryFirst()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            context: new AccessContextOptions { CaptureIpAddress = true }
        );
        RefusedSource[] sources = [new("ip:203.0.113.7", 1)];
        await store.WriteRefusedHourAsync(
            BlockHour("first", sources),
            Start,
            default
        );
        await store.WriteRefusedHourAsync(
            BlockHour("second", sources),
            Start.AddDays(1),
            default
        );

        Assert.Equal(
            1,
            await store.PruneSourcesAsync(Start.AddDays(40), 1, default)
        );

        await using AccessStoreContext context = f.CreateDbContext();
        Assert.Equal(
            Start.AddDays(31).UtcTicks,
            (
                await context
                    .Set<AuthenticationAuditAccessSourceRecord>()
                    .SingleAsync()
            ).ExpiresUtcTicks
        );
    }

    [Fact]
    public async Task TheStoreCapturesAndTruncatesSourcesOnlyAsTheAccessContextDoes()
    {
        await using var f = new AccessStoreFixture(postgres: false);

        EfAccessPolicyStore<AccessStoreContext> none = f.Store();
        Assert.False(none.CapturesSources);
        Assert.False(none.TruncatesSources);
        // An access context that does not capture addresses has nothing to
        // truncate, whatever its precision.
        EfAccessPolicyStore<AccessStoreContext> blind = f.Store(
            context: new AccessContextOptions
            {
                CaptureIpAddress = false,
                IpPrecision = AccessIpPrecision.Truncated,
            }
        );
        Assert.False(blind.CapturesSources);
        Assert.False(blind.TruncatesSources);
        EfAccessPolicyStore<AccessStoreContext> truncated = f.Store(
            context: new AccessContextOptions
            {
                CaptureIpAddress = true,
                IpPrecision = AccessIpPrecision.Truncated,
            }
        );
        Assert.True(truncated.CapturesSources);
        Assert.True(truncated.TruncatesSources);
        EfAccessPolicyStore<AccessStoreContext> full = f.Store(
            context: new AccessContextOptions { CaptureIpAddress = true }
        );
        Assert.True(full.CapturesSources);
        Assert.False(full.TruncatesSources);
    }

    [Fact]
    public async Task AnHourlyRowNeverTakesTheClientOfTheCallingContext()
    {
        await using var f = new AccessStoreFixture(
            postgres: false,
            accessContext: true
        );
        await f.InitializeAsync();
        var observer = new EventObserver();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            observer: observer,
            accessor: new AccessContextAccessor()
        );
        using IDisposable scope = AccessContextAccessor.Begin(
            new AccessContextOptions { CaptureIpAddress = true },
            f.Clock,
            "203.0.113.5",
            "agent"
        );

        await store.WriteRefusedHourAsync(BlockHour(), Start, default);

        AccessContextEvent written = Assert.Single(observer.Events);
        Assert.Equal("Authentication.AccessEvaluated", written.EventCode);
        Assert.Null(written.Client);
        Assert.Equal(
            0,
            await f.CountAsync<AuthenticationAccessContextRecord>()
        );
    }

    [Fact]
    public async Task APayloadOfExactlyTheColumnSizeIsKept()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            context: new AccessContextOptions { CaptureIpAddress = true },
            protector: new SizedProtector(8192)
        );

        await store.WriteRefusedHourAsync(
            BlockHour(sources: [new RefusedSource("ip:203.0.113.7", 1)]),
            Start,
            default
        );

        Assert.Equal(
            1,
            await f.CountAsync<AuthenticationAuditAccessSourceRecord>()
        );
    }

    [Fact]
    public async Task PartitionsWithEqualHitsAreInOrdinalOrder()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            context: new AccessContextOptions { CaptureIpAddress = true }
        );

        await store.WriteRefusedHourAsync(
            BlockHour(
                sources:
                [
                    new RefusedSource("ip:203.0.113.9", 2),
                    new RefusedSource("ip:203.0.113.1", 2),
                    new RefusedSource("ip:203.0.113.5", 3),
                ]
            ),
            Start,
            default
        );

        await using AccessStoreContext context = f.CreateDbContext();
        AuthenticationAuditAccessSourceRecord row = await context
            .Set<AuthenticationAuditAccessSourceRecord>()
            .SingleAsync();
        using var document = JsonDocument.Parse(
            f.Protector.Unprotect(
                "access-source:" + row.AuditId.ToString("N"),
                row.ProtectedPayload
            )
        );
        Assert.Equal(
            ["ip:203.0.113.5", "ip:203.0.113.1", "ip:203.0.113.9"],
            document
                .RootElement.GetProperty("sources")
                .EnumerateArray()
                .Select(source => source.GetProperty("partition").GetString())
        );
    }

    [Fact]
    public async Task APurgeTakesOnlyThisHostsBlocksInIdOrderUnderTheBlocksClaim()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        var observer = new EventObserver();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            observer: observer
        );
        DateTimeOffset gone = Start.AddDays(-40);

        // Nothing to purge takes no claim.
        Assert.Equal(0, await store.PurgeExpiredBlocksAsync(Start, default));
        Assert.Empty(await f.RuleRowsAsync("lock"));

        NetworkZoneRecord foreign = f.BlockRow("foreign", gone);
        foreign.AuthorityHash = AuthenticationRules.Hash("other");
        NetworkZoneRecord tenantBlock = f.BlockRow("tenant-block", gone);
        tenantBlock.TenantId = Tenant;
        NetworkZoneRecord zone = f.BlockRow("zone-row", gone);
        zone.Kind = "zone";
        await f.AddRowsAsync(
            f.BlockRow("c-gone", gone),
            foreign,
            f.BlockRow("a-gone", gone),
            tenantBlock,
            zone,
            f.BlockRow("b-gone", gone)
        );

        Assert.Equal(3, await store.PurgeExpiredBlocksAsync(Start, default));

        Assert.Equal(
            ["foreign", "tenant-block", "zone-row"],
            (await f.ZoneRowsAsync())
                .Select(row => row.ZoneId)
                .Order(StringComparer.Ordinal)
        );
        var blocks = (
            await f.EventsAsync("Authentication.SourceBlockRemoved")
        ).ToDictionary(row => row.Event.Id, row => row.Detail.BlockId);
        Assert.Equal(
            ["a-gone", "b-gone", "c-gone"],
            observer.Events.Select(e => blocks[e.EventId])
        );
        AccessRuleRecord claim = Assert.Single(await f.RuleRowsAsync("lock"));
        Assert.Equal("", claim.TenantId);
        Assert.Equal(":blocks", claim.RuleId);
    }

    [Fact]
    public async Task PermanentBlockIdsAreThisHostsInIdOrder()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        NetworkZoneRecord foreign = f.BlockRow("foreign", null);
        foreign.AuthorityHash = AuthenticationRules.Hash("other");
        NetworkZoneRecord tenantBlock = f.BlockRow("tenant-block", null);
        tenantBlock.TenantId = Tenant;
        NetworkZoneRecord zone = f.BlockRow("zone-row", null);
        zone.Kind = "zone";
        await f.AddRowsAsync(
            f.BlockRow("zeta", null),
            foreign,
            f.BlockRow("timed", Start.AddDays(1)),
            tenantBlock,
            zone,
            f.BlockRow("alpha", null)
        );

        Assert.Equal<string>(
            ["alpha", "zeta"],
            await store.ListPermanentBlockIdsAsync(default)
        );
    }

    [Fact]
    public void AnAllowListThatIsNotAnArrayIsReadAsNone()
    {
        Assert.Null(
            AccessPolicyJson.ReadSourceNetworks("""{"hash":"x","allow":null}""")
        );
        Assert.Equal<string>(
            ["203.0.113.0/24"],
            AccessPolicyJson
                .ReadSourceNetworks(
                    """{"hash":"x","allow":["203.0.113.0/24"]}"""
                )!
                .Value
        );
    }

    [Fact]
    public async Task AZoneThatAddsMoreThanASlash24RaisesTheWideningSignalOnce()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        var signals = new RecordingSignalWriter();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            signals: signals
        );

        // A /24 is the allowance: no signal for it, for a replacement of
        // the same size, for a smaller zone or for a deny zone of any size.
        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.113.0/24"),
            f.ByStaff,
            default
        );
        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.113.0/24"),
            f.ByStaff,
            default
        );
        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.113.0/25"),
            f.ByStaff,
            default
        );
        await store.PutZoneAsync(
            Tenant,
            TenantZone("blocked", "203.0.0.0/16", deny: true),
            f.ByStaff,
            default
        );
        Assert.Empty(signals.Signals);

        // Growing past a /24 does.
        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.112.0/23"),
            f.ByStaff,
            default
        );

        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("tasselli.access.zone.widened", signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
        Assert.Equal("t:tenant-1:office", signal.PlacementKey);
        Assert.Equal(f.StaffKey, signal.ActorKey);
        Assert.Null(signal.SourcePartition);
        Assert.Equal(
            "A zone change added address space or used AllowWideZones.",
            signal.Detail
        );
        // The store's clock stamps the signal.
        Assert.InRange(signal.OccurredAt, Start, Start.AddMinutes(1));

        // A deny zone that becomes an allowing zone adds all of its space.
        await store.PutZoneAsync(
            Tenant,
            TenantZone("blocked", "203.0.0.0/16"),
            f.ByStaff,
            default
        );
        Assert.Equal(2, signals.Signals.Count);
        // Shrinking and deleting never signal.
        await store.PutZoneAsync(
            Tenant,
            TenantZone("blocked", "203.0.0.0/24"),
            f.ByStaff,
            default
        );
        await store.DeleteZoneAsync(Tenant, "blocked", f.ByStaff, default);
        Assert.Equal(2, signals.Signals.Count);
    }

    [Fact]
    public async Task AZoneWriteThatFailsToCommitRaisesNoSignal()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        var signals = new RecordingSignalWriter();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            signals: signals
        );

        f.FailCommit = true;
        await Assert.ThrowsAnyAsync<Exception>(() =>
            store.PutZoneAsync(
                Tenant,
                TenantZone("office", "203.0.0.0/16"),
                f.ByStaff,
                default
            )
        );
        f.FailCommit = false;
        Assert.Empty(signals.Signals);

        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.0.0/16"),
            f.ByStaff,
            default
        );
        Assert.Single(signals.Signals);
    }

    [Fact]
    public async Task AnAllowWideZonesNetworkRaisesTheSignalEvenWithoutMoreSpace()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        var signals = new RecordingSignalWriter();
        AccessPolicySnapshot wide = Snapshot(
            zones: [Zone("hq", "198.51.100.0/24", referable: true)],
            options: new AccessValidationOptions { AllowWideZones = true }
        );
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            host: wide,
            signals: signals
        );

        await store.PutZoneAsync(
            Tenant,
            TenantZone("big", "203.0.0.0/15"),
            f.ByStaff,
            default
        );
        Assert.Single(signals.Signals);
        // The same wide network again is not new.
        await store.PutZoneAsync(
            Tenant,
            TenantZone("big", "203.0.0.0/15"),
            f.ByStaff,
            default
        );
        Assert.Single(signals.Signals);
    }

    [Fact]
    public async Task AWriterThatThrowsNeverFailsAZoneWrite()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            signals: new ThrowingSignals()
        );

        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.0.0/16"),
            f.ByStaff,
            default
        );

        Assert.Single(await f.ZoneRowsAsync());
    }

    [Fact]
    public async Task ASourceSnapshotIsComparedWithTheLastAuditedOne()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        var signals = new RecordingSignalWriter();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            signals: signals
        );
        async Task<bool> Record(params TenantNetworkZone[] zones) =>
            await store.RecordSourceSnapshotAsync(
                Tenant,
                [.. zones],
                AccessPolicyJson.SnapshotHash([.. zones]),
                default
            );

        // The first snapshot has nothing to be wider than.
        Assert.True(await Record(TenantZone("office", "203.0.0.0/16")));
        Assert.Empty(signals.Signals);
        // A change within the allowance, a shrink, a deny zone.
        Assert.True(
            await Record(
                TenantZone("office", "203.0.0.0/16"),
                TenantZone("lab", "203.1.0.0/24")
            )
        );
        Assert.True(
            await Record(
                TenantZone("office", "203.0.0.0/24"),
                TenantZone("lab", "203.1.0.0/24"),
                TenantZone("bad", "203.9.0.0/16", deny: true)
            )
        );
        Assert.Empty(signals.Signals);

        Assert.True(
            await Record(
                TenantZone("office", "203.0.0.0/22"),
                TenantZone("lab", "203.1.0.0/24"),
                TenantZone("bad", "203.9.0.0/16", deny: true)
            )
        );

        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("tasselli.access.zone.widened", signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
        Assert.Equal("t:tenant-1", signal.PlacementKey);
        Assert.Null(signal.ActorKey);
        // The same snapshot again changes and signals nothing.
        Assert.False(
            await Record(
                TenantZone("office", "203.0.0.0/22"),
                TenantZone("lab", "203.1.0.0/24"),
                TenantZone("bad", "203.9.0.0/16", deny: true)
            )
        );
        Assert.Single(signals.Signals);
    }

    [Fact]
    public async Task AFirstSourceSnapshotWithAWideNetworkRaisesTheSignal()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        var signals = new RecordingSignalWriter();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            signals: signals
        );
        ImmutableArray<TenantNetworkZone> zones =
        [
            TenantZone("office", "203.0.113.0/24"),
            TenantZone("campus", "10.0.0.0/15"),
        ];

        Assert.True(
            await store.RecordSourceSnapshotAsync(
                Tenant,
                zones,
                AccessPolicyJson.SnapshotHash(zones),
                default
            )
        );

        Assert.Equal("t:tenant-1", Assert.Single(signals.Signals).PlacementKey);
    }

    [Fact]
    public async Task SpaceAddedAcrossSeveralZonesIsSummed()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        var signals = new RecordingSignalWriter();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            signals: signals
        );
        async Task Record(params TenantNetworkZone[] zones) =>
            await store.RecordSourceSnapshotAsync(
                Tenant,
                [.. zones],
                AccessPolicyJson.SnapshotHash([.. zones]),
                default
            );

        await Record(TenantZone("office", "203.0.113.0/24"));
        // Each new zone adds one /24, the snapshot adds two.
        await Record(
            TenantZone("office", "203.0.113.0/24"),
            TenantZone("a", "198.51.100.0/24"),
            TenantZone("b", "198.51.101.0/24")
        );

        Assert.Single(signals.Signals);
    }

    [Fact]
    public async Task ASourceSnapshotIsComparedWithThePreviousOneWithoutTheAuditRows()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        var signals = new RecordingSignalWriter();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            signals: signals
        );
        async Task Record(params TenantNetworkZone[] zones) =>
            await store.RecordSourceSnapshotAsync(
                Tenant,
                [.. zones],
                AccessPolicyJson.SnapshotHash([.. zones]),
                default
            );
        await Record(TenantZone("office", "203.0.113.0/24"));
        // Audit retention removed the event of the previous snapshot.
        await using (AccessStoreContext context = f.CreateDbContext())
        {
            await context
                .Set<AuthenticationAuditAccessRecord>()
                .ExecuteDeleteAsync();
        }

        await Record(TenantZone("office", "203.0.112.0/22"));

        Assert.Single(signals.Signals);
        // A row written without networks has no previous snapshot to
        // measure: only a wide network counts.
        await using (AccessStoreContext context = f.CreateDbContext())
        {
            await context
                .Set<AccessRuleRecord>()
                .Where(row => row.RuleId == ":source-hash")
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.RuleJson,
                        "{\"hash\":\"" + new string('0', 64) + "\"}"
                    )
                );
        }
        await Record(TenantZone("office", "203.0.96.0/20"));
        Assert.Single(signals.Signals);
        await Record(TenantZone("office", "203.0.0.0/15"));
        Assert.Equal(2, signals.Signals.Count);
    }

    [Fact]
    public async Task ADanglingReferenceRaisesTheSignalOncePerTenantAndHour()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        var signals = new RecordingSignalWriter();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        var snapshots = new EfAccessTenantSnapshots<AccessStoreContext>(
            store,
            f.Host,
            null,
            f.Clock,
            null,
            signals
        );
        await f.AddRowsAsync(
            f.RuleRow(
                "ghost",
                AccessPolicyJson.Rule(
                    Rule(
                        "ghost",
                        AccessOutcome.Deny,
                        AccessPoint.TenantEntry,
                        ZoneCondition.InsideZone,
                        "t:tenant-1:ghost"
                    )
                )
            )
        );

        Assert.Null(await snapshots.GetAsync(Tenant, default));
        f.Clock.Now = Start.AddSeconds(31);
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        f.Clock.Now = Start.AddSeconds(62);
        Assert.Null(await snapshots.GetAsync(Tenant, default));

        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("tasselli.access.zone.dangling", signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
        Assert.Equal("t:tenant-1", signal.PlacementKey);
        Assert.Null(signal.SourcePartition);
        // The next hour, the tenant is still broken: one more signal.
        f.Clock.Now = Start.AddHours(1).AddSeconds(5);
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        Assert.Equal(2, signals.Signals.Count);
    }

    [Fact]
    public async Task AFailureThatIsNotADanglingReferenceRaisesNoDanglingSignal()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        var signals = new RecordingSignalWriter();
        var snapshots = new EfAccessTenantSnapshots<AccessStoreContext>(
            f.Store(),
            f.Host,
            null,
            f.Clock,
            null,
            signals
        );
        // A rule that is invalid for another reason: a Login rule in a
        // tenant.
        await f.AddRowsAsync(
            f.RuleRow(
                "login",
                AccessPolicyJson.Rule(
                    Rule("login", AccessOutcome.Deny, AccessPoint.Login)
                )
            )
        );

        Assert.Null(await snapshots.GetAsync(Tenant, default));
        f.Down = true;
        f.Clock.Now = Start.AddSeconds(31);
        Assert.Null(await snapshots.GetAsync(Tenant, default));

        Assert.Empty(signals.Signals);
    }

    [Fact]
    public async Task ARuleOnAHostZoneThatTenantsCannotReferenceIsListedAtStart()
    {
        await using var f = new AccessStoreFixture(postgres: false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        AccessRuleRecord Row(string id, string zone) =>
            f.RuleRow(
                id,
                AccessPolicyJson.Rule(
                    Rule(
                        id,
                        AccessOutcome.Deny,
                        AccessPoint.TenantEntry,
                        ZoneCondition.InsideZone,
                        zone
                    )
                )
            );
        await f.AddRowsAsync(
            Row("fine", "hq"),
            Row("secret-zone", "secret"),
            Row("missing-zone", "gone"),
            Row("own", "t:tenant-1:office"),
            f.RuleRow("broken", "{not json")
        );

        ImmutableArray<(string TenantId, string RuleId)> faults =
            await store.ListUnreferableHostReferencesAsync(default);

        Assert.Equal(
            [(Tenant, "missing-zone"), (Tenant, "secret-zone")],
            faults.OrderBy(fault => fault.RuleId, StringComparer.Ordinal)
        );
    }

    private static RefusedHour BlockHour(
        string id = "scanner",
        RefusedSource[]? sources = null
    ) => new(id, null, Start.AddHours(-1), Start, 12, 3, [.. sources ?? []]);

    private static async Task HourAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();

        await store.WriteRefusedHourAsync(
            BlockHour(sources: [new RefusedSource("ip:203.0.113.7", 9)]),
            Start,
            default
        );
        await store.WriteRefusedHourAsync(
            new RefusedHour(null, "IT", Start.AddHours(-1), Start, 4, 0, []),
            Start.AddSeconds(1),
            default
        );

        List<AuditRow> events = await f.EventsAsync(
            "Authentication.AccessEvaluated"
        );
        Assert.Equal(2, events.Count);
        AuditRow block = events[0];
        Assert.Equal(f.Authority, block.Event.AuthorityHash);
        Assert.Null(block.Event.AccountKey);
        Assert.Null(block.Event.ActorKey);
        Assert.Equal(Start.UtcTicks, block.Event.OccurredUtcTicks);
        Assert.Equal("refused-hour", block.Detail.Kind);
        Assert.Equal("scanner", block.Detail.BlockId);
        Assert.Null(block.Detail.Country);
        Assert.Null(block.Detail.Point);
        Assert.Null(block.Detail.Outcome);
        Assert.Null(block.Detail.Reason);
        Assert.Null(block.Detail.RuleId);
        Assert.Null(block.Detail.ZoneId);
        Assert.Null(block.Detail.TenantId);
        Assert.Null(block.Detail.Change);
        Assert.Equal(
            Start.AddHours(-1).UtcTicks,
            block.Detail.HourStartUtcTicks
        );
        Assert.Equal(Start.UtcTicks, block.Detail.HourEndUtcTicks);
        Assert.Equal(12, block.Detail.HitCount);
        Assert.Equal(3, block.Detail.OverflowCount);
        Assert.Equal("IT", events[1].Detail.Country);
        Assert.Null(events[1].Detail.BlockId);
        // Client data never enters the row, and capture is off.
        Assert.Equal(
            0,
            await f.CountAsync<AuthenticationAuditAccessSourceRecord>()
        );
    }

    private static async Task SourcesAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            context: new AccessContextOptions { CaptureIpAddress = true }
        );
        Assert.True(store.CapturesSources);

        await store.WriteRefusedHourAsync(
            BlockHour(
                sources:
                [
                    new RefusedSource("ip:203.0.113.7", 9),
                    new RefusedSource("ip:203.0.113.8", 2),
                ]
            ),
            Start,
            default
        );
        // Larger than its column: the event is written without side row.
        await store.WriteRefusedHourAsync(
            BlockHour(
                "huge",
                [
                    .. Enumerable
                        .Range(0, 10)
                        .Select(n => new RefusedSource(
                            "ip:" + new string((char)('a' + n), 1500),
                            1
                        )),
                ]
            ),
            Start.AddSeconds(1),
            default
        );
        // No partitions, no side row.
        await store.WriteRefusedHourAsync(
            BlockHour("quiet"),
            Start.AddSeconds(2),
            default
        );

        List<AuditRow> events = await f.EventsAsync();
        Assert.Equal(3, events.Count);
        await using (AccessStoreContext context = f.CreateDbContext())
        {
            List<AuthenticationAuditAccessSourceRecord> rows = await context
                .Set<AuthenticationAuditAccessSourceRecord>()
                .AsNoTracking()
                .ToListAsync();
            AuthenticationAuditAccessSourceRecord row = Assert.Single(rows);
            Assert.Equal(events[0].Event.Id, row.AuditId);
            Assert.True(row.ProtectedPayload.Length <= 8192);
            Assert.DoesNotContain("203.0.113", row.ProtectedPayload);
            // Shorter than the access context retention: 30 days.
            Assert.Equal(Start.AddDays(30).UtcTicks, row.ExpiresUtcTicks);
            string json = f.Protector.Unprotect(
                "access-source:" + row.AuditId.ToString("N"),
                row.ProtectedPayload
            );
            using var document = JsonDocument.Parse(json);
            JsonElement[] sources =
            [
                .. document.RootElement.GetProperty("sources").EnumerateArray(),
            ];
            Assert.Equal(2, sources.Length);
            Assert.Equal(
                "ip:203.0.113.7",
                sources[0].GetProperty("partition").GetString()
            );
            Assert.Equal(9, sources[0].GetProperty("hits").GetInt64());
            // A payload is bound to its row.
            Assert.ThrowsAny<Exception>(() =>
                f.Protector.Unprotect(
                    "access-source:other",
                    row.ProtectedPayload
                )
            );
        }

        Assert.Equal(
            0,
            await store.PruneSourcesAsync(Start.AddDays(29), 500, default)
        );
        Assert.Equal(
            1,
            await store.PruneSourcesAsync(Start.AddDays(30), 500, default)
        );
        Assert.Equal(
            0,
            await f.CountAsync<AuthenticationAuditAccessSourceRecord>()
        );
        Assert.Equal(3, (await f.EventsAsync()).Count);
    }

    private static async Task PurgeAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        await f.AddRowsAsync(
            f.BlockRow("long-gone", Start.AddDays(-31)),
            f.BlockRow("also-gone", Start.AddDays(-45)),
            f.BlockRow("recent", Start.AddDays(-29)),
            f.BlockRow("boundary", Start.AddDays(-30)),
            f.BlockRow("future", Start.AddDays(2)),
            f.BlockRow("forever", null)
        );

        Assert.Equal(2, await store.PurgeExpiredBlocksAsync(Start, default));

        Assert.Equal(
            ["boundary", "forever", "future", "recent"],
            (await f.ZoneRowsAsync()).Select(row => row.ZoneId)
        );
        List<AuditRow> removed = await f.EventsAsync(
            "Authentication.SourceBlockRemoved"
        );
        Assert.Equal(
            ["also-gone", "long-gone"],
            removed
                .Select(row => row.Detail.BlockId!)
                .Order(StringComparer.Ordinal)
        );
        Assert.All(removed, row =>
        {
            Assert.Equal("block-removed", row.Detail.Kind);
            Assert.Null(row.Event.ActorKey);
            Assert.Contains("\"action\":\"expire\"", row.Detail.Change);
            Assert.Contains("\"author\":null", row.Detail.Change);
        });
        // Nothing left to purge: no claim, no event.
        Assert.Equal(0, await store.PurgeExpiredBlocksAsync(Start, default));
        Assert.Equal(2, (await f.EventsAsync()).Count);
        // The cap counts what is stored, so the purge gives room back.
        Assert.Equal(
            "forever",
            Assert.Single(await store.ListPermanentBlockIdsAsync(default))
        );
    }

    private sealed class BrokenProtector : IAuthenticationStateProtector
    {
        public string Protect(string purpose, string plaintext) =>
            throw new InvalidOperationException("The key ring is gone.");

        public string Unprotect(string purpose, string protectedValue) =>
            throw new InvalidOperationException("The key ring is gone.");
    }

    // Every payload exactly as long as asked.
    private sealed class SizedProtector(int length)
        : IAuthenticationStateProtector
    {
        public string Protect(string purpose, string plaintext) =>
            new('p', length);

        public string Unprotect(string purpose, string protectedValue) =>
            throw new NotSupportedException();
    }

    private sealed class EventObserver : IAccessContextObserver
    {
        public List<AccessContextEvent> Events { get; } = [];

        public Task OnAccessAsync(
            AccessContextEvent accessEvent,
            CancellationToken cancellationToken
        )
        {
            lock (Events)
            {
                Events.Add(accessEvent);
            }
            return Task.CompletedTask;
        }
    }

    private sealed class ThrowingSignals : ISecuritySignalWriter
    {
        public bool TryWrite(SecuritySignal signal) =>
            throw new InvalidOperationException("The writer is broken.");
    }
}
