using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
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

// The EF access policy store: zones, rules, country lists and runtime
// blocks, each write validated against the whole stored set and audited in
// its own transaction.
public sealed class AccessPolicyStoreTests
{
    private const string Tenant = AccessStoreFixture.Tenant;

    private static readonly string[] Cleared = ["DE", "FR"];

    private static DateTimeOffset Start => AccessPolicyTestSupport.Now;

    [Fact]
    public Task SqliteZonesAreWrittenReplacedAndAudited() =>
        ZonesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresZonesAreWrittenReplacedAndAudited() =>
        ZonesAsync(postgres: true);

    [Fact]
    public Task SqliteARuleThatNamesAZoneBlocksItsDeletion() =>
        DeletionAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARuleThatNamesAZoneBlocksItsDeletion() =>
        DeletionAsync(postgres: true);

    [Fact]
    public Task SqliteRulesAreValidatedAgainstTheStoredSet() =>
        RulesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresRulesAreValidatedAgainstTheStoredSet() =>
        RulesAsync(postgres: true);

    [Fact]
    public Task SqliteTheSeventeenthZoneIsRefused() =>
        ZoneLimitAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheSeventeenthZoneIsRefused() =>
        ZoneLimitAsync(postgres: true);

    [Fact]
    public Task SqliteCountryListsNeedAResolverAndAreNotRules() =>
        CountriesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresCountryListsNeedAResolverAndAreNotRules() =>
        CountriesAsync(postgres: true);

    [Fact]
    public Task SqliteBlocksAreWrittenListedAndRemoved() =>
        BlocksAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresBlocksAreWrittenListedAndRemoved() =>
        BlocksAsync(postgres: true);

    [Fact]
    public Task SqliteTheBlockCapCountsOnlyBlocksInForce() =>
        BlockCapAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheBlockCapCountsOnlyBlocksInForce() =>
        BlockCapAsync(postgres: true);

    [Fact]
    public Task SqliteConcurrentZoneWritesRespectTheLimit() =>
        ConcurrentZonesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentZoneWritesRespectTheLimit() =>
        ConcurrentZonesAsync(postgres: true);

    [Fact]
    public Task SqliteConcurrentBlockWritesRespectTheCap() =>
        ConcurrentBlocksAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentBlockWritesRespectTheCap() =>
        ConcurrentBlocksAsync(postgres: true);

    [Fact]
    public Task SqliteConcurrentWritesOfOneZoneAreAuditedInOrder() =>
        ConcurrentSameZoneAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentWritesOfOneZoneAreAuditedInOrder() =>
        ConcurrentSameZoneAsync(postgres: true);

    [Fact]
    public Task SqliteAChangeAndItsAuditCommitTogether() =>
        AtomicAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAChangeAndItsAuditCommitTogether() =>
        AtomicAsync(postgres: true);

    [Fact]
    public Task SqliteEveryChangeEventIsNumberFree() =>
        EventsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresEveryChangeEventIsNumberFree() =>
        EventsAsync(postgres: true);

    [Fact]
    public Task SqliteTheChainRowsFollowTheChange() =>
        ChainAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheChainRowsFollowTheChange() =>
        ChainAsync(postgres: true);

    [Fact]
    public Task SqliteTheFirstSightOfASourceTenantIsAuditedOnce() =>
        SourceFirstSightAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheFirstSightOfASourceTenantIsAuditedOnce() =>
        SourceFirstSightAsync(postgres: true);

    [Fact]
    public Task SqliteASourceChangeIsAuditedOnceUnderTheVersionGuard() =>
        SourceChangeAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresASourceChangeIsAuditedOnceUnderTheVersionGuard() =>
        SourceChangeAsync(postgres: true);

    [Fact]
    public Task SqliteASourceSuppliesTheZonesARuleMayName() =>
        SourceRulesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresASourceSuppliesTheZonesARuleMayName() =>
        SourceRulesAsync(postgres: true);

    [Fact]
    public async Task ATenantIdThatIsNotValidIsRefusedBeforeAnyRead()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        int before = f.Creates;

        await Code(
            "Authentication.InvalidAccessRule",
            store.GetTenantPolicyAsync("", default)
        );
        await Code(
            "Authentication.InvalidAccessRule",
            store.PutZoneAsync(
                new string('t', 129),
                TenantZone("office", "203.0.113.0/24"),
                f.ByStaff,
                default
            )
        );
        await Code(
            "Authentication.InvalidAccessRule",
            store.PutZoneAsync(
                "tenant-1\nforged entry",
                TenantZone("office", "203.0.113.0/24"),
                f.ByStaff,
                default
            )
        );
        Assert.Equal(before, f.Creates);
    }

    [Fact]
    public async Task AWriteThatIsNotValidIsRefusedBeforeAnyRead()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        int before = f.Creates;

        await Code(
            "Authentication.InvalidAccessRule",
            store.DeleteZoneAsync("", "office", f.ByStaff, default)
        );
        await Code(
            "Authentication.InvalidAccessRule",
            store.PutRuleAsync(
                "",
                Rule("fresh", AccessOutcome.Deny, AccessPoint.StepUp),
                f.ByStaff,
                default
            )
        );
        await Code(
            "Authentication.InvalidAccessRule",
            store.PutRuleAsync(Tenant, null!, f.ByStaff, default)
        );
        await Code(
            "Authentication.InvalidAccessRule",
            store.DeleteRuleAsync("", "fresh", f.ByStaff, default)
        );
        await Code(
            "Authentication.InvalidAccessRule",
            store.PutCountriesAsync("", Countries(), f.ByStaff, default)
        );
        await Code(
            "Authentication.InvalidAccessRule",
            store.RecordSourceSnapshotAsync(
                "",
                [],
                "a".PadRight(64, 'a'),
                default
            )
        );
        await Code(
            "Authentication.InvalidNetworkZone",
            store.PutZoneAsync(
                Tenant,
                TenantZone("office", "0.0.0.0/0"),
                f.ByStaff,
                default
            )
        );
        // A block that has expired already is refused at its write, though
        // the stored list may hold one.
        await Code(
            "Authentication.InvalidNetworkZone",
            store.PutBlockAsync(
                new SourceBlock("late", ["203.0.113.9"], "late", Start),
                f.ByStaff,
                default
            )
        );
        Assert.False(
            await store.DeleteRuleAsync(Tenant, "Not An Id", f.ByStaff, default)
        );
        Assert.Equal(before, f.Creates);
    }

    [Fact]
    public async Task AZoneWriteThatLeavesADanglingRuleIsRefused()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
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

        await Code(
            "Authentication.InvalidAccessRule",
            store.PutZoneAsync(
                Tenant,
                TenantZone("office", "203.0.113.0/24"),
                f.ByStaff,
                default
            )
        );
        Assert.Empty(await f.ZoneRowsAsync());
        // The zone the rule names repairs the set.
        await store.PutZoneAsync(
            Tenant,
            TenantZone("ghost", "203.0.113.0/24"),
            f.ByStaff,
            default
        );
        Assert.Single(await f.ZoneRowsAsync());
    }

    [Fact]
    public async Task AStoreWithASourceNamesItWhenItRefusesAZoneWrite()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            source: new FakeZoneSource(() =>
                new ValueTask<ImmutableArray<TenantNetworkZone>?>(
                    ImmutableArray<TenantNetworkZone>.Empty
                )
            )
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                store.PutZoneAsync(
                    Tenant,
                    TenantZone("office", "203.0.113.0/24"),
                    f.ByStaff,
                    default
                )
            );
        Assert.Equal(
            "The tenant zones come from the IAccessZoneSource.",
            error.Message
        );
    }

    [Fact]
    public async Task ThePolicyIsReadInIdOrder()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        foreach (string id in new[] { "b-zone", "c-zone", "a-zone" })
        {
            await store.PutZoneAsync(
                Tenant,
                TenantZone(id, "203.0.113.0/24"),
                f.ByStaff,
                default
            );
            await store.PutRuleAsync(
                Tenant,
                Rule(id + "-rule", AccessOutcome.Deny, AccessPoint.StepUp),
                f.ByStaff,
                default
            );
        }

        AccessTenantPolicy policy = await store.GetTenantPolicyAsync(
            Tenant,
            default
        );
        Assert.Equal(
            ["a-zone", "b-zone", "c-zone"],
            policy.Zones.Select(zone => zone.Zone.Id)
        );
        Assert.Equal(
            ["a-zone-rule", "b-zone-rule", "c-zone-rule"],
            policy.Rules.Select(rule => rule.Id)
        );
    }

    [Fact]
    public async Task EveryChangeEventNamesItsActionAndItsValues()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();

        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.113.0/24"),
            f.ByStaff,
            default
        );
        JsonElement zone = Change(Assert.Single(await f.EventsAsync()).Detail);
        Assert.Equal(Tenant, zone.GetProperty("tenant").GetString());
        Assert.Equal(
            ["203.0.113.0/24"],
            Strings(zone.GetProperty("new").GetProperty("networks"))
        );

        // A rule written, then replaced.
        await store.PutRuleAsync(
            Tenant,
            Rule("fresh", AccessOutcome.Deny, AccessPoint.StepUp),
            f.ByStaff,
            default
        );
        await store.PutRuleAsync(
            Tenant,
            Rule("fresh", AccessOutcome.RequireMultiFactor, AccessPoint.StepUp),
            f.ByStaff,
            default
        );
        JsonElement rule = Change(
            (await f.EventsAsync("Authentication.AccessRuleChanged"))[1].Detail
        );
        Assert.Equal("put", rule.GetProperty("action").GetString());
        Assert.Equal(Tenant, rule.GetProperty("tenant").GetString());
        Assert.Equal(
            "Deny",
            rule.GetProperty("old").GetProperty("outcome").GetString()
        );
        Assert.Equal(
            "RequireMultiFactor",
            rule.GetProperty("new").GetProperty("outcome").GetString()
        );
        Assert.True(
            await store.DeleteRuleAsync(Tenant, "fresh", f.ByStaff, default)
        );
        JsonElement deleted = Change(
            (await f.EventsAsync("Authentication.AccessRuleChanged"))[2].Detail
        );
        Assert.Equal("delete", deleted.GetProperty("action").GetString());
        Assert.Equal(JsonValueKind.Null, deleted.GetProperty("new").ValueKind);

        // Country lists written, then replaced: one row whose version moves.
        await store.PutCountriesAsync(
            Tenant,
            Countries(["DE"]),
            f.ByStaff,
            default
        );
        await store.PutCountriesAsync(
            Tenant,
            Countries(["FR"]),
            f.ByStaff,
            default
        );
        Assert.Equal(
            2,
            Assert.Single(await f.RuleRowsAsync("countries")).Version
        );
        JsonElement countries = Change(
            (await f.EventsAsync("Authentication.AccessRuleChanged"))
                .Last()
                .Detail
        );
        Assert.Equal("put", countries.GetProperty("action").GetString());
        Assert.Equal(
            ["FR"],
            Strings(countries.GetProperty("new").GetProperty("denyCountries"))
        );
        Assert.Equal(
            ["DE"],
            Strings(countries.GetProperty("old").GetProperty("denyCountries"))
        );

        // A block added, then removed.
        await store.PutBlockAsync(
            new SourceBlock(
                "scanner",
                ["203.0.113.7"],
                "port scan",
                Start.AddDays(1)
            ),
            f.ByStaff,
            default
        );
        Assert.True(
            await store.DeleteBlockAsync("scanner", f.ByStaff, default)
        );
        JsonElement added = Change(
            Assert
                .Single(await f.EventsAsync("Authentication.SourceBlockAdded"))
                .Detail
        );
        Assert.Equal("put", added.GetProperty("action").GetString());
        Assert.Equal(JsonValueKind.Null, added.GetProperty("old").ValueKind);
        JsonElement block = added.GetProperty("new");
        Assert.Equal("scanner", block.GetProperty("id").GetString());
        Assert.Equal(["203.0.113.7"], Strings(block.GetProperty("networks")));
        Assert.False(block.GetProperty("permanent").GetBoolean());
        Assert.Equal(
            "2026-12-13T10:00:00.0000000Z",
            block.GetProperty("expiresAt").GetString()
        );
        JsonElement removed = Change(
            Assert
                .Single(
                    await f.EventsAsync("Authentication.SourceBlockRemoved")
                )
                .Detail
        );
        Assert.Equal("delete", removed.GetProperty("action").GetString());
        Assert.Equal(JsonValueKind.Null, removed.GetProperty("new").ValueKind);
        Assert.Equal(
            "scanner",
            removed.GetProperty("old").GetProperty("id").GetString()
        );

        // A source snapshot.
        await store.RecordSourceSnapshotAsync(
            "tenant-2",
            [TenantZone("remote", "203.0.113.0/24")],
            "a".PadRight(64, 'a'),
            default
        );
        JsonElement source = Change(
            (await f.EventsAsync("Authentication.NetworkZoneChanged"))
                .Last()
                .Detail
        );
        Assert.Equal("source", source.GetProperty("action").GetString());
        Assert.Equal("tenant-2", source.GetProperty("tenant").GetString());
    }

    // The client data of a change belongs to the actor who made it; a change
    // without an actor has none.
    [Fact]
    public async Task OnlyAChangeWithAnActorKeepsTheClientData()
    {
        await using var f = new AccessStoreFixture(false, accessContext: true);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            accessor: new FixedAccessContext(
                new SessionLoginInformation("agent", "203.0.113.5")
            )
        );

        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.113.0/24"),
            f.ByStaff,
            default
        );
        await store.PutBlockAsync(
            new SourceBlock("forever", ["203.0.113.8"], "x", null)
            {
                Permanent = true,
            },
            new AccessChangeContext(null),
            default
        );

        Assert.Equal(2, (await f.EventsAsync()).Count);
        await using AccessStoreContext context = f.CreateDbContext();
        AuthenticationAccessContextRecord row = Assert.Single(
            await context
                .Set<AuthenticationAccessContextRecord>()
                .AsNoTracking()
                .ToListAsync()
        );
        Assert.Equal(f.StaffKey, row.AccountKey);
    }

    // An evaluated event checks its authority, keeps the client data of the
    // request and reaches the observers after its commit.
    [Fact]
    public async Task AnEvaluatedEventChecksItsAuthorityKeepsTheClientAndIsObserved()
    {
        await using var f = new AccessStoreFixture(false, accessContext: true);
        await f.InitializeAsync();
        var observer = new RecordingObserver();
        var audit = new EfStrongAuthenticationStore<AccessStoreContext>(
            f,
            f.Protector,
            new FixedAccessContext(
                new SessionLoginInformation("agent", "203.0.113.5")
            ),
            null,
            [observer],
            f.Clock
        );
        var evaluation = new AccessEvaluation(
            "Login",
            "Deny",
            "OutsideZone",
            "office-only",
            "unknown",
            null,
            null
        );

        await Code(
            "Authentication.InvalidInput",
            audit.RecordAccessEvaluatedAsync(
                "",
                Staff,
                evaluation,
                Start,
                default
            )
        );
        Assert.Empty(await f.EventsAsync());

        await audit.RecordAccessEvaluatedAsync(
            "authority",
            Staff,
            evaluation,
            Start,
            default
        );

        Assert.Single(await f.EventsAsync("Authentication.AccessEvaluated"));
        Assert.Equal(
            1,
            await f.CountAsync<AuthenticationAccessContextRecord>()
        );
        Assert.Equal(["Authentication.AccessEvaluated"], observer.Codes);
    }

    private static async Task ZonesAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();

        Assert.Empty((await store.GetTenantPolicyAsync(Tenant, default)).Zones);
        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.113.0/24"),
            f.ByStaff,
            default
        );
        AccessTenantPolicy policy = await store.GetTenantPolicyAsync(
            Tenant,
            default
        );
        TenantNetworkZone zone = Assert.Single(policy.Zones);
        Assert.Equal("office", zone.Zone.Id);
        Assert.False(zone.Deny);
        Assert.Equal(["203.0.113.0/24"], [.. zone.Zone.Networks]);
        Assert.Empty(
            (await store.GetTenantPolicyAsync("tenant-2", default)).Zones
        );

        // The same id as a deny zone: the row moves between kinds.
        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.114.0/24", deny: true),
            f.ByStaff,
            default
        );
        zone = Assert.Single(
            (await store.GetTenantPolicyAsync(Tenant, default)).Zones
        );
        Assert.True(zone.Deny);
        Assert.Equal(["203.0.114.0/24"], [.. zone.Zone.Networks]);
        NetworkZoneRecord row = Assert.Single(await f.ZoneRowsAsync());
        Assert.Equal("deny", row.Kind);
        Assert.Equal(f.Authority, row.AuthorityHash);

        // The same kind again: the row is replaced and its version moves.
        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.115.0/24", deny: true),
            f.ByStaff,
            default
        );
        row = Assert.Single(await f.ZoneRowsAsync());
        Assert.Equal(2, row.Version);

        List<AuditRow> events = await f.EventsAsync(
            "Authentication.NetworkZoneChanged"
        );
        Assert.Equal(3, events.Count);
        Assert.All(events, e =>
        {
            Assert.Equal("zone-changed", e.Detail.Kind);
            Assert.Equal(Tenant, e.Detail.TenantId);
            Assert.Equal("t:tenant-1:office", e.Detail.ZoneId);
            Assert.Equal(f.StaffKey, e.Event.ActorKey);
            Assert.Null(e.Event.AccountKey);
            Assert.Equal(f.Authority, e.Event.AuthorityHash);
        });
        JsonElement first = Change(events[0].Detail);
        Assert.Equal("put", first.GetProperty("action").GetString());
        Assert.Equal(JsonValueKind.Null, first.GetProperty("old").ValueKind);
        Assert.Equal(
            "office",
            first.GetProperty("new").GetProperty("id").GetString()
        );
        Assert.Equal(f.StaffKey, first.GetProperty("author").GetString());
        JsonElement second = Change(events[1].Detail);
        Assert.False(
            second.GetProperty("old").GetProperty("deny").GetBoolean()
        );
        Assert.True(second.GetProperty("new").GetProperty("deny").GetBoolean());

        // A refused write leaves rows and audit alone.
        await Code(
            "Authentication.InvalidNetworkZone",
            store.PutZoneAsync(
                Tenant,
                TenantZone("office", "0.0.0.0/0"),
                f.ByStaff,
                default
            )
        );
        await Code(
            "Authentication.InvalidNetworkZone",
            store.PutZoneAsync(
                Tenant,
                new TenantNetworkZone(
                    Zone("office", "203.0.113.0/24", referable: true),
                    false
                ),
                f.ByStaff,
                default
            )
        );
        Assert.Equal(
            3,
            (await f.EventsAsync("Authentication.NetworkZoneChanged")).Count
        );
        Assert.Single(await f.ZoneRowsAsync());
    }

    private static async Task DeletionAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.113.0/24"),
            f.ByStaff,
            default
        );
        await store.PutRuleAsync(
            Tenant,
            Rule(
                "office-only",
                AccessOutcome.Deny,
                AccessPoint.TenantEntry,
                ZoneCondition.OutsideZone,
                "t:tenant-1:office"
            ),
            f.ByStaff,
            default
        );

        await Code(
            "Authentication.InvalidNetworkZone",
            store.DeleteZoneAsync(Tenant, "office", f.ByStaff, default)
        );
        Assert.Single(
            (await store.GetTenantPolicyAsync(Tenant, default)).Zones
        );
        Assert.Equal(2, (await f.EventsAsync()).Count);

        Assert.True(
            await store.DeleteRuleAsync(
                Tenant,
                "office-only",
                f.ByStaff,
                default
            )
        );
        Assert.False(
            await store.DeleteRuleAsync(
                Tenant,
                "office-only",
                f.ByStaff,
                default
            )
        );
        Assert.True(
            await store.DeleteZoneAsync(Tenant, "office", f.ByStaff, default)
        );
        Assert.False(
            await store.DeleteZoneAsync(Tenant, "office", f.ByStaff, default)
        );
        Assert.False(
            await store.DeleteZoneAsync(Tenant, "Not An Id", f.ByStaff, default)
        );
        Assert.Empty((await store.GetTenantPolicyAsync(Tenant, default)).Zones);
        // Two puts and two deletes; the misses wrote nothing.
        List<AuditRow> events = await f.EventsAsync();
        Assert.Equal(4, events.Count);
        JsonElement removed = Change(
            events
                .Single(e =>
                    e.Detail.Kind == "zone-changed"
                    && Change(e.Detail).GetProperty("action").GetString()
                        == "delete"
                )
                .Detail
        );
        Assert.Equal(
            "office",
            removed.GetProperty("old").GetProperty("id").GetString()
        );
        Assert.Equal(JsonValueKind.Null, removed.GetProperty("new").ValueKind);
    }

    private static async Task RulesAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();

        // A host zone tenants may name, and a tenant zone.
        await store.PutRuleAsync(
            Tenant,
            Rule(
                "from-hq",
                AccessOutcome.RequireMultiFactor,
                AccessPoint.StepUp | AccessPoint.Refresh,
                ZoneCondition.OutsideZone,
                "hq",
                subjectRoles: ["admin"],
                tenantRoles: ["owner"]
            ),
            f.ByStaff,
            default
        );
        await store.PutRuleAsync(
            Tenant,
            Rule(
                "fresh",
                AccessOutcome.RequireFreshStepUp,
                AccessPoint.StepUp,
                age: TimeSpan.FromMinutes(5)
            ),
            f.ByStaff,
            default
        );
        AccessTenantPolicy policy = await store.GetTenantPolicyAsync(
            Tenant,
            default
        );
        Assert.Equal(
            ["fresh", "from-hq"],
            policy.Rules.Select(r => r.Id).Order()
        );
        AccessRule read = policy.Rules.Single(r => r.Id == "from-hq");
        Assert.Equal(AccessPoint.StepUp | AccessPoint.Refresh, read.Points);
        Assert.Equal(AccessOutcome.RequireMultiFactor, read.Outcome);
        Assert.Equal(ZoneCondition.OutsideZone, read.Zone);
        Assert.Equal("hq", read.ZoneId);
        Assert.Equal(["admin"], [.. read.SubjectRoles]);
        Assert.Equal(["owner"], [.. read.TenantRoles]);
        Assert.Equal(
            TimeSpan.FromMinutes(5),
            policy.Rules.Single(r => r.Id == "fresh").StepUpMaximumAge
        );

        // Replace keeps one row and moves the version.
        await store.PutRuleAsync(
            Tenant,
            Rule("fresh", AccessOutcome.RequireMultiFactor, AccessPoint.StepUp),
            f.ByStaff,
            default
        );
        AccessRuleRecord row = Assert.Single(await f.RuleRowsAsync("rule"), r =>
            r.RuleId == "fresh"
        );
        Assert.Equal(2, row.Version);

        // Refused: an unknown zone and an unmarked host zone alike, a
        // tenant rule at Login, a duplicate point set that is empty.
        foreach (
            AccessRule refused in new[]
            {
                Rule(
                    "ghost",
                    AccessOutcome.Deny,
                    AccessPoint.TenantEntry,
                    ZoneCondition.InsideZone,
                    "t:tenant-1:ghost"
                ),
                Rule(
                    "unmarked",
                    AccessOutcome.Deny,
                    AccessPoint.TenantEntry,
                    ZoneCondition.InsideZone,
                    "secret"
                ),
                Rule(
                    "unknown",
                    AccessOutcome.Deny,
                    AccessPoint.TenantEntry,
                    ZoneCondition.InsideZone,
                    "nope"
                ),
                Rule("at-login", AccessOutcome.Deny, AccessPoint.Login),
                Rule("nowhere", AccessOutcome.Deny, AccessPoint.None),
                Rule(
                    "other-tenant",
                    AccessOutcome.Deny,
                    AccessPoint.TenantEntry,
                    ZoneCondition.InsideZone,
                    "t:tenant-2:office"
                ),
            }
        )
        {
            await Code(
                "Authentication.InvalidAccessRule",
                store.PutRuleAsync(Tenant, refused, f.ByStaff, default)
            );
        }
        Assert.Equal(2, (await f.RuleRowsAsync("rule")).Count);

        // 32 rules is the limit; the country lists do not count towards it.
        for (int i = 0; i < 30; i++)
        {
            await store.PutRuleAsync(
                Tenant,
                Rule("rule-" + i, AccessOutcome.Deny, AccessPoint.StepUp),
                f.ByStaff,
                default
            );
        }
        await store.PutCountriesAsync(
            Tenant,
            Countries(["DE"]),
            f.ByStaff,
            default
        );
        await Code(
            "Authentication.InvalidAccessRule",
            store.PutRuleAsync(
                Tenant,
                Rule("one-too-many", AccessOutcome.Deny, AccessPoint.StepUp),
                f.ByStaff,
                default
            )
        );
        policy = await store.GetTenantPolicyAsync(Tenant, default);
        Assert.Equal(32, policy.Rules.Length);
        Assert.NotNull(policy.Countries);
        // What is stored always builds the snapshot the evaluator reads.
        _ = AccessTenantSnapshot.Create(Tenant, policy, f.Host);
        // The reserved row is stored apart from the rules.
        Assert.Single(await f.RuleRowsAsync("countries"));
        Assert.Single(await f.RuleRowsAsync("lock"));

        Assert.True(
            await store.DeleteRuleAsync(Tenant, "rule-3", f.ByStaff, default)
        );
        await store.PutRuleAsync(
            Tenant,
            Rule("fits-again", AccessOutcome.Deny, AccessPoint.StepUp),
            f.ByStaff,
            default
        );
        Assert.Equal(
            32,
            (await store.GetTenantPolicyAsync(Tenant, default)).Rules.Length
        );
        List<AuditRow> events = await f.EventsAsync(
            "Authentication.AccessRuleChanged"
        );
        Assert.All(events, e => Assert.Equal("rule-changed", e.Detail.Kind));
        Assert.Contains(events, e => e.Detail.RuleId == "from-hq");
        Assert.Contains(events, e => e.Detail.RuleId == ":countries");
    }

    private static async Task ZoneLimitAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        for (int i = 0; i < 16; i++)
        {
            await store.PutZoneAsync(
                Tenant,
                TenantZone("zone-" + i, "203.0." + i + ".0/24"),
                f.ByStaff,
                default
            );
        }

        await Code(
            "Authentication.InvalidNetworkZone",
            store.PutZoneAsync(
                Tenant,
                TenantZone("zone-16", "203.0.16.0/24"),
                f.ByStaff,
                default
            )
        );
        // A replacement stays within the limit.
        await store.PutZoneAsync(
            Tenant,
            TenantZone("zone-3", "203.1.3.0/24"),
            f.ByStaff,
            default
        );
        AccessTenantPolicy policy = await store.GetTenantPolicyAsync(
            Tenant,
            default
        );
        Assert.Equal(16, policy.Zones.Length);
        _ = AccessTenantSnapshot.Create(Tenant, policy, f.Host);
        // The limit is per tenant.
        await store.PutZoneAsync(
            "tenant-2",
            TenantZone("zone-0", "203.0.0.0/24"),
            f.ByStaff,
            default
        );
    }

    private static async Task SourceRulesAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        ImmutableArray<TenantNetworkZone>? answer = ImmutableArray.Create(
            TenantZone("remote", "203.0.114.0/24")
        );
        Exception? failure = null;
        var source = new FakeZoneSource(() =>
            failure is not null
                ? throw failure
                : new ValueTask<ImmutableArray<TenantNetworkZone>?>(answer)
        );
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(source: source);
        static AccessRule Named(string id, string zone) =>
            Rule(
                id,
                AccessOutcome.Deny,
                AccessPoint.TenantEntry,
                ZoneCondition.OutsideZone,
                zone
            );

        // The source's zone resolves; the store holds none.
        await store.PutRuleAsync(
            Tenant,
            Named("remote-only", "t:tenant-1:remote"),
            f.ByStaff,
            default
        );
        Assert.Single(
            (await store.GetTenantPolicyAsync(Tenant, default)).Rules
        );
        Assert.Empty(await f.ZoneRowsAsync());
        await Code(
            "Authentication.InvalidAccessRule",
            store.PutRuleAsync(
                Tenant,
                Named("ghost", "t:tenant-1:ghost"),
                f.ByStaff,
                default
            )
        );
        // A source that cannot answer fails the write as unavailable, and a
        // null or default answer is the same.
        foreach (
            Action fail in new Action[]
            {
                () => failure = new InvalidOperationException("down"),
                () =>
                {
                    failure = null;
                    answer = null;
                },
                () =>
                {
                    failure = null;
                    answer = default(ImmutableArray<TenantNetworkZone>);
                },
            }
        )
        {
            fail();
            await Code(
                "Authentication.AccessPolicyUnavailable",
                store.PutRuleAsync(
                    Tenant,
                    Named("remote-too", "t:tenant-1:remote"),
                    f.ByStaff,
                    default
                )
            );
        }
        Assert.Single(
            (await store.GetTenantPolicyAsync(Tenant, default)).Rules
        );
        // The tenant zones are the source's: the store refuses to write them.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            store.PutZoneAsync(
                Tenant,
                TenantZone("office", "203.0.113.0/24"),
                f.ByStaff,
                default
            )
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            store.DeleteZoneAsync(Tenant, "office", f.ByStaff, default)
        );
        Assert.Empty(await f.ZoneRowsAsync());
    }

    private static async Task CountriesAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> resolving = f.Store();
        EfAccessPolicyStore<AccessStoreContext> blind = f.Store(
            resolver: false
        );

        foreach (
            CountryConditions lists in new[]
            {
                Countries(deny: ["DE"]),
                Countries(allowOnly: ["IT"]),
                Countries(["DE"], ["IT"]),
            }
        )
        {
            await Code(
                "Authentication.InvalidAccessRule",
                blind.PutCountriesAsync(Tenant, lists, f.ByStaff, default)
            );
        }
        Assert.Null(
            (await blind.GetTenantPolicyAsync(Tenant, default)).Countries
        );
        Assert.Empty(await f.RuleRowsAsync("countries"));
        Assert.Empty(await f.EventsAsync());
        await Code(
            "Authentication.InvalidAccessRule",
            resolving.PutCountriesAsync(
                Tenant,
                Countries(deny: ["de"]),
                f.ByStaff,
                default
            )
        );

        await resolving.PutCountriesAsync(
            Tenant,
            Countries(["FR", "DE"], ["IT"]),
            f.ByStaff,
            default
        );
        AccessTenantPolicy policy = await blind.GetTenantPolicyAsync(
            Tenant,
            default
        );
        Assert.Equal(["FR", "DE"], [.. policy.Countries!.DenyCountries]);
        Assert.Equal(["IT"], [.. policy.Countries.AllowOnlyCountries]);
        Assert.Empty(policy.Rules);
        Assert.Empty(policy.Zones);

        // Two empty lists remove the row, with or without a resolver.
        await blind.PutCountriesAsync(Tenant, Countries(), f.ByStaff, default);
        Assert.Null(
            (await blind.GetTenantPolicyAsync(Tenant, default)).Countries
        );
        Assert.Empty(await f.RuleRowsAsync("countries"));
        // Clearing what is not there changes and audits nothing.
        await blind.PutCountriesAsync(Tenant, Countries(), f.ByStaff, default);
        List<AuditRow> events = await f.EventsAsync(
            "Authentication.AccessRuleChanged"
        );
        Assert.Equal(2, events.Count);
        JsonElement cleared = Change(events[1].Detail);
        Assert.Equal(
            Cleared.Order(),
            cleared
                .GetProperty("old")
                .GetProperty("denyCountries")
                .EnumerateArray()
                .Select(c => c.GetString()!)
                .Order()
        );
        Assert.Equal(JsonValueKind.Null, cleared.GetProperty("new").ValueKind);
    }

    private static async Task BlocksAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        Assert.Empty(await store.ListBlocksAsync(default));

        await store.PutBlockAsync(
            new SourceBlock(
                "scanner",
                ["203.0.113.7", "198.18.0.0/24"],
                "port scan",
                Start.AddHours(2)
            )
            {
                Author = "forged",
            },
            f.ByStaff,
            default
        );
        await store.PutBlockAsync(
            new SourceBlock("forever", ["2001:db8:1::/64"], "abuse", null)
            {
                Permanent = true,
            },
            new AccessChangeContext(null),
            default
        );
        ImmutableArray<SourceBlock> blocks = await store.ListBlocksAsync(
            default
        );
        Assert.Equal(["forever", "scanner"], blocks.Select(b => b.Id));
        SourceBlock scanner = blocks.Single(b => b.Id == "scanner");
        Assert.Equal(f.StaffKey, scanner.Author);
        Assert.Equal(["203.0.113.7", "198.18.0.0/24"], [.. scanner.Networks]);
        Assert.Equal("port scan", scanner.Reason);
        Assert.Equal(Start.AddHours(2), scanner.ExpiresAt);
        Assert.False(scanner.Permanent);
        SourceBlock forever = blocks.Single(b => b.Id == "forever");
        Assert.True(forever.Permanent);
        Assert.Null(forever.ExpiresAt);
        Assert.Null(forever.Author);

        // The list loads into the snapshot the gate reads.
        f.Host.ReplaceRuntimeBlocks(blocks, Start);
        Assert.Equal(
            AccessBlockStatus.Blocked,
            f.Host.Blocks.Match(
                System.Net.IPAddress.Parse("203.0.113.7"),
                Start
            ).Status
        );

        // An expired block stays listed until something deletes it.
        f.Clock.Now = Start.AddHours(3);
        Assert.Equal(2, (await store.ListBlocksAsync(default)).Length);
        await Code(
            "Authentication.InvalidNetworkZone",
            store.PutBlockAsync(
                new SourceBlock("late", ["203.0.113.9"], "late", Start),
                f.ByStaff,
                default
            )
        );
        // Overlap with a host zone, a width below the minimum, a block that
        // is permanent with an expiry and one that is not with none.
        foreach (
            SourceBlock refused in new[]
            {
                new SourceBlock(
                    "hq-copy",
                    ["198.51.100.0/25"],
                    "x",
                    Start.AddDays(1)
                ),
                new SourceBlock("wide", ["203.0.0.0/8"], "x", Start.AddDays(1)),
                new SourceBlock("v6", ["2001:db8::/80"], "x", Start.AddDays(1)),
                new SourceBlock("far", ["203.0.113.9"], "x", Start.AddDays(91)),
                new SourceBlock("both", ["203.0.113.9"], "x", Start.AddDays(1))
                {
                    Permanent = true,
                },
                new SourceBlock("neither", ["203.0.113.9"], "x", null),
                new SourceBlock(
                    "Bad Id",
                    ["203.0.113.9"],
                    "x",
                    Start.AddDays(1)
                ),
                new SourceBlock(
                    "no-reason",
                    ["203.0.113.9"],
                    "",
                    Start.AddDays(1)
                ),
            }
        )
        {
            await Code(
                "Authentication.InvalidNetworkZone",
                store.PutBlockAsync(refused, f.ByStaff, default)
            );
        }
        Assert.Equal(2, (await store.ListBlocksAsync(default)).Length);

        // A replacement by another actor changes the author.
        await store.PutBlockAsync(
            new SourceBlock(
                "scanner",
                ["203.0.113.7"],
                "again",
                f.Clock.Now.AddHours(1)
            ),
            new AccessChangeContext(Subject),
            default
        );
        scanner = (await store.ListBlocksAsync(default)).Single(b =>
            b.Id == "scanner"
        );
        Assert.Equal(AuthenticationRules.SubjectKey(Subject), scanner.Author);
        Assert.Equal("again", scanner.Reason);
        Assert.Equal(
            2,
            (await f.ZoneRowsAsync()).Single(r => r.ZoneId == "scanner").Version
        );

        Assert.True(
            await store.DeleteBlockAsync("scanner", f.ByStaff, default)
        );
        Assert.False(
            await store.DeleteBlockAsync("scanner", f.ByStaff, default)
        );
        Assert.False(
            await store.DeleteBlockAsync("Not An Id", f.ByStaff, default)
        );
        Assert.Equal(
            ["forever"],
            (await store.ListBlocksAsync(default)).Select(b => b.Id)
        );

        List<AuditRow> added = await f.EventsAsync(
            "Authentication.SourceBlockAdded"
        );
        List<AuditRow> removed = await f.EventsAsync(
            "Authentication.SourceBlockRemoved"
        );
        Assert.Equal(3, added.Count);
        Assert.Single(removed);
        Assert.All(added.Concat(removed), e =>
        {
            Assert.Null(e.Detail.TenantId);
            Assert.Null(e.Detail.ZoneId);
            Assert.NotNull(e.Detail.BlockId);
        });
        Assert.Equal("block-removed", removed[0].Detail.Kind);
        Assert.Equal("scanner", removed[0].Detail.BlockId);
        Assert.Equal(
            "again",
            Change(removed[0].Detail)
                .GetProperty("old")
                .GetProperty("reason")
                .GetString()
        );
        Assert.Null(
            added.Single(e => e.Detail.BlockId == "forever").Event.ActorKey
        );
        JsonElement forged = Change(
            added
                .OrderBy(e => e.Event.OccurredUtcTicks)
                .First(e => e.Detail.BlockId == "scanner")
                .Detail
        );
        Assert.Equal(f.StaffKey, forged.GetProperty("author").GetString());
    }

    private static async Task BlockCapAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        // 255 blocks in force and 256 expired ones, kept until the purge:
        // an expired block no longer matches, so it takes no place.
        await f.AddRowsAsync([
            .. Enumerable
                .Range(0, 255)
                .Select(i =>
                    (object)
                        f.BlockRow(
                            "seed-"
                                + i.ToString(
                                    "000",
                                    CultureInfo.InvariantCulture
                                ),
                            Start.AddDays(1)
                        )
                ),
            .. Enumerable
                .Range(0, 256)
                .Select(i =>
                    (object)
                        f.BlockRow(
                            "old-"
                                + i.ToString(
                                    "000",
                                    CultureInfo.InvariantCulture
                                ),
                            Start.AddDays(-1)
                        )
                ),
        ]);

        await store.PutBlockAsync(
            new SourceBlock("last", ["203.0.113.50"], "x", Start.AddDays(1)),
            f.ByStaff,
            default
        );
        Assert.Equal(512, (await store.ListBlocksAsync(default)).Length);
        await Code(
            "Authentication.InvalidNetworkZone",
            store.PutBlockAsync(
                new SourceBlock(
                    "257th",
                    ["203.0.113.51"],
                    "x",
                    Start.AddDays(1)
                ),
                f.ByStaff,
                default
            )
        );
        await Code(
            "Authentication.InvalidNetworkZone",
            store.PutBlockAsync(
                new SourceBlock("perm", ["203.0.113.52"], "x", null)
                {
                    Permanent = true,
                },
                f.ByStaff,
                default
            )
        );
        // A replacement of one of the 256 is not a new block.
        await store.PutBlockAsync(
            new SourceBlock(
                "seed-001",
                ["203.0.113.60"],
                "x",
                Start.AddDays(2)
            ),
            f.ByStaff,
            default
        );
        // The stored list always loads into the snapshot, which counts as
        // the store does and holds only the 256 blocks still in force.
        f.Host.ReplaceRuntimeBlocks(
            await store.ListBlocksAsync(default),
            Start
        );
        Assert.Equal(256, f.Host.Blocks.RuntimeCount);
        // A delete frees a place.
        Assert.True(
            await store.DeleteBlockAsync("seed-000", f.ByStaff, default)
        );
        await store.PutBlockAsync(
            new SourceBlock("257th", ["203.0.113.51"], "x", Start.AddDays(1)),
            f.ByStaff,
            default
        );
    }

    private static async Task ConcurrentZonesAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();

        string?[] outcomes = await Task.WhenAll(
            Enumerable
                .Range(0, 24)
                .Select(async i =>
                {
                    try
                    {
                        await store.PutZoneAsync(
                            Tenant,
                            TenantZone("zone-" + i, "203.0." + i + ".0/24"),
                            f.ByStaff,
                            default
                        );
                        return null;
                    }
                    catch (StrongAuthenticationException error)
                    {
                        return error.Code;
                    }
                })
        );

        Assert.Equal(16, outcomes.Count(o => o is null));
        Assert.All(outcomes.Where(o => o is not null), o =>
            Assert.Equal("Authentication.InvalidNetworkZone", o)
        );
        AccessTenantPolicy policy = await store.GetTenantPolicyAsync(
            Tenant,
            default
        );
        Assert.Equal(16, policy.Zones.Length);
        _ = AccessTenantSnapshot.Create(Tenant, policy, f.Host);
        Assert.Equal(
            16,
            (await f.EventsAsync("Authentication.NetworkZoneChanged")).Count
        );
    }

    private static async Task ConcurrentBlocksAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        await f.AddRowsAsync([
            .. Enumerable
                .Range(0, 250)
                .Select(i =>
                    (object)
                        f.BlockRow(
                            "seed-"
                                + i.ToString(
                                    "000",
                                    CultureInfo.InvariantCulture
                                ),
                            Start.AddDays(1)
                        )
                ),
        ]);

        string?[] outcomes = await Task.WhenAll(
            Enumerable
                .Range(0, 10)
                .Select(async i =>
                {
                    try
                    {
                        await store.PutBlockAsync(
                            new SourceBlock(
                                "new-" + i,
                                ["203.0.114." + i],
                                "x",
                                Start.AddDays(1)
                            ),
                            f.ByStaff,
                            default
                        );
                        return null;
                    }
                    catch (StrongAuthenticationException error)
                    {
                        return error.Code;
                    }
                })
        );

        Assert.Equal(6, outcomes.Count(o => o is null));
        ImmutableArray<SourceBlock> blocks = await store.ListBlocksAsync(
            default
        );
        Assert.Equal(256, blocks.Length);
        // The snapshot accepts what the writers left.
        f.Host.ReplaceRuntimeBlocks(blocks, Start);
        Assert.Equal(256, f.Host.Blocks.RuntimeCount);
    }

    private static async Task ConcurrentSameZoneAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        static TenantNetworkZone Named(string name) =>
            new(new NetworkZone("office", name, ["203.0.113.0/24"]), false);
        await store.PutZoneAsync(Tenant, Named("v-first"), f.ByStaff, default);

        await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(i =>
                    store.PutZoneAsync(
                        Tenant,
                        Named("v-" + i),
                        f.ByStaff,
                        default
                    )
                )
        );

        NetworkZoneRecord row = Assert.Single(await f.ZoneRowsAsync());
        Assert.Equal(9, row.Version);
        List<AuditRow> events = await f.EventsAsync(
            "Authentication.NetworkZoneChanged"
        );
        Assert.Equal(9, events.Count);
        string[] olds =
        [
            .. events
                .Select(e => Change(e.Detail).GetProperty("old"))
                .Where(o => o.ValueKind == JsonValueKind.Object)
                .Select(o => o.GetProperty("displayName").GetString()!),
        ];
        string[] news =
        [
            .. events.Select(e =>
                Change(e.Detail)
                    .GetProperty("new")
                    .GetProperty("displayName")
                    .GetString()!
            ),
        ];
        // The nine writes ran one after the other: every write but the
        // stored one was replaced by a later write that saw it.
        Assert.Equal(9, news.Distinct().Count());
        Assert.Equal(8, olds.Length);
        Assert.Equal(
            news.Where(name => name != row.DisplayName).Order(),
            olds.Order()
        );
    }

    private static async Task AtomicAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        f.FailCommit = true;

        await Assert.ThrowsAnyAsync<Exception>(() =>
            store.PutZoneAsync(
                Tenant,
                TenantZone("office", "203.0.113.0/24"),
                f.ByStaff,
                default
            )
        );
        await Assert.ThrowsAnyAsync<Exception>(() =>
            store.PutBlockAsync(
                new SourceBlock(
                    "scanner",
                    ["203.0.113.7"],
                    "x",
                    Start.AddDays(1)
                ),
                f.ByStaff,
                default
            )
        );
        Assert.True(f.CommitFailures >= 2);
        f.FailCommit = false;

        // Neither the rows nor the audit nor the claim survived.
        Assert.Empty(await f.ZoneRowsAsync());
        Assert.Empty(await f.RuleRowsAsync());
        Assert.Equal(0, await f.CountAsync<AuthenticationAuditRecord>());
        Assert.Equal(0, await f.CountAsync<AuthenticationAuditAccessRecord>());
        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.113.0/24"),
            f.ByStaff,
            default
        );
        Assert.Equal(1, await f.CountAsync<AuthenticationAuditAccessRecord>());
    }

    private static async Task EventsAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();

        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.113.0/24"),
            f.ByStaff,
            default
        );
        await store.PutRuleAsync(
            Tenant,
            Rule(
                "fresh",
                AccessOutcome.RequireFreshStepUp,
                AccessPoint.StepUp | AccessPoint.Refresh,
                ZoneCondition.OutsideZone,
                "t:tenant-1:office",
                age: TimeSpan.FromMinutes(5),
                subjectRoles: ["admin"]
            ),
            f.ByStaff,
            default
        );
        await store.PutCountriesAsync(
            Tenant,
            Countries(["DE"], ["IT"]),
            f.ByStaff,
            default
        );
        await store.PutBlockAsync(
            new SourceBlock("scanner", ["203.0.113.7"], "x", Start.AddDays(1)),
            f.ByStaff,
            default
        );
        await store.PutBlockAsync(
            new SourceBlock("forever", ["203.0.113.8"], "x", null)
            {
                Permanent = true,
            },
            f.ByStaff,
            default
        );
        // Put again over each, so the old value is a document too.
        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.114.0/24", deny: true),
            f.ByStaff,
            default
        );
        await store.PutRuleAsync(
            Tenant,
            Rule("fresh", AccessOutcome.Deny, AccessPoint.StepUp),
            f.ByStaff,
            default
        );
        await store.PutCountriesAsync(
            Tenant,
            Countries(["FR"]),
            f.ByStaff,
            default
        );
        await store.DeleteRuleAsync(Tenant, "fresh", f.ByStaff, default);
        await store.DeleteZoneAsync(Tenant, "office", f.ByStaff, default);
        await store.DeleteBlockAsync("forever", f.ByStaff, default);
        await store.RecordSourceSnapshotAsync(
            "tenant-2",
            [TenantZone("remote", "203.0.113.0/24")],
            "a".PadRight(64, 'a'),
            default
        );

        List<AuditRow> events = await f.EventsAsync();
        Assert.Equal(12, events.Count);
        foreach (AuditRow e in events)
        {
            Assert.NotNull(e.Detail.Change);
            using var document = JsonDocument.Parse(e.Detail.Change!);
            AssertNoNumbers(document.RootElement);
            Assert.DoesNotContain(
                " ",
                e.Detail.Change,
                StringComparison.Ordinal
            );
        }
        Assert.Equal(
            [
                "Authentication.AccessRuleChanged",
                "Authentication.NetworkZoneChanged",
                "Authentication.SourceBlockAdded",
                "Authentication.SourceBlockRemoved",
            ],
            events.Select(e => e.Event.EventCode).Distinct().Order()
        );
    }

    private static async Task ChainAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres, chain: true);
        await f.InitializeAsync();
        var observer = new RecordingObserver();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            observer: observer
        );

        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.113.0/24"),
            f.ByStaff,
            default
        );
        Assert.Equal(1, await f.CountAsync<AuthenticationAuditChainRecord>());
        Assert.Equal(1, await f.CountAsync<AccessPendingRecord>());
        Assert.Single(observer.Codes, "Authentication.NetworkZoneChanged");

        // A refused write chains nothing and tells no observer.
        await Code(
            "Authentication.InvalidNetworkZone",
            store.PutZoneAsync(
                Tenant,
                TenantZone("office", "0.0.0.0/0"),
                f.ByStaff,
                default
            )
        );
        Assert.Equal(1, await f.CountAsync<AuthenticationAuditChainRecord>());
        Assert.Single(observer.Codes);
    }

    private static async Task SourceFirstSightAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> a = f.Store();
        EfAccessPolicyStore<AccessStoreContext> b = f.Store();
        ImmutableArray<TenantNetworkZone> zones =
        [
            TenantZone("remote", "203.0.113.0/24"),
        ];
        string hash = AccessPolicyJson_Hash(zones);

        bool[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 6)
                .Select(i =>
                    (i % 2 == 0 ? a : b).RecordSourceSnapshotAsync(
                        Tenant,
                        zones,
                        hash,
                        default
                    )
                )
        );

        Assert.Equal(1, results.Count(r => r));
        AccessRuleRecord row = Assert.Single(
            await f.RuleRowsAsync("source-hash")
        );
        Assert.Equal(1, row.Version);
        Assert.Equal(":source-hash", row.RuleId);
        List<AuditRow> events = await f.EventsAsync(
            "Authentication.NetworkZoneChanged"
        );
        JsonElement change = Change(Assert.Single(events).Detail);
        Assert.Equal("source", change.GetProperty("author").GetString());
        Assert.Equal(hash, change.GetProperty("hash").GetString());
        Assert.Equal(
            JsonValueKind.Null,
            change.GetProperty("previousHash").ValueKind
        );
        Assert.Null(events[0].Event.ActorKey);
        Assert.Equal(Tenant, events[0].Detail.TenantId);
        // Seen again, from either node, nothing changes.
        Assert.False(
            await a.RecordSourceSnapshotAsync(Tenant, zones, hash, default)
        );
        Assert.False(
            await b.RecordSourceSnapshotAsync(Tenant, zones, hash, default)
        );
        Assert.Single(await f.EventsAsync());

        // The loser of the first insert is a unique conflict, which writes
        // no audit and leaves the winner's row.
        await Assert.ThrowsAnyAsync<Microsoft.EntityFrameworkCore.DbUpdateException>(
            () =>
                a.WriteSourceSnapshotAsync(
                    Tenant,
                    zones,
                    "b".PadRight(64, 'b'),
                    null,
                    default
                )
        );
        Assert.Single(await f.EventsAsync());
        Assert.Equal(
            hash,
            AccessPolicyJson_ReadHash(
                Assert.Single(await f.RuleRowsAsync("source-hash")).RuleJson
            )
        );
    }

    private static async Task SourceChangeAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> a = f.Store();
        EfAccessPolicyStore<AccessStoreContext> b = f.Store();
        ImmutableArray<TenantNetworkZone> first =
        [
            TenantZone("remote", "203.0.113.0/24"),
        ];
        ImmutableArray<TenantNetworkZone> second =
        [
            TenantZone("remote", "203.0.113.0/24"),
            TenantZone("other", "203.0.114.0/24"),
        ];
        string firstHash = AccessPolicyJson_Hash(first);
        string secondHash = AccessPolicyJson_Hash(second);
        Assert.NotEqual(firstHash, secondHash);
        // A source that reorders its zones does not change the hash.
        Assert.Equal(secondHash, AccessPolicyJson_Hash([second[1], second[0]]));
        Assert.True(
            await a.RecordSourceSnapshotAsync(Tenant, first, firstHash, default)
        );

        // Two nodes see the change: one audits it.
        bool[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 6)
                .Select(i =>
                    (i % 2 == 0 ? a : b).RecordSourceSnapshotAsync(
                        Tenant,
                        second,
                        secondHash,
                        default
                    )
                )
        );
        Assert.Equal(1, results.Count(r => r));
        AccessRuleRecord row = Assert.Single(
            await f.RuleRowsAsync("source-hash")
        );
        Assert.Equal(2, row.Version);
        Assert.Equal(secondHash, AccessPolicyJson_ReadHash(row.RuleJson));
        List<AuditRow> events = await f.EventsAsync(
            "Authentication.NetworkZoneChanged"
        );
        Assert.Equal(2, events.Count);
        JsonElement change = Change(
            events
                .Single(e =>
                    Change(e.Detail).GetProperty("hash").GetString()
                    == secondHash
                )
                .Detail
        );
        Assert.Equal(firstHash, change.GetProperty("previousHash").GetString());
        Assert.Equal(2, change.GetProperty("zones").GetArrayLength());

        // A node that read the row before the change still holds version 1:
        // its update matches no row, so it audits nothing and moves nothing.
        AccessRuleRecord stale = new()
        {
            AuthorityHash = f.Authority,
            TenantId = Tenant,
            RuleId = ":source-hash",
            Kind = "source-hash",
            RuleJson = AccessPolicyJson_SourceHashJson(firstHash),
            Version = 1,
        };
        string third = "c".PadRight(64, 'c');
        Assert.False(
            await a.WriteSourceSnapshotAsync(
                Tenant,
                second,
                third,
                stale,
                default
            )
        );
        row = Assert.Single(await f.RuleRowsAsync("source-hash"));
        Assert.Equal(2, row.Version);
        Assert.Equal(secondHash, AccessPolicyJson_ReadHash(row.RuleJson));
        Assert.Equal(2, (await f.EventsAsync()).Count);
        // The same node, rereading, then writes under the new version.
        Assert.True(
            await a.RecordSourceSnapshotAsync(Tenant, first, firstHash, default)
        );
        Assert.Equal(
            3,
            Assert.Single(await f.RuleRowsAsync("source-hash")).Version
        );
        Assert.Equal(3, (await f.EventsAsync()).Count);
    }

    private static string AccessPolicyJson_Hash(
        ImmutableArray<TenantNetworkZone> zones
    ) => AccessPolicyJson.SnapshotHash(zones);

    private static string AccessPolicyJson_ReadHash(string json) =>
        AccessPolicyJson.ReadSourceHash(json);

    private static string AccessPolicyJson_SourceHashJson(string hash) =>
        AccessPolicyJson.SourceHash(hash, []);

    private static JsonElement Change(
        Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditAccessRecord detail
    ) => JsonDocument.Parse(detail.Change!).RootElement;

    private static string[] Strings(JsonElement array) =>
        [.. array.EnumerateArray().Select(item => item.GetString()!)];

    private static async Task Code(string code, Task action)
    {
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                action
            );
        Assert.Equal(code, error.Code);
    }

    private static void AssertNoNumbers(JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Number:
                Assert.Fail("A change document holds a number.");
                break;
            case JsonValueKind.Object:
                foreach (JsonProperty property in value.EnumerateObject())
                {
                    AssertNoNumbers(property.Value);
                }
                break;
            case JsonValueKind.Array:
                foreach (JsonElement item in value.EnumerateArray())
                {
                    AssertNoNumbers(item);
                }
                break;
        }
    }

    private sealed class FakeZoneSource(
        Func<ValueTask<ImmutableArray<TenantNetworkZone>?>> read
    ) : IAccessZoneSource
    {
        public ValueTask<ImmutableArray<TenantNetworkZone>?> GetZonesAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => read();
    }

    private sealed class FixedAccessContext(SessionLoginInformation client)
        : IAccessContextAccessor
    {
        public SessionLoginInformation? Current => client;

        public void AddClientReported(SessionLoginInformation information) { }
    }

    private sealed class RecordingObserver : IAccessContextObserver
    {
        public List<string> Codes { get; } = [];

        public Task OnAccessAsync(
            AccessContextEvent accessEvent,
            CancellationToken cancellationToken
        )
        {
            lock (Codes)
            {
                Codes.Add(accessEvent.EventCode);
            }
            return Task.CompletedTask;
        }
    }
}
