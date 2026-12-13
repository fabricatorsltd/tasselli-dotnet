using System.Text.Json;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;
using AuditRow = (
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditRecord Event,
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditAccessRecord Detail
);

namespace Tasselli.Integrations.Tests;

// The tenant opt-in to host relaxations: the reserved :settings row, its
// audit with the old and the new value, the widened signal on enabling only,
// and the tenant snapshot that carries it.
public sealed class TenantSettingsStoreTests
{
    private const string Tenant = AccessStoreFixture.Tenant;
    private const string Changed = "Authentication.AccessRuleChanged";

    [Fact]
    public Task SqliteTheSettingsRowIsReservedAndAudited() =>
        RowAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheSettingsRowIsReservedAndAudited() =>
        RowAsync(postgres: true);

    [Fact]
    public Task SqliteOnlyEnablingRaisesTheWidenedSignal() =>
        SignalAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOnlyEnablingRaisesTheWidenedSignal() =>
        SignalAsync(postgres: true);

    [Fact]
    public Task SqliteTheSettingsRowIsNotARuleAndLeavesTheLimitAlone() =>
        LimitAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheSettingsRowIsNotARuleAndLeavesTheLimitAlone() =>
        LimitAsync(postgres: true);

    [Fact]
    public Task SqliteTheTenantSnapshotCarriesTheOptIn() =>
        SnapshotAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheTenantSnapshotCarriesTheOptIn() =>
        SnapshotAsync(postgres: true);

    [Fact]
    public async Task ATenantIdThatIsNotValidIsRefusedBeforeAnyRead()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        int before = f.Creates;

        await Code(
            "Authentication.InvalidAccessRule",
            store.GetTenantSettingsAsync("", default)
        );
        await Code(
            "Authentication.InvalidAccessRule",
            store.PutTenantSettingsAsync(
                new string('t', 129),
                new AccessTenantSettings(true),
                f.ByStaff,
                default
            )
        );
        Assert.Equal(before, f.Creates);
    }

    [Fact]
    public async Task ASettingsRowThatDoesNotOptInIsUpdatedInPlace()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        var signals = new RecordingSignalWriter();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            signals: signals
        );
        // A row the store never writes itself, as an older deploy or a hand
        // edit would leave it: present, and not opted in.
        await f.AddRowsAsync(
            new AccessRuleRecord
            {
                AuthorityHash = f.Authority,
                TenantId = Tenant,
                RuleId = ":settings",
                Kind = "settings",
                RuleJson = "{\"acceptRelaxations\":false}",
                Version = 1,
                UpdatedUtcTicks = AccessStoreFixture.Start.UtcTicks,
            }
        );
        DateTimeOffset later = AccessStoreFixture.Start.AddMinutes(5);
        f.Clock.Now = later;

        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(true),
            f.ByStaff,
            default
        );

        AccessRuleRecord row = Assert.Single(await f.RuleRowsAsync("settings"));
        Assert.Equal(2, row.Version);
        Assert.Equal("{\"acceptRelaxations\":true}", row.RuleJson);
        Assert.Equal(later.UtcTicks, row.UpdatedUtcTicks);
        Assert.True(
            (
                await store.GetTenantSettingsAsync(Tenant, default)
            ).AcceptRelaxations
        );
        Assert.Single(await f.EventsAsync(Changed));
        Assert.Single(signals.Signals);
    }

    private static async Task RowAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();

        // A tenant that never opted in, known or not, reads false.
        Assert.False(
            (
                await store.GetTenantSettingsAsync(Tenant, default)
            ).AcceptRelaxations
        );
        Assert.False(
            (
                await store.GetTenantPolicyAsync(Tenant, default)
            ).AcceptRelaxations
        );
        // Staying out writes and audits nothing.
        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(false),
            f.ByStaff,
            default
        );
        Assert.Empty(await f.RuleRowsAsync("settings"));
        Assert.Empty(await f.EventsAsync(Changed));

        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(true),
            f.ByStaff,
            default
        );
        AccessRuleRecord row = Assert.Single(await f.RuleRowsAsync("settings"));
        Assert.Equal(":settings", row.RuleId);
        Assert.Equal(Tenant, row.TenantId);
        Assert.Equal("{\"acceptRelaxations\":true}", row.RuleJson);
        Assert.True(
            (
                await store.GetTenantSettingsAsync(Tenant, default)
            ).AcceptRelaxations
        );
        AccessTenantPolicy policy = await store.GetTenantPolicyAsync(
            Tenant,
            default
        );
        Assert.True(policy.AcceptRelaxations);
        // It is not a rule, a zone or a country list.
        Assert.Empty(policy.Rules);
        Assert.Empty(policy.Zones);
        Assert.Null(policy.Countries);
        // Another tenant is untouched.
        Assert.False(
            (
                await store.GetTenantSettingsAsync("tenant-2", default)
            ).AcceptRelaxations
        );

        // A repeated opt-in changes nothing, so it writes and audits nothing.
        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(true),
            f.ByStaff,
            default
        );
        Assert.Equal(
            1,
            Assert.Single(await f.RuleRowsAsync("settings")).Version
        );
        Assert.Single(await f.EventsAsync(Changed));

        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(false),
            f.ByStaff,
            default
        );
        Assert.Empty(await f.RuleRowsAsync("settings"));
        Assert.False(
            (
                await store.GetTenantPolicyAsync(Tenant, default)
            ).AcceptRelaxations
        );

        List<AuditRow> events = await f.EventsAsync(Changed);
        Assert.Equal(2, events.Count);
        string[][] expected =
        [
            ["false", "true"],
            ["true", "false"],
        ];
        for (int index = 0; index < events.Count; index++)
        {
            AuditRow audit = events[index];
            Assert.Equal(":settings", audit.Detail.RuleId);
            Assert.Equal(Tenant, audit.Detail.TenantId);
            JsonElement change = JsonDocument
                .Parse(audit.Detail.Change!)
                .RootElement;
            Assert.Equal("put", change.GetProperty("action").GetString());
            Assert.Equal(f.StaffKey, change.GetProperty("author").GetString());
            Assert.Equal(Tenant, change.GetProperty("tenant").GetString());
            Assert.Equal(
                expected[index][0] == "true",
                change
                    .GetProperty("old")
                    .GetProperty("acceptRelaxations")
                    .GetBoolean()
            );
            Assert.Equal(
                expected[index][1] == "true",
                change
                    .GetProperty("new")
                    .GetProperty("acceptRelaxations")
                    .GetBoolean()
            );
        }
    }

    private static async Task SignalAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        var signals = new RecordingSignalWriter();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            signals: signals
        );

        // Staying out raises nothing.
        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(false),
            f.ByStaff,
            default
        );
        Assert.Empty(signals.Signals);

        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(true),
            f.ByStaff,
            default
        );
        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("tasselli.access.zone.widened", signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
        Assert.Equal("t:tenant-1", signal.PlacementKey);
        Assert.Equal(f.StaffKey, signal.ActorKey);
        Assert.Equal("A tenant accepted host relaxations.", signal.Detail);

        // Already enabled: no second signal. Disabling: none either.
        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(true),
            f.ByStaff,
            default
        );
        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(false),
            f.ByStaff,
            default
        );
        Assert.Single(signals.Signals);

        // Enabling again is a new widening.
        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(true),
            f.ByStaff,
            default
        );
        Assert.Equal(2, signals.Signals.Count);

        // A full or absent writer never changes the write.
        signals.Full = true;
        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(false),
            f.ByStaff,
            default
        );
        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(true),
            f.ByStaff,
            default
        );
        Assert.Equal(1, signals.Dropped);
        await f.Store()
            .PutTenantSettingsAsync(
                "tenant-2",
                new AccessTenantSettings(true),
                f.ByStaff,
                default
            );
        Assert.True(
            (
                await store.GetTenantSettingsAsync("tenant-2", default)
            ).AcceptRelaxations
        );
    }

    private static async Task LimitAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(true),
            f.ByStaff,
            default
        );

        for (int index = 0; index < 32; index++)
        {
            await store.PutRuleAsync(
                Tenant,
                Rule(
                    "rule-" + index,
                    AccessOutcome.Deny,
                    AccessPoint.TenantEntry
                ),
                f.ByStaff,
                default
            );
        }
        // The thirty-third rule is refused, so the settings row did not count
        // as one of the 32.
        await Code(
            "Authentication.InvalidAccessRule",
            store.PutRuleAsync(
                Tenant,
                Rule("rule-32", AccessOutcome.Deny, AccessPoint.TenantEntry),
                f.ByStaff,
                default
            )
        );
        AccessTenantPolicy policy = await store.GetTenantPolicyAsync(
            Tenant,
            default
        );
        Assert.Equal(32, policy.Rules.Length);
        Assert.DoesNotContain(policy.Rules, rule => rule.Id.Contains(':'));
        Assert.True(policy.AcceptRelaxations);
    }

    private static async Task SnapshotAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        var allowing = AccessPolicySnapshot.Create(
            [],
            [],
            [],
            null,
            Options(),
            f.Clock.Now,
            allowTenantRelaxation: true
        );

        var plain = new EfAccessTenantSnapshots<AccessStoreContext>(
            store,
            f.Host,
            new FakeResolver(_ => ValueTask.FromResult<string?>("IT")),
            f.Clock
        );
        var opening = new EfAccessTenantSnapshots<AccessStoreContext>(
            store,
            allowing,
            new FakeResolver(_ => ValueTask.FromResult<string?>("IT")),
            f.Clock
        );
        AccessTenantSnapshot closed = (await plain.GetAsync(Tenant, default))!;
        Assert.False(closed.AcceptRelaxations);
        Assert.False(closed.RelaxationsApply);

        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(true),
            f.ByStaff,
            default
        );
        f.Clock.Now = f.Clock.Now.AddMinutes(1);
        // The opt-in is stored, but the host does not allow it: every tenant
        // counts as not opted in.
        AccessTenantSnapshot stored = (await plain.GetAsync(Tenant, default))!;
        Assert.True(stored.AcceptRelaxations);
        Assert.False(stored.RelaxationsApply);
        AccessTenantSnapshot applied = (
            await opening.GetAsync(Tenant, default)
        )!;
        Assert.True(applied.AcceptRelaxations);
        Assert.True(applied.RelaxationsApply);

        // The host allows it but the tenant did not opt in.
        AccessTenantSnapshot other = (
            await opening.GetAsync("tenant-2", default)
        )!;
        Assert.False(other.AcceptRelaxations);
        Assert.False(other.RelaxationsApply);
    }

    private static async Task Code(string code, Task action)
    {
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                action
            );
        Assert.Equal(code, error.Code);
    }
}
