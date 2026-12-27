using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

// The write claims of the access policy store, the scope of each read and
// write, and the retries of the claim and of the source snapshot. SQLite
// triggers stand in for a database that refuses a row.
public sealed class AccessPolicyClaimTests
{
    private const string Tenant = AccessStoreFixture.Tenant;

    private const string RuleInsert =
        "INSERT INTO \"authentication_access_rules\"";

    private static DateTimeOffset Start => AccessPolicyTestSupport.Now;

    [Fact]
    public Task ATenantIdIsComparedExactly() => ExactAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ATenantIdIsComparedExactlyOnTheTestServer() =>
        ExactAsync(server: true);

    [Fact]
    public async Task EachScopeClaimsItsOwnRow()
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
        AccessRuleRecord first = Assert.Single(await f.RuleRowsAsync("lock"));
        Assert.Equal(
            (f.Authority, Tenant, ":lock", "", 1L),
            (
                first.AuthorityHash,
                first.TenantId,
                first.RuleId,
                first.RuleJson,
                first.Version
            )
        );

        // Another tenant, the first tenant again, and the runtime blocks.
        await store.PutZoneAsync(
            "tenant-2",
            TenantZone("office", "203.0.114.0/24"),
            f.ByStaff,
            default
        );
        await store.PutRuleAsync(
            Tenant,
            Rule("fresh", AccessOutcome.Deny, AccessPoint.StepUp),
            f.ByStaff,
            default
        );
        await store.PutBlockAsync(
            new SourceBlock("scanner", ["203.0.113.7"], "x", Start.AddDays(1)),
            f.ByStaff,
            default
        );
        Assert.True(
            await store.DeleteBlockAsync("scanner", f.ByStaff, default)
        );

        Assert.Equal(
            [
                ("", ":blocks", 2L),
                (Tenant, ":lock", 2L),
                ("tenant-2", ":lock", 1L),
            ],
            (await f.RuleRowsAsync("lock"))
                .Select(row => (row.TenantId, row.RuleId, row.Version))
                .Order()
        );
        Assert.All(await f.RuleRowsAsync("lock"), row =>
        {
            Assert.Equal(f.Authority, row.AuthorityHash);
            Assert.Equal("", row.RuleJson);
        });
        // A block row has no display name; a zone row has no reason.
        Assert.All(await f.ZoneRowsAsync(), row =>
            Assert.Equal("", row.Reason)
        );
    }

    [Fact]
    public async Task ABlockRowHasNoDisplayName()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        await f.Store()
            .PutBlockAsync(
                new SourceBlock(
                    "scanner",
                    ["203.0.113.7"],
                    "x",
                    Start.AddDays(1)
                ),
                f.ByStaff,
                default
            );

        Assert.Equal("", Assert.Single(await f.ZoneRowsAsync()).DisplayName);
    }

    [Fact]
    public async Task TenantsAndAuthoritiesStayApart()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        string foreign = AuthenticationRules.Hash("elsewhere");
        NetworkZoneRecord foreignBlock = f.BlockRow(
            "scanner",
            Start.AddDays(1)
        );
        foreignBlock.AuthorityHash = foreign;
        foreignBlock.Reason = "foreign";
        AccessRuleRecord foreignRule = f.RuleRow(
            "shared",
            AccessPolicyJson.Rule(Shared())
        );
        foreignRule.AuthorityHash = foreign;
        await f.AddRowsAsync(
            new NetworkZoneRecord
            {
                AuthorityHash = foreign,
                TenantId = Tenant,
                Kind = "zone",
                ZoneId = "office",
                DisplayName = "office",
                Networks = "[\"203.0.115.0/24\"]",
                Version = 1,
                UpdatedUtcTicks = Start.UtcTicks,
            },
            foreignBlock,
            foreignRule,
            new AccessRuleRecord
            {
                AuthorityHash = foreign,
                TenantId = Tenant,
                RuleId = ":countries",
                Kind = "countries",
                RuleJson = AccessPolicyJson.Countries(Countries(["IT"])),
                Version = 1,
                UpdatedUtcTicks = Start.UtcTicks,
            }
        );
        // Another tenant of this authority with the same ids.
        await store.PutZoneAsync(
            "tenant-2",
            TenantZone("office", "203.0.114.0/24"),
            f.ByStaff,
            default
        );
        await store.PutRuleAsync("tenant-2", Shared(), f.ByStaff, default);
        await store.PutCountriesAsync(
            "tenant-2",
            Countries(["DE"]),
            f.ByStaff,
            default
        );

        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.113.0/24"),
            f.ByStaff,
            default
        );
        await store.PutRuleAsync(Tenant, Shared(), f.ByStaff, default);
        await store.PutCountriesAsync(
            Tenant,
            Countries(["FR"]),
            f.ByStaff,
            default
        );
        AccessTenantPolicy policy = await store.GetTenantPolicyAsync(
            Tenant,
            default
        );
        Assert.Equal(
            ["203.0.113.0/24"],
            [.. Assert.Single(policy.Zones).Zone.Networks]
        );
        Assert.Equal("shared", Assert.Single(policy.Rules).Id);
        Assert.Equal(["FR"], [.. policy.Countries!.DenyCountries]);

        // The other authority's block is neither listed nor replaced.
        Assert.Empty(await store.ListBlocksAsync(default));
        await store.PutBlockAsync(
            new SourceBlock(
                "scanner",
                ["203.0.113.7"],
                "ours",
                Start.AddDays(1)
            ),
            f.ByStaff,
            default
        );
        Assert.Equal(
            "ours",
            Assert.Single(await store.ListBlocksAsync(default)).Reason
        );
        Assert.True(
            await store.DeleteBlockAsync("scanner", f.ByStaff, default)
        );
        Assert.False(
            await store.DeleteBlockAsync("scanner", f.ByStaff, default)
        );
        NetworkZoneRecord kept = Assert.Single(await f.ZoneRowsAsync(), row =>
            row.Kind == "block"
        );
        Assert.Equal(
            (foreign, "foreign", 1L),
            (kept.AuthorityHash, kept.Reason, kept.Version)
        );

        // A source change moves only this tenant's hash row.
        string firstHash = "a".PadRight(64, 'a');
        string secondHash = "b".PadRight(64, 'b');
        ImmutableArray<TenantNetworkZone> zones =
        [
            TenantZone("remote", "203.0.116.0/24"),
        ];
        Assert.True(
            await store.RecordSourceSnapshotAsync(
                "tenant-2",
                zones,
                firstHash,
                default
            )
        );
        Assert.True(
            await store.RecordSourceSnapshotAsync(
                Tenant,
                zones,
                firstHash,
                default
            )
        );
        AccessRuleRecord foreignHash = f.RuleRow(
            ":source-hash",
            AccessPolicyJson.SourceHash(firstHash, [])
        );
        foreignHash.AuthorityHash = foreign;
        foreignHash.Kind = "source-hash";
        await f.AddRowsAsync(foreignHash);
        Assert.True(
            await store.RecordSourceSnapshotAsync(
                Tenant,
                zones,
                secondHash,
                default
            )
        );
        Assert.Equal(
            [
                (f.Authority, Tenant, secondHash, 2L),
                (f.Authority, "tenant-2", firstHash, 1L),
                (foreign, Tenant, firstHash, 1L),
            ],
            (await f.RuleRowsAsync("source-hash"))
                .Select(row =>
                    (
                        row.AuthorityHash,
                        row.TenantId,
                        AccessPolicyJson.ReadSourceHash(row.RuleJson),
                        row.Version
                    )
                )
                .OrderBy(row => row.AuthorityHash == f.Authority ? 0 : 1)
                .ThenBy(row => row.TenantId, StringComparer.Ordinal)
        );
    }

    // The claim row cannot be inserted: three attempts, then the write
    // fails and leaves nothing behind.
    [Fact]
    public async Task AClaimThatNeverSettlesFailsAfterThreeAttempts()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        await SqlAsync(
            f,
            "CREATE TRIGGER no_claim BEFORE INSERT ON authentication_access_rules "
                + "WHEN NEW.RuleId = ':lock' BEGIN SELECT RAISE(ABORT, 'no claim'); END"
        );
        f.LogCommands = true;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                store.PutZoneAsync(
                    Tenant,
                    TenantZone("office", "203.0.113.0/24"),
                    f.ByStaff,
                    limit.Token
                )
            );

        Assert.Equal("The access policy claim did not settle.", error.Message);
        Assert.Equal(
            3,
            f.Commands.Count(command =>
                command.Contains(RuleInsert, StringComparison.Ordinal)
            )
        );
        Assert.Empty(await f.ZoneRowsAsync());
        Assert.Empty(await f.EventsAsync());
    }

    // When the transaction is gone the rollback to the savepoint fails too;
    // the insert error is what the caller and its execution strategy see.
    [Fact]
    public async Task AClaimWhoseSavepointCannotBeRestoredRethrowsTheInsertError()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        await SqlAsync(
            f,
            "CREATE TRIGGER no_claim BEFORE INSERT ON authentication_access_rules "
                + "WHEN NEW.RuleId = ':lock' BEGIN SELECT RAISE(ABORT, 'no claim'); END"
        );
        f.FailSavepointRollback = true;

        await Assert.ThrowsAnyAsync<DbUpdateException>(() =>
            store.PutZoneAsync(
                Tenant,
                TenantZone("office", "203.0.113.0/24"),
                f.ByStaff,
                default
            )
        );
        f.FailSavepointRollback = false;
        Assert.Empty(await f.ZoneRowsAsync());
    }

    // The first hash row cannot be inserted: four attempts, then the error.
    [Fact]
    public async Task ASourceHashThatCannotBeInsertedFailsAfterFourAttempts()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        await SqlAsync(
            f,
            "CREATE TRIGGER no_hash BEFORE INSERT ON authentication_access_rules "
                + "WHEN NEW.RuleId = ':source-hash' BEGIN SELECT RAISE(ABORT, 'no hash'); END"
        );
        int before = f.Creates;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        await Assert.ThrowsAnyAsync<DbUpdateException>(() =>
            store.RecordSourceSnapshotAsync(
                Tenant,
                [TenantZone("remote", "203.0.113.0/24")],
                "a".PadRight(64, 'a'),
                limit.Token
            )
        );

        // Three contexts a round: the read and the write transaction.
        Assert.Equal(4 * 3, f.Creates - before);
        Assert.Empty(await f.EventsAsync());
    }

    // The hash row never moves, as when another node always wins: four
    // rounds, then nothing was audited by this call.
    [Fact]
    public async Task ASourceHashThatNeverMovesGivesUpAfterFourRounds()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        Assert.True(
            await store.RecordSourceSnapshotAsync(
                Tenant,
                [TenantZone("remote", "203.0.113.0/24")],
                "a".PadRight(64, 'a'),
                default
            )
        );
        await SqlAsync(
            f,
            "CREATE TRIGGER stuck_hash BEFORE UPDATE ON authentication_access_rules "
                + "WHEN OLD.RuleId = ':source-hash' BEGIN SELECT RAISE(IGNORE); END"
        );
        int before = f.Creates;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        Assert.False(
            await store.RecordSourceSnapshotAsync(
                Tenant,
                [TenantZone("remote", "203.0.114.0/24")],
                "b".PadRight(64, 'b'),
                limit.Token
            )
        );

        Assert.Equal(4 * 3, f.Creates - before);
        Assert.Single(await f.EventsAsync());
    }

    // The source's own token is cancelled when its second is over, even
    // while the wait on it has not given up yet.
    [Fact]
    public async Task ASourceIsCancelledAtTheEndOfItsBudget()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        CancellationToken seen = default;
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            source: new TokenSource(
                (_, token) =>
                {
                    seen = token;
                    return new(Never(token));
                }
            ),
            time: new LateTimers()
        );

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            store.ReadSourceAsync(Tenant, default)
        );
        Assert.True(seen.IsCancellationRequested);
    }

    // A source that cancels itself has failed; only the caller's own
    // cancellation is not a failure.
    [Fact]
    public async Task ASourceThatCancelsItselfLeavesARuleWriteUnavailable()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            source: new TokenSource(
                (_, _) => throw new OperationCanceledException()
            )
        );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                store.PutRuleAsync(
                    Tenant,
                    Rule("fresh", AccessOutcome.Deny, AccessPoint.StepUp),
                    f.ByStaff,
                    default
                )
            );
        Assert.Equal("Authentication.AccessPolicyUnavailable", error.Code);
    }

    [Fact]
    public async Task ASourceThatFailsAfterTheCallerCancelledLeavesARuleWriteUnavailable()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        using var caller = new CancellationTokenSource();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(
            source: new TokenSource((_, _) => throw CancelThenFail(caller))
        );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                store.PutRuleAsync(
                    Tenant,
                    Rule("fresh", AccessOutcome.Deny, AccessPoint.StepUp),
                    f.ByStaff,
                    caller.Token
                )
            );
        Assert.Equal("Authentication.AccessPolicyUnavailable", error.Code);
    }

    private static AccessRule Shared() =>
        Rule("shared", AccessOutcome.Deny, AccessPoint.StepUp);

    // The source fails on its own after the caller cancelled, before it
    // returns a task.
    private static InvalidOperationException CancelThenFail(
        CancellationTokenSource caller
    )
    {
        caller.Cancel();
        return new InvalidOperationException("down");
    }

    private static async Task SqlAsync(AccessStoreFixture f, string sql)
    {
        await using AccessStoreContext context = f.CreateDbContext();
        await context.Database.ExecuteSqlRawAsync(sql);
    }

    private static async Task<ImmutableArray<TenantNetworkZone>?> Never(
        CancellationToken cancellationToken
    )
    {
        await Task.Delay(Timeout.Infinite, cancellationToken);
        return null;
    }

    // Where the database ignores the case, a write that meets the rows of the
    // other tenant is refused; elsewhere the two tenants have their own rows.
    private static async Task ExactAsync(bool server)
    {
        const string other = "TENANT-1";
        await using var f = new AccessStoreFixture(server)
        {
            IgnoreCase = !server,
        };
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
            Rule("fresh", AccessOutcome.Deny, AccessPoint.StepUp),
            f.ByStaff,
            default
        );
        await store.PutCountriesAsync(
            Tenant,
            Countries(deny: ["DE"]),
            f.ByStaff,
            default
        );
        await store.PutTenantSettingsAsync(
            Tenant,
            new AccessTenantSettings(true),
            f.ByStaff,
            default
        );
        Assert.True(
            await store.RecordSourceSnapshotAsync(Tenant, [], "hash", default)
        );

        if (!server || TestServer.UsesSqlServer)
        {
            foreach (
                Func<Task> call in (Func<Task>[])
                    [
                        // Fewer rules and no error would open the tenant.
                        () => store.GetTenantPolicyAsync(other, default),
                        () => store.GetTenantSettingsAsync(other, default),
                        () =>
                            store.DeleteZoneAsync(
                                other,
                                "office",
                                f.ByStaff,
                                default
                            ),
                        () =>
                            store.DeleteRuleAsync(
                                other,
                                "fresh",
                                f.ByStaff,
                                default
                            ),
                        () =>
                            store.PutTenantSettingsAsync(
                                other,
                                new AccessTenantSettings(false),
                                f.ByStaff,
                                default
                            ),
                        () =>
                            store.PutCountriesAsync(
                                other,
                                Countries(deny: ["FR"]),
                                f.ByStaff,
                                default
                            ),
                        () =>
                            store.RecordSourceSnapshotAsync(
                                other,
                                [],
                                "next",
                                default
                            ),
                    ]
            )
            {
                Assert.Equal(
                    "Authentication.AccessPolicyUnavailable",
                    (
                        await Assert.ThrowsAsync<StrongAuthenticationException>(
                            call
                        )
                    ).Code
                );
            }
        }
        else
        {
            AccessTenantPolicy read = await store.GetTenantPolicyAsync(
                other,
                default
            );
            Assert.Empty(read.Zones);
            Assert.Empty(read.Rules);
        }

        AccessTenantPolicy kept = await store.GetTenantPolicyAsync(
            Tenant,
            default
        );
        Assert.Equal("office", Assert.Single(kept.Zones).Zone.Id);
        Assert.Equal("fresh", Assert.Single(kept.Rules).Id);
        Assert.Equal("DE", Assert.Single(kept.Countries!.DenyCountries));
        Assert.True(kept.AcceptRelaxations);
        Assert.False(
            await store.RecordSourceSnapshotAsync(Tenant, [], "hash", default)
        );
    }

    // Timers fire two seconds late, so a wait on this clock outlasts the
    // source's own budget.
    private sealed class LateTimers : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() =>
            AccessPolicyTestSupport.Now;

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        ) =>
            TimeProvider.System.CreateTimer(
                callback,
                state,
                dueTime == Timeout.InfiniteTimeSpan
                    ? dueTime
                    : dueTime + TimeSpan.FromSeconds(2),
                period
            );
    }

    private sealed class TokenSource(
        Func<
            string,
            CancellationToken,
            ValueTask<ImmutableArray<TenantNetworkZone>?>
        > read
    ) : IAccessZoneSource
    {
        public ValueTask<ImmutableArray<TenantNetworkZone>?> GetZonesAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => read(tenantId, cancellationToken);
    }
}
