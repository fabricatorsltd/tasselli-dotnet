using System.Collections.Concurrent;
using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;
using AuditRow = (
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditRecord Event,
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditAccessRecord Detail
);

namespace Tasselli.Integrations.Tests;

// The per-tenant policy cache behind IAccessTenantSnapshots: what it serves,
// when it reloads and every way it fails closed.
public sealed class AccessTenantSnapshotTests
{
    private const string Tenant = AccessStoreFixture.Tenant;

    private static DateTimeOffset Start => AccessPolicyTestSupport.Now;

    [Fact]
    public Task SqliteASnapshotIsServedForThirtySecondsThenReloaded() =>
        CacheAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresASnapshotIsServedForThirtySecondsThenReloaded() =>
        CacheAsync(postgres: true);

    [Fact]
    public Task SqliteAFailedStoreReadFailsTheTenantClosedAtOnce() =>
        StoreDownAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAFailedStoreReadFailsTheTenantClosedAtOnce() =>
        StoreDownAsync(postgres: true);

    [Fact]
    public Task SqliteADanglingReferenceFailsTheTenantClosed() =>
        DanglingAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresADanglingReferenceFailsTheTenantClosed() =>
        DanglingAsync(postgres: true);

    [Fact]
    public Task SqliteCountryListsWithoutAResolverFailTheTenantClosed() =>
        CountriesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresCountryListsWithoutAResolverFailTheTenantClosed() =>
        CountriesAsync(postgres: true);

    [Fact]
    public Task SqliteASourceReplacesTheStoredZonesAndIsAuditedOnce() =>
        SourceAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresASourceReplacesTheStoredZonesAndIsAuditedOnce() =>
        SourceAsync(postgres: true);

    [Fact]
    public Task SqliteASourceFailureKeepsTheLastGoodSnapshotForFiveMinutes() =>
        SourceFailureAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresASourceFailureKeepsTheLastGoodSnapshotForFiveMinutes() =>
        SourceFailureAsync(postgres: true);

    [Fact]
    public Task SqliteAWriteOnThisNodeAppliesToTheNextRead() =>
        WriteAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAWriteOnThisNodeAppliesToTheNextRead() =>
        WriteAsync(postgres: true);

    // The commit lands and its acknowledgement is lost: the caller sees a
    // failure, the next read sees the policy.
    [Fact]
    public async Task AWriteWhoseCommitLostItsAcknowledgementApplies()
    {
        var commit = new FailingCommit();
        await using var f = new AccessStoreFixture(false, interceptors: commit);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(
            f,
            store: store
        );
        Assert.Empty((await snapshots.GetAsync(Tenant, default))!.Zones);

        commit.Arm(afterCommit: true);
        await Assert.ThrowsAsync<TransientCommitException>(() =>
            store.PutZoneAsync(
                Tenant,
                TenantZone("banned", "203.0.113.0/24", deny: true),
                f.ByStaff,
                default
            )
        );

        Assert.Single((await snapshots.GetAsync(Tenant, default))!.Zones);
    }

    // A case-insensitive collation stores one tenant for two spellings, so a
    // write of one ends the snapshot of the other. SQLite keeps them apart:
    // the change another node made to the other spelling shows the reload.
    [Fact]
    public async Task AWriteEndsTheSnapshotOfEveryCaseOfTheId()
    {
        const string upper = "TENANT-1";
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(
            f,
            store: store
        );
        AccessTenantSnapshot? cached = await snapshots.GetAsync(upper, default);
        await PutAsync(f.Store(), upper);
        Assert.Same(cached, await snapshots.GetAsync(upper, default));

        await PutAsync(store, Tenant);

        Assert.Single((await snapshots.GetAsync(upper, default))!.Zones);

        Task PutAsync(
            EfAccessPolicyStore<AccessStoreContext> node,
            string tenant
        ) =>
            node.PutZoneAsync(
                tenant,
                TenantZone("banned", "203.0.113.0/24", deny: true),
                f.ByStaff,
                default
            );
    }

    // The read fails after a command timeout. Who waited for it gets its
    // answer, and the store is asked again two seconds after it failed.
    [Fact]
    public async Task AFailedStoreReadIsRememberedFromItsEnd()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        var clock = new ManualClock { Now = Start };
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = new(
            f.Store(),
            f.Host,
            null,
            clock
        );
        f.Failure = () =>
        {
            clock.Advance(TimeSpan.FromSeconds(30));
            return new TimeoutException();
        };
        int before = f.Creates;

        Assert.Null(await snapshots.GetAsync(Tenant, default));
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        clock.Advance(TimeSpan.FromTicks(TimeSpan.TicksPerSecond * 2 - 1));
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        Assert.Equal(1, f.Creates - before);

        f.Failure = null;
        clock.Advance(TimeSpan.FromTicks(1));
        Assert.NotNull(await snapshots.GetAsync(Tenant, default));
    }

    // The caller leaves while its read runs, and the read fails with an error
    // that is no cancellation. Who waited for it reads for itself, and so does
    // a caller that comes right after.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailureOfACallerThatLeftIsNotRemembered(bool sourced)
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        using var caller = new CancellationTokenSource();
        Task<AccessTenantSnapshot?>? waiting = null;
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = null!;
        Exception? Leave()
        {
            if (waiting is not null)
            {
                return null;
            }
            waiting = snapshots.GetAsync(Tenant, default).AsTask();
            caller.Cancel();
            return new InvalidOperationException("cancelled by the user");
        }
        snapshots = Snapshots(
            f,
            sourced
                ? new FakeSource(
                    (_, _) =>
                        Leave() is { } failure
                            ? throw failure
                            : Result([TenantZone("remote", "203.0.114.0/24")])
                )
                : null
        );
        f.Failure = sourced ? null : Leave;

        Assert.Null(await snapshots.GetAsync(Tenant, caller.Token));

        Assert.NotNull(await waiting!);
        Assert.NotNull(await snapshots.GetAsync(Tenant, default));
    }

    // The last good snapshot answers the caller that left, and the next one
    // still asks the source.
    [Fact]
    public async Task AFailureOfACallerThatLeftDoesNotKeepTheOldSnapshot()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        using var caller = new CancellationTokenSource();
        bool leaves = false;
        InvalidOperationException Leave()
        {
            caller.Cancel();
            return new("cancelled by the user");
        }
        var source = new FakeSource(
            (_, _) =>
                leaves
                    ? throw Leave()
                    : Result([TenantZone("remote", "203.0.114.0/24")])
        );
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(
            f,
            source
        );
        AccessTenantSnapshot? good = await snapshots.GetAsync(Tenant, default);
        f.Clock.Now = Start.AddSeconds(31);

        leaves = true;
        Assert.Same(good, await snapshots.GetAsync(Tenant, caller.Token));
        leaves = false;

        AccessTenantSnapshot? next = await snapshots.GetAsync(Tenant, default);
        Assert.NotNull(next);
        Assert.NotSame(good, next);
        Assert.Equal(3, source.Calls);
    }

    // The read waits for a lock on the server when its caller leaves. The SQL
    // Server driver then throws an error that is no cancellation, the case
    // that must not be remembered. Npgsql throws a cancellation, which was
    // never remembered: there the test only shows that it still is not.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresACancelledReadIsNotRemembered()
    {
        await using var f = new AccessStoreFixture(true);
        await f.InitializeAsync();
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(f);
        using var guard = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        using var caller = new CancellationTokenSource();
        await using AccessStoreContext holder = f.CreateDbContext();
        await using IDbContextTransaction held =
            await holder.Database.BeginTransactionAsync(guard.Token);
        // Also stops the readers of row versions.
        await holder.Database.ExecuteSqlRawAsync(
            TestServer.UsesSqlServer
                ? "ALTER TABLE authentication_network_zones ADD probe int NULL"
                : "LOCK TABLE authentication_network_zones IN ACCESS EXCLUSIVE MODE",
            guard.Token
        );
        Task<AccessTenantSnapshot?> read = snapshots
            .GetAsync(Tenant, caller.Token)
            .AsTask();
        await using AccessStoreContext monitor = f.CreateDbContext();
        while (
            await monitor
                .Database.SqlQueryRaw<int>(
                    TestServer.UsesSqlServer
                        ? "SELECT COUNT(*) AS [Value] FROM sys.dm_exec_requests WHERE database_id = DB_ID() AND blocking_session_id <> 0"
                        : "SELECT COUNT(*)::int AS \"Value\" FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
                .SingleAsync(guard.Token) == 0
        )
        {
            await Task.Delay(20, guard.Token);
        }

        await caller.CancelAsync();
        var limit = TimeSpan.FromMinutes(2);
        if (TestServer.UsesSqlServer)
        {
            Assert.Null(await read.WaitAsync(limit));
        }
        else
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                read.WaitAsync(limit)
            );
        }
        await held.RollbackAsync(guard.Token);

        Assert.NotNull(await snapshots.GetAsync(Tenant, guard.Token));
    }

    // The load reads the stored policy, then waits for the source; a write
    // commits meanwhile. The caller that waited gets the policy it read, and
    // the next one does not.
    [Fact]
    public async Task ALoadThatBeganBeforeAWriteIsNotKept()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        var reading = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        var source = new FakeSource(
            async (_, _) =>
            {
                reading.TrySetResult();
                await release.Task;
                return [TenantZone("remote", "203.0.114.0/24")];
            }
        );
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(source: source);
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(
            f,
            store: store
        );

        Task<AccessTenantSnapshot?> before = snapshots
            .GetAsync(Tenant, default)
            .AsTask();
        await reading.Task;
        await store.PutCountriesAsync(
            Tenant,
            Countries(deny: ["DE"]),
            f.ByStaff,
            default
        );
        // Queued behind the load, after the write.
        Task<AccessTenantSnapshot?> after = snapshots
            .GetAsync(Tenant, default)
            .AsTask();
        release.SetResult();

        Assert.Null((await before)!.Countries);
        Assert.Equal(
            "DE",
            Assert.Single((await after)!.Countries!.DenyCountries)
        );
        Assert.Same(await after, await snapshots.GetAsync(Tenant, default));
        Assert.Equal(2, source.Calls);
    }

    // The write ends the snapshot as its 30 seconds would: a source that is
    // down then still falls back to the last good one.
    [Fact]
    public async Task AWriteWhileTheSourceIsDownKeepsTheLastGoodSnapshot()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        bool down = false;
        var source = new FakeSource(
            (_, _) =>
                down
                    ? throw new InvalidOperationException("down")
                    : Result([TenantZone("remote", "203.0.114.0/24")])
        );
        EfAccessPolicyStore<AccessStoreContext> store = f.Store(source: source);
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(
            f,
            store: store
        );
        AccessTenantSnapshot? good = await snapshots.GetAsync(Tenant, default);
        Assert.NotNull(good);

        down = true;
        await store.PutCountriesAsync(
            Tenant,
            Countries(deny: ["DE"]),
            f.ByStaff,
            default
        );
        Assert.Same(good, await snapshots.GetAsync(Tenant, default));
        Assert.Same(good, await snapshots.GetAsync(Tenant, default));
        Assert.Equal(2, source.Calls);
        f.Clock.Now = Start.AddMinutes(5).AddSeconds(1);
        Assert.Null(await snapshots.GetAsync(Tenant, default));
    }

    [Fact]
    public async Task ATenantIdThatIsNotValidIsNullWithoutARead()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(f);
        int before = f.Creates;

        Assert.Null(await snapshots.GetAsync("", default));
        Assert.Null(await snapshots.GetAsync(new string('t', 129), default));
        Assert.Null(
            await snapshots.GetAsync("tenant-1\nforged entry", default)
        );
        Assert.Null(await snapshots.GetAsync("tenant-1\u0000", default));
        Assert.Equal(before, f.Creates);
    }

    [Fact]
    public async Task ASourceThatNeverAnswersIsCutOffAtItsBudget()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        var source = new FakeSource(
            (_, _) =>
                new ValueTask<ImmutableArray<TenantNetworkZone>?>(
                    new TaskCompletionSource<ImmutableArray<TenantNetworkZone>?>().Task
                )
        );
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(
            f,
            source
        );

        long started = Environment.TickCount64;
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        Assert.InRange(
            Environment.TickCount64 - started,
            800,
            (long)
                EfAccessPolicyStore<AccessStoreContext>
                    .SourceBudget
                    .TotalMilliseconds + 4000
        );
        Assert.Equal(1, source.Calls);
    }

    // Every boundary of the cache is exact: a snapshot is fresh for less
    // than 30 seconds, a failed refresh is retried after 30 seconds, and a
    // kept snapshot lives up to and including its fifth minute.
    [Fact]
    public async Task TheCacheInstantsAreExact()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        bool down = false;
        var source = new FakeSource(
            (_, _) =>
                down
                    ? throw new InvalidOperationException("down")
                    : Result([TenantZone("remote", "203.0.114.0/24")])
        );
        var clock = new ManualClock { Now = Start };
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = new(
            f.Store(source: source),
            f.Host,
            null,
            clock
        );

        Assert.NotNull(await snapshots.GetAsync(Tenant, default));
        clock.Now = Start.AddSeconds(30);
        AccessTenantSnapshot? good = await snapshots.GetAsync(Tenant, default);
        Assert.NotNull(good);
        Assert.Equal(2, source.Calls);
        DateTimeOffset goodAt = clock.Now;

        down = true;
        // The failed refresh keeps the snapshot and is retried 30 seconds
        // later, not before.
        clock.Now = goodAt.AddSeconds(30);
        Assert.Same(good, await snapshots.GetAsync(Tenant, default));
        Assert.Equal(3, source.Calls);
        clock.Now = goodAt.AddSeconds(40);
        Assert.Same(good, await snapshots.GetAsync(Tenant, default));
        Assert.Equal(3, source.Calls);
        clock.Now = goodAt.AddSeconds(60);
        Assert.Same(good, await snapshots.GetAsync(Tenant, default));
        Assert.Equal(4, source.Calls);

        // At exactly five minutes the snapshot is still kept, and served.
        clock.Now = goodAt.AddMinutes(4).AddSeconds(30);
        Assert.Same(good, await snapshots.GetAsync(Tenant, default));
        Assert.Equal(5, source.Calls);
        clock.Now = goodAt.AddMinutes(5);
        Assert.Same(good, await snapshots.GetAsync(Tenant, default));
        Assert.Equal(6, source.Calls);
        Assert.Same(good, await snapshots.GetAsync(Tenant, default));
        Assert.Equal(6, source.Calls);
    }

    // The store is read once, and a second time only when the first read
    // does not validate (a writer between the two queries).
    [Fact]
    public async Task OnlyAnInvalidFirstReadIsReadAgain()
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
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(
            f,
            store: store
        );

        int before = f.Creates;
        Assert.NotNull(await snapshots.GetAsync(Tenant, default));
        Assert.Equal(1, f.Creates - before);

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
        f.Clock.Now = Start.AddSeconds(31);
        before = f.Creates;
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        Assert.Equal(2, f.Creates - before);
    }

    [Fact]
    public async Task EitherCountryListAloneNeedsAResolver()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        await store.PutCountriesAsync(
            Tenant,
            Countries(deny: ["DE"]),
            f.ByStaff,
            default
        );
        await store.PutCountriesAsync(
            "tenant-2",
            Countries(allowOnly: ["IT"]),
            f.ByStaff,
            default
        );

        EfAccessTenantSnapshots<AccessStoreContext> blind = Snapshots(
            f,
            resolver: false
        );
        Assert.Null(await blind.GetAsync(Tenant, default));
        Assert.Null(await blind.GetAsync("tenant-2", default));
        Assert.NotNull(await blind.GetAsync("tenant-3", default));
    }

    [Fact]
    public async Task EachFailureIsLoggedWithItsReason()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        ImmutableArray<TenantNetworkZone>? answer = null;
        Exception? failure = null;
        var source = new FakeSource(
            (_, _) =>
                failure is not null
                    ? throw failure
                    : new ValueTask<ImmutableArray<TenantNetworkZone>?>(answer)
        );
        var logs = new ListLogger();
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = new(
            f.Store(source: source),
            f.Host,
            null,
            f.Clock,
            logs
        );

        // A tenant id that is not valid is no failure of the store.
        Assert.Null(await snapshots.GetAsync("", default));
        Assert.Empty(logs.Entries);

        Assert.Null(await snapshots.GetAsync(Tenant, default));
        failure = new InvalidOperationException("down");
        f.Clock.Now = f.Clock.Now.AddSeconds(6);
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        failure = null;
        answer = ImmutableArray.Create(TenantZone("remote", "0.0.0.0/0"));
        f.Clock.Now = f.Clock.Now.AddSeconds(6);
        Assert.Null(await snapshots.GetAsync(Tenant, default));

        Assert.Equal(3, logs.Entries.Count);
        Assert.All(logs.Entries, entry =>
            Assert.Equal(LogLevel.Error, entry.Level)
        );
        Assert.Contains(
            "(the source answered null or default)",
            logs.Entries[0].Message,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "(the source failed with InvalidOperationException)",
            logs.Entries[1].Message,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "(the snapshot is not valid)",
            logs.Entries[2].Message,
            StringComparison.Ordinal
        );
    }

    // Only the caller's own cancellation escapes; any other error, an
    // OperationCanceledException of the store or the source included, fails
    // the tenant closed, and a failed audit does not fail the snapshot.
    [Fact]
    public async Task OnlyTheCallersCancellationEscapesALoad()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        Func<CancellationTokenSource, Exception>? sourceFailure = null;
        CancellationTokenSource? caller = null;
        var source = new FakeSource(
            (_, _) =>
                sourceFailure is not null
                    ? throw sourceFailure(caller!)
                    : Result([TenantZone("remote", "203.0.114.0/24")])
        );
        EfAccessTenantSnapshots<AccessStoreContext> plain = Snapshots(f);
        EfAccessTenantSnapshots<AccessStoreContext> sourced = Snapshots(
            f,
            source
        );
        async Task<AccessTenantSnapshot?> LoadAsync(
            EfAccessTenantSnapshots<AccessStoreContext> snapshots,
            string tenantId
        )
        {
            using var cancellation = new CancellationTokenSource();
            caller = cancellation;
            return await snapshots.GetAsync(tenantId, cancellation.Token);
        }

        // The store read.
        f.Failure = () => new OperationCanceledException();
        Assert.Null(await LoadAsync(plain, "tenant-a"));
        f.Failure = () =>
        {
            caller!.Cancel();
            return new InvalidOperationException("down");
        };
        Assert.Null(await LoadAsync(plain, "tenant-b"));
        f.Failure = null;

        // The source read.
        sourceFailure = _ => new OperationCanceledException();
        Assert.Null(await LoadAsync(sourced, "tenant-c"));
        sourceFailure = cancellation =>
        {
            cancellation.Cancel();
            return new InvalidOperationException("down");
        };
        Assert.Null(await LoadAsync(sourced, "tenant-d"));
        sourceFailure = null;

        // The audit of a good source snapshot: the second context of the
        // load is the audit's read.
        int creates = 0;
        f.Failure = () =>
            ++creates == 2 ? new OperationCanceledException() : null;
        Assert.NotNull(await LoadAsync(sourced, "tenant-e"));
        creates = 0;
        f.Failure = () =>
        {
            if (++creates != 2)
            {
                return null;
            }
            caller!.Cancel();
            return new InvalidOperationException("down");
        };
        Assert.NotNull(await LoadAsync(sourced, "tenant-f"));
        f.Failure = null;
    }

    // Two reloads of one tenant in a row: the first gives the gate back.
    [Fact]
    public async Task AReloadReleasesTheTenantForTheNext()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(f);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        f.Down = true;

        Assert.Null(await snapshots.GetAsync(Tenant, limit.Token));
        f.Clock.Now = f.Clock.Now.AddSeconds(3);
        Assert.Null(await snapshots.GetAsync(Tenant, limit.Token));
    }

    // Above 1024 tenants a load drops those idle for more than 10 minutes,
    // except one being loaded.
    [Fact]
    public async Task IdleTenantsArePrunedAboveTheLimit()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        var clock = new ManualClock { Now = Start };
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = new(
            f.Store(),
            f.Host,
            null,
            clock
        );
        System.Collections.ICollection entries = Entries(snapshots);
        f.Down = true;

        for (int i = 0; i < 1023; i++)
        {
            await snapshots.GetAsync("idle-" + i, default);
        }
        clock.Now = Start.AddMinutes(10).AddSeconds(1);
        await snapshots.GetAsync("edge", default);
        Assert.Equal(1024, entries.Count);

        // The idle tenants go; one idle for exactly 10 minutes stays.
        clock.Now = clock.Now.AddMinutes(10);
        await snapshots.GetAsync("last", default);
        Assert.Equal(2, entries.Count);
    }

    [Fact]
    public async Task ADanglingReferenceUnderASourceRaisesTheSignal()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        await f.AddRowsAsync(GhostRule(f));
        var signals = new RecordingSignalWriter();
        var source = new FakeSource((_, _) => Result([]));
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = new(
            f.Store(source: source),
            f.Host,
            null,
            f.Clock,
            null,
            signals
        );

        Assert.Null(await snapshots.GetAsync(Tenant, default));

        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("tasselli.access.zone.dangling", signal.Rule);
        Assert.Equal("t:tenant-1", signal.PlacementKey);
        Assert.Equal(
            "A tenant rule references a zone that no longer resolves.",
            signal.Detail
        );
    }

    // A dangling signal the writer refused or threw on is not remembered,
    // so the next reload in the same hour tries it again.
    [Fact]
    public async Task AnUnwrittenDanglingSignalIsTriedAgainWithinTheHour()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        await f.AddRowsAsync(GhostRule(f));
        var refused = new RecordingSignalWriter { Full = true };
        var throwing = new ThrowOnceSignals();
        EfAccessTenantSnapshots<AccessStoreContext> a = new(
            f.Store(),
            f.Host,
            null,
            f.Clock,
            null,
            refused
        );
        EfAccessTenantSnapshots<AccessStoreContext> b = new(
            f.Store(),
            f.Host,
            null,
            f.Clock,
            null,
            throwing
        );

        Assert.Null(await a.GetAsync(Tenant, default));
        Assert.Null(await b.GetAsync(Tenant, default));
        Assert.Empty(refused.Signals);
        Assert.Empty(throwing.Signals);
        refused.Full = false;
        f.Clock.Now = Start.AddSeconds(31);
        Assert.Null(await a.GetAsync(Tenant, default));
        Assert.Null(await b.GetAsync(Tenant, default));

        Assert.Single(refused.Signals);
        Assert.Single(throwing.Signals);
    }

    // The tenants signalled in an earlier hour are forgotten only once more
    // than 1024 are held; the current hour's stay.
    [Fact]
    public async Task DanglingTenantsOfEarlierHoursArePrunedAboveTheLimit()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        await f.AddRowsAsync(GhostRule(f));
        long hour = Start.UtcTicks;
        long earlier = hour - TimeSpan.TicksPerHour;
        async Task<ConcurrentDictionary<string, long>> Signal(
            int old,
            bool current
        )
        {
            EfAccessTenantSnapshots<AccessStoreContext> snapshots = new(
                f.Store(),
                f.Host,
                null,
                f.Clock,
                null,
                new RecordingSignalWriter()
            );
            ConcurrentDictionary<string, long> dangling = Dangling(snapshots);
            for (int i = 0; i < old; i++)
            {
                dangling["old-" + i] = earlier;
            }
            if (current)
            {
                dangling["current"] = hour;
            }
            Assert.Null(await snapshots.GetAsync(Tenant, default));
            return dangling;
        }

        Assert.Equal(2, (await Signal(1, false)).Count);
        Assert.Equal(1025, (await Signal(1024, false)).Count);
        Assert.Equal(
            ["current", Tenant],
            (await Signal(1025, true)).Keys.Order(StringComparer.Ordinal)
        );
    }

    private static AccessRuleRecord GhostRule(AccessStoreFixture f) =>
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
        );

    private static ConcurrentDictionary<string, long> Dangling(
        EfAccessTenantSnapshots<AccessStoreContext> snapshots
    ) =>
        (ConcurrentDictionary<string, long>)
            typeof(EfAccessTenantSnapshots<AccessStoreContext>)
                .GetField(
                    "_dangling",
                    System.Reflection.BindingFlags.Instance
                        | System.Reflection.BindingFlags.NonPublic
                )!
                .GetValue(snapshots)!;

    private static async Task CacheAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(
            f,
            store: store
        );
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
        await store.PutRuleAsync(
            Tenant,
            Rule(
                "from-hq",
                AccessOutcome.RequireMultiFactor,
                AccessPoint.StepUp,
                ZoneCondition.InsideZone,
                "hq"
            ),
            f.ByStaff,
            default
        );

        AccessTenantSnapshot? first = await snapshots.GetAsync(Tenant, default);
        Assert.NotNull(first);
        Assert.Equal(Tenant, first.TenantId);
        Assert.Equal(["office"], first.Zones.Select(z => z.Zone.Id));
        Assert.Equal(
            ["from-hq", "office-only"],
            first.Rules.Select(r => r.Id).Order()
        );
        Assert.Null(first.Countries);

        // A change another node made after the load is not seen inside the 30
        // seconds.
        await f.Store().DeleteRuleAsync(Tenant, "from-hq", f.ByStaff, default);
        int reads = f.Creates;
        f.Clock.Now = Start.AddSeconds(29);
        Assert.Same(first, await snapshots.GetAsync(Tenant, default));
        Assert.Equal(reads, f.Creates);
        Assert.Same(first, await snapshots.GetAsync(Tenant, default));

        f.Clock.Now = Start.AddSeconds(31);
        AccessTenantSnapshot? second = await snapshots.GetAsync(
            Tenant,
            default
        );
        Assert.NotSame(first, second);
        Assert.Equal(["office-only"], second!.Rules.Select(r => r.Id));
        Assert.True(f.Creates > reads);

        // One tenant's snapshot is another's empty one.
        AccessTenantSnapshot? other = await snapshots.GetAsync(
            "tenant-2",
            default
        );
        Assert.Empty(other!.Zones);
        Assert.Empty(other.Rules);
        // The referable host zone is part of every tenant's index.
        Assert.NotNull(other.Index.Find("hq"));
        Assert.Null(other.Index.Find("secret"));
    }

    private static async Task WriteAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(
            f,
            store: store
        );
        EfAccessTenantSnapshots<AccessStoreContext> otherNode = Snapshots(f);
        AccessTenantSnapshot? empty = await snapshots.GetAsync(Tenant, default);
        AccessTenantSnapshot? neighbour = await snapshots.GetAsync(
            "tenant-2",
            default
        );
        AccessTenantSnapshot? remote = await otherNode.GetAsync(
            Tenant,
            default
        );
        Assert.Empty(empty!.Zones);

        // A write that rolls back leaves the policy as it was.
        f.FailCommit = true;
        await Assert.ThrowsAnyAsync<Exception>(() => PutAsync());
        f.FailCommit = false;
        Assert.Empty((await snapshots.GetAsync(Tenant, default))!.Zones);

        await PutAsync();
        TenantNetworkZone zone = Assert.Single(
            (await snapshots.GetAsync(Tenant, default))!.Zones
        );
        Assert.True(zone.Deny);
        // Only that tenant, and only on the node that wrote.
        Assert.Same(neighbour, await snapshots.GetAsync("tenant-2", default));
        Assert.Same(remote, await otherNode.GetAsync(Tenant, default));

        await store.DeleteZoneAsync(Tenant, "banned", f.ByStaff, default);
        Assert.Empty((await snapshots.GetAsync(Tenant, default))!.Zones);

        Task PutAsync() =>
            store.PutZoneAsync(
                Tenant,
                TenantZone("banned", "203.0.113.0/24", deny: true),
                f.ByStaff,
                default
            );
    }

    private static async Task StoreDownAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(f);

        f.Down = true;
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        f.Down = false;
        f.Clock.Now = f.Clock.Now.AddSeconds(3);
        AccessTenantSnapshot? good = await snapshots.GetAsync(Tenant, default);
        Assert.NotNull(good);

        // A good snapshot is not served once its 30 seconds are over and the
        // store cannot be read: the tenant answers 503 until it can.
        f.Clock.Now = Start.AddSeconds(34);
        f.Down = true;
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        f.Down = false;
        f.Clock.Now = f.Clock.Now.AddSeconds(3);
        Assert.NotNull(await snapshots.GetAsync(Tenant, default));
    }

    private static async Task DanglingAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(f);
        EfAccessPolicyStore<AccessStoreContext> store = f.Store();
        await store.PutZoneAsync(
            Tenant,
            TenantZone("office", "203.0.113.0/24"),
            f.ByStaff,
            default
        );
        // The tenant is served first, so a later failure has a stale
        // snapshot it must not fall back to.
        Assert.NotNull(await snapshots.GetAsync(Tenant, default));
        // What a deploy or a direct edit can leave behind: a rule whose zone
        // does not exist, and a rule on a host zone that is not referable.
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
        f.Clock.Now = Start.AddSeconds(31);
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        Assert.NotNull(await snapshots.GetAsync("tenant-2", default));

        // The administrator removes the rule and the tenant answers again.
        Assert.True(
            await store.DeleteRuleAsync(Tenant, "ghost", f.ByStaff, default)
        );
        f.Clock.Now = Start.AddSeconds(62);
        Assert.NotNull(await snapshots.GetAsync(Tenant, default));

        // A host zone that lost TenantReferable in a deploy.
        var narrowed = AccessPolicySnapshot.Create(
            [Zone("hq", "198.51.100.0/24", referable: false)],
            [],
            [],
            null,
            Options(),
            Start
        );
        await f.AddRowsAsync(
            f.RuleRow(
                "from-hq",
                AccessPolicyJson.Rule(
                    Rule(
                        "from-hq",
                        AccessOutcome.Deny,
                        AccessPoint.TenantEntry,
                        ZoneCondition.InsideZone,
                        "hq"
                    )
                )
            )
        );
        Assert.NotNull(await snapshots.GetAsync(Tenant, default));
        EfAccessTenantSnapshots<AccessStoreContext> after = Snapshots(
            f,
            host: narrowed
        );
        Assert.Null(await after.GetAsync(Tenant, default));
    }

    private static async Task CountriesAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        await f.Store()
            .PutCountriesAsync(
                Tenant,
                Countries(["DE"], ["IT"]),
                f.ByStaff,
                default
            );

        Assert.Null(
            await Snapshots(f, resolver: false).GetAsync(Tenant, default)
        );
        AccessTenantSnapshot? resolving = await Snapshots(f)
            .GetAsync(Tenant, default);
        Assert.NotNull(resolving);
        Assert.Equal(["DE"], [.. resolving.Countries!.DenyCountries]);
        Assert.Equal(["IT"], [.. resolving.Countries.AllowOnlyCountries]);
        // Empty lists are no lists, so no resolver is needed.
        await f.Store()
            .PutCountriesAsync(Tenant, Countries(), f.ByStaff, default);
        f.Clock.Now = Start.AddSeconds(31);
        Assert.NotNull(
            await Snapshots(f, resolver: false).GetAsync(Tenant, default)
        );
    }

    private static async Task SourceAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        // A zone the store still holds from before the source is ignored.
        await f.AddRowsAsync(
            new NetworkZoneRecord
            {
                AuthorityHash = f.Authority,
                TenantId = Tenant,
                Kind = "zone",
                ZoneId = "stored",
                DisplayName = "stored",
                Networks = "[\"203.0.113.0/24\"]",
                Version = 1,
                UpdatedUtcTicks = Start.UtcTicks,
            }
        );
        ImmutableArray<TenantNetworkZone> zones =
        [
            TenantZone("remote", "203.0.114.0/24"),
        ];
        var source = new FakeSource((_, _) => Result(zones));
        // The rule names the source's zone, which only the source knows.
        await f.Store(source: source)
            .PutRuleAsync(
                Tenant,
                Rule(
                    "remote-only",
                    AccessOutcome.Deny,
                    AccessPoint.TenantEntry,
                    ZoneCondition.OutsideZone,
                    "t:tenant-1:remote"
                ),
                f.ByStaff,
                default
            );
        EfAccessTenantSnapshots<AccessStoreContext> nodeA = Snapshots(
            f,
            source
        );
        EfAccessTenantSnapshots<AccessStoreContext> nodeB = Snapshots(
            f,
            source
        );

        AccessTenantSnapshot? snapshot = await nodeA.GetAsync(Tenant, default);
        Assert.NotNull(snapshot);
        Assert.Equal(["remote"], snapshot.Zones.Select(z => z.Zone.Id));
        Assert.NotNull(await nodeB.GetAsync(Tenant, default));
        List<AuditRow> events = await f.EventsAsync(
            "Authentication.NetworkZoneChanged"
        );
        AuditRow first = Assert.Single(events);
        Assert.Equal(Tenant, first.Detail.TenantId);
        Assert.Null(first.Detail.ZoneId);
        // The rule change and the first sight are the two events so far.
        Assert.Equal(2, (await f.EventsAsync()).Count);

        // Reloaded on both nodes with the same zones: no new event.
        f.Clock.Now = Start.AddSeconds(31);
        await nodeA.GetAsync(Tenant, default);
        await nodeB.GetAsync(Tenant, default);
        Assert.Equal(2, (await f.EventsAsync()).Count);

        // A change at the source is audited once across the nodes.
        zones =
        [
            TenantZone("remote", "203.0.114.0/24"),
            TenantZone("second", "203.0.115.0/24"),
        ];
        f.Clock.Now = Start.AddSeconds(62);
        await Task.WhenAll(
            nodeA.GetAsync(Tenant, default).AsTask(),
            nodeB.GetAsync(Tenant, default).AsTask()
        );
        Assert.Equal(3, (await f.EventsAsync()).Count);
        Assert.Equal(
            ["remote", "second"],
            (await nodeA.GetAsync(Tenant, default))!
                .Zones.Select(z => z.Zone.Id)
                .Order()
        );
        Assert.Equal(
            2,
            Assert.Single(await f.RuleRowsAsync("source-hash")).Version
        );

        // A tenant the source does not know is an empty one, audited too.
        zones = [];
        EfAccessTenantSnapshots<AccessStoreContext> unknown = Snapshots(
            f,
            source
        );
        Assert.Empty((await unknown.GetAsync("tenant-9", default))!.Zones);
        Assert.Equal(4, (await f.EventsAsync()).Count);
    }

    private static async Task SourceFailureAsync(bool postgres)
    {
        await using var f = new AccessStoreFixture(postgres);
        await f.InitializeAsync();
        ImmutableArray<TenantNetworkZone>? answer = ImmutableArray.Create(
            TenantZone("remote", "203.0.114.0/24")
        );
        Exception? failure = null;
        var source = new FakeSource(
            (_, _) =>
                failure is not null
                    ? throw failure
                    : new ValueTask<ImmutableArray<TenantNetworkZone>?>(answer)
        );
        EfAccessTenantSnapshots<AccessStoreContext> snapshots = Snapshots(
            f,
            source
        );

        // No good snapshot yet: closed at once, and remembered for a few
        // seconds so a source that is down is not asked by every request.
        failure = new InvalidOperationException("down");
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        Assert.Null(await snapshots.GetAsync(Tenant, default));
        Assert.Equal(1, source.Calls);
        failure = null;
        f.Clock.Now = Start.AddSeconds(6);
        AccessTenantSnapshot? good = await snapshots.GetAsync(Tenant, default);
        Assert.NotNull(good);
        Assert.Equal(2, source.Calls);

        // Each way a refresh can fail keeps the good snapshot.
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
                () =>
                {
                    failure = null;
                    answer = ImmutableArray.Create(
                        TenantZone("remote", "0.0.0.0/0")
                    );
                },
                () =>
                {
                    failure = null;
                    answer = ImmutableArray.Create(
                        new TenantNetworkZone(
                            new NetworkZone("a:b", "bad", ["203.0.114.0/24"]),
                            false
                        )
                    );
                },
            }
        )
        {
            fail();
            f.Clock.Now = f.Clock.Now.AddSeconds(31);
            AccessTenantSnapshot? kept = await snapshots.GetAsync(
                Tenant,
                default
            );
            Assert.Same(good, kept);
        }

        // Five minutes after the last good load, it is closed.
        failure = new InvalidOperationException("down");
        f.Clock.Now = Start.AddSeconds(6).AddMinutes(5).AddSeconds(1);
        Assert.Null(await snapshots.GetAsync(Tenant, default));

        // A recovered source answers again.
        failure = null;
        answer = ImmutableArray.Create(TenantZone("remote", "203.0.114.0/24"));
        f.Clock.Now = f.Clock.Now.AddSeconds(6);
        AccessTenantSnapshot? back = await snapshots.GetAsync(Tenant, default);
        Assert.NotNull(back);
        Assert.NotSame(good, back);
    }

    private static EfAccessTenantSnapshots<AccessStoreContext> Snapshots(
        AccessStoreFixture f,
        IAccessZoneSource? source = null,
        bool resolver = true,
        AccessPolicySnapshot? host = null,
        EfAccessPolicyStore<AccessStoreContext>? store = null
    ) =>
        new(
            store ?? f.Store(resolver: resolver, host: host, source: source),
            host ?? f.Host,
            resolver
                ? new FakeResolver(_ => ValueTask.FromResult<string?>("IT"))
                : null,
            f.Clock
        );

    private static ValueTask<ImmutableArray<TenantNetworkZone>?> Result(
        ImmutableArray<TenantNetworkZone> zones
    ) => new((ImmutableArray<TenantNetworkZone>?)zones);

    private static System.Collections.ICollection Entries(
        EfAccessTenantSnapshots<AccessStoreContext> snapshots
    ) =>
        (System.Collections.ICollection)
            typeof(EfAccessTenantSnapshots<AccessStoreContext>)
                .GetField(
                    "_entries",
                    System.Reflection.BindingFlags.Instance
                        | System.Reflection.BindingFlags.NonPublic
                )!
                .GetValue(snapshots)!;

    private sealed class ListLogger : ILogger
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        )
        {
            lock (Entries)
            {
                Entries.Add((logLevel, formatter(state, exception)));
            }
        }
    }

    // Throws on the first signal, then records.
    private sealed class ThrowOnceSignals : ISecuritySignalWriter
    {
        private int _calls;

        public ConcurrentQueue<SecuritySignal> Signals { get; } = new();

        public bool TryWrite(SecuritySignal signal)
        {
            if (Interlocked.Increment(ref _calls) == 1)
            {
                throw new InvalidOperationException("The writer is broken.");
            }
            Signals.Enqueue(signal);
            return true;
        }
    }

    private sealed class FakeSource(
        Func<
            string,
            CancellationToken,
            ValueTask<ImmutableArray<TenantNetworkZone>?>
        > read
    ) : IAccessZoneSource
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<ImmutableArray<TenantNetworkZone>?> GetZonesAsync(
            string tenantId,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _calls);
            return read(tenantId, cancellationToken);
        }
    }
}
