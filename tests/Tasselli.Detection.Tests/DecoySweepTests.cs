using System.Collections.Immutable;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Detection;
using Tasselli.Detection.Drill;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Registry;

namespace Tasselli.Integrations.Tests;

public sealed class DecoySweepTests
{
    private const string Authority = "auth";
    private const string Rejected = "Authentication.PasswordRejected";

    [Fact]
    public async Task ARowWhoseSignalWasLostInACrashIsRecovered()
    {
        await using var rig = new SweepRig(["a"]);
        DateTimeOffset at = rig.Ago(TimeSpan.FromMinutes(10));
        await rig.AddRowAsync("a", at);

        Assert.Equal(1, await rig.RunAsync());
        await rig.FlushAsync();

        SecuritySignal signal = Assert.Single(await rig.Fixture.SignalsAsync());
        Assert.Equal(SecurityRules.DecoyLoginAttempt, signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
        Assert.Equal(at, signal.OccurredAt);
        Assert.Equal("tenant.one", signal.PlacementKey);
        Assert.Equal(rig.Key("a"), signal.SubjectKey);
        Assert.Equal(rig.Entries["a"].Id, signal.DecoyEntryId);
        Assert.Null(signal.SourcePartition);
        Assert.False(signal.Drill);
    }

    [Fact]
    public async Task NoSignalIsDuplicatedAfterANormalFlush()
    {
        await using var rig = new SweepRig(["a"]);
        DateTimeOffset at = rig.Ago(TimeSpan.FromMinutes(10));
        await rig.AddRowAsync("a", at);
        // The live signal carries the attempt's time and the row the store's
        // later one.
        await rig.Fixture.WriteAsync(
            rig.Live("a", at - TimeSpan.FromMilliseconds(40))
        );

        Assert.Equal(0, await rig.RunAsync());
        await rig.FlushAsync();

        Assert.Single(await rig.Fixture.SignalRowsAsync());
    }

    [Fact]
    public async Task ASweepIsIdempotentAcrossPassesAndRestarts()
    {
        await using var rig = new SweepRig(["a"]);
        await rig.AddRowAsync("a", rig.Ago(TimeSpan.FromMinutes(10)));

        Assert.Equal(1, await rig.RunAsync());
        await rig.FlushAsync();
        Assert.Equal(0, await rig.RunAsync());

        // A restart loses the high-water mark and scans the retention again.
        using DecoySweep<SignalTestContext> restarted = rig.NewSweep();
        Assert.Equal(0, await restarted.RunOnceAsync());
        await rig.FlushAsync();
        Assert.Single(await rig.Fixture.SignalRowsAsync());
    }

    [Fact]
    public async Task ARowAndItsSignalOnTwoSidesOfABucketBoundaryAreMatched()
    {
        await using var rig = new SweepRig(["a"]);
        rig.Fixture.Clock.Advance(TimeSpan.FromMinutes(90));
        long hour = rig.Fixture.Hour;
        var boundary = new DateTimeOffset(hour, TimeSpan.Zero);
        // The signal is the last second of one bucket, the row the first of
        // the next.
        await rig.Fixture.WriteAsync(
            rig.Live("a", boundary - TimeSpan.FromSeconds(1))
        );
        await rig.AddRowAsync("a", boundary + TimeSpan.FromSeconds(2));
        // And the other way round, in the earlier bucket.
        await rig.Fixture.WriteAsync(
            rig.Live(
                "a",
                boundary - TimeSpan.FromMinutes(20) + TimeSpan.FromSeconds(1)
            )
        );
        await rig.AddRowAsync(
            "a",
            boundary
                - TimeSpan.FromMinutes(20)
                - TimeSpan.FromSeconds(1)
                + TimeSpan.Zero
        );

        Assert.Equal(0, await rig.RunAsync());
    }

    [Fact]
    public async Task ABucketBoundaryDoesNotHideARowWithoutASignal()
    {
        await using var rig = new SweepRig(["a"]);
        rig.Fixture.Clock.Advance(TimeSpan.FromMinutes(90));
        var boundary = new DateTimeOffset(rig.Fixture.Hour, TimeSpan.Zero);
        // A signal of the previous bucket, but 30 seconds away.
        await rig.Fixture.WriteAsync(
            rig.Live("a", boundary - TimeSpan.FromSeconds(30))
        );
        await rig.AddRowAsync("a", boundary + TimeSpan.FromSeconds(1));

        Assert.Equal(1, await rig.RunAsync());
    }

    [Fact]
    public async Task OnlyAttemptRowsOfDecoysAreRecovered()
    {
        await using var rig = new SweepRig(["a"]);
        DateTimeOffset at = rig.Ago(TimeSpan.FromMinutes(10));
        foreach (
            string code in new[]
            {
                "Authentication.PasswordSet",
                "Authentication.SessionCreated",
                "Authentication.SessionRevoked",
                "Authentication.PasswordChanged",
                "Authentication.LoginBlocked",
            }
        )
        {
            await rig.AddRowAsync("a", at, code);
        }
        await rig.AddRowAsync(null, at, Rejected, accountKey: "not-a-decoy");
        await rig.AddRowAsync(null, at, Rejected, accountKey: null);

        Assert.Equal(0, await rig.RunAsync());

        rig.Fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        await rig.AddRowAsync("a", rig.Ago(TimeSpan.FromMinutes(3)));
        Assert.Equal(1, await rig.RunAsync());
    }

    [Fact]
    public async Task OtherRulesOfTheSubjectDoNotCoverAPasswordRow()
    {
        await using var rig = new SweepRig(["a"]);
        DateTimeOffset at = rig.Ago(TimeSpan.FromMinutes(10));
        var probe = new SecuritySignal(
            Guid.NewGuid(),
            SecurityRules.DecoySessionProbe,
            SecuritySeverity.High,
            at
        )
        {
            SubjectKey = rig.Key("a"),
            PlacementKey = "tenant.one",
        };
        await rig.Fixture.WriteAsync(probe);
        await rig.AddRowAsync("a", at);

        Assert.Equal(1, await rig.RunAsync());
    }

    [Fact]
    public async Task RowsYoungerThanTheSettleDelayAreLeftToTheLivePath()
    {
        await using var rig = new SweepRig(["a"]);
        await rig.AddRowAsync("a", rig.Ago(TimeSpan.FromSeconds(20)));

        Assert.Equal(0, await rig.RunAsync());

        rig.Fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(1, await rig.RunAsync());
    }

    [Fact]
    public async Task RowsWithinFiveSecondsOfARecoveredSignalAreOneAttempt()
    {
        await using var rig = new SweepRig(["a"]);
        DateTimeOffset at = rig.Ago(TimeSpan.FromMinutes(10));
        await rig.AddRowAsync("a", at);
        await rig.AddRowAsync("a", at + TimeSpan.FromSeconds(3));
        await rig.AddRowAsync("a", at + TimeSpan.FromSeconds(30));

        Assert.Equal(2, await rig.RunAsync());
    }

    [Fact]
    public async Task RowsExactlyFiveSecondsApartAreOneAttempt()
    {
        // One account each: a third row would be matched against whichever
        // row was recovered last and hide the difference.
        await using var rig = new SweepRig(["a", "b"]);
        DateTimeOffset at = rig.Ago(TimeSpan.FromMinutes(10));
        TimeSpan window = DecoySweep<SignalTestContext>.MatchWindow;
        await rig.AddRowAsync("a", at);
        await rig.AddRowAsync("a", at + window);
        await rig.AddRowAsync("b", at);
        await rig.AddRowAsync("b", at + window + TimeSpan.FromTicks(1));

        // One for a, two for b.
        Assert.Equal(3, await rig.RunAsync());
    }

    [Fact]
    public async Task ARowExactlyAtTheSettleEdgeIsSwept()
    {
        await using var rig = new SweepRig(["a"]);
        await rig.AddRowAsync(
            "a",
            rig.Ago(DecoySweep<SignalTestContext>.Settle)
        );

        Assert.Equal(1, await rig.RunAsync());
    }

    [Fact]
    public async Task ASignalExactlyFiveSecondsEitherSideCoversTheRow()
    {
        await using var rig = new SweepRig(["a", "b", "c"]);
        DateTimeOffset at = rig.Ago(TimeSpan.FromMinutes(10));
        TimeSpan window = DecoySweep<SignalTestContext>.MatchWindow;
        await rig.Fixture.WriteAsync(
            rig.Live("a", at - window),
            rig.Live("b", at + window)
        );
        await rig.AddRowAsync("a", at);
        await rig.AddRowAsync("b", at);
        // Nothing covers this one.
        await rig.AddRowAsync("c", at);

        Assert.Equal(1, await rig.RunAsync());
    }

    [Fact]
    public async Task AStaleDrillEntryWithNoDrillRegisteredIsRecoveredAsARealAlert()
    {
        await using var rig = new SweepRig(["a"], drill: "drill");
        await rig.AddRowAsync("drill", rig.Ago(TimeSpan.FromMinutes(10)));

        Assert.Equal(1, await rig.RunAsync());
        await rig.FlushAsync();

        SecuritySignal signal = Assert.Single(await rig.Fixture.SignalsAsync());
        Assert.False(signal.Drill);
        Assert.Null(signal.DrillRunId);
        Assert.Equal(rig.Entries["drill"].Id, signal.DecoyEntryId);
    }

    [Fact]
    public async Task ADrillEntryIsSkippedWhileADrillIsRegisteredWithItsGateOpen()
    {
        await using var rig = new SweepRig(["a"], drill: "drill");
        await rig.AddRowAsync("drill", rig.Ago(TimeSpan.FromMinutes(10)));
        var options = new DrillOptions
        {
            Enabled = true,
            Key = DetectionTestTime.Key(90),
        };
        var environment = new SecurityDrillTests.FakeEnvironment("Development");
        var presence = new DrillPresence(
            new DrillGateState(
                Microsoft.Extensions.Options.Options.Create(options),
                environment
            )
        );
        using DecoySweep<SignalTestContext> open = rig.NewSweep(
            drill: presence
        );

        Assert.Equal(0, await open.RunOnceAsync());
        // The gate closes with the environment: the entry is swept again.
        environment.Name = "Production";
        using DecoySweep<SignalTestContext> closed = rig.NewSweep(
            drill: presence
        );
        Assert.Equal(1, await closed.RunOnceAsync());
    }

    [Fact]
    public async Task AFullSignalQueueKeepsTheHighWaterMark()
    {
        await using var rig = new SweepRig(["a"]);
        await rig.AddRowAsync("a", rig.Ago(TimeSpan.FromMinutes(10)));
        var full = new RecordingSignalWriter { Full = true };
        using DecoySweep<SignalTestContext> sweep = rig.NewSweep(full);

        Assert.Equal(0, await sweep.RunOnceAsync());
        Assert.Equal(1, full.Dropped);

        full.Full = false;
        Assert.Equal(1, await sweep.RunOnceAsync());
        Assert.Single(full.Signals);
    }

    [Fact]
    public async Task KeysAreReadInChunksOfAThousand()
    {
        var counter = new AuditQueryCounter();
        await using var rig = new SweepRig(Names(2_500), customize: builder =>
            builder.AddInterceptors(counter)
        );
        DateTimeOffset at = rig.Ago(TimeSpan.FromMinutes(10));
        await rig.AddRowAsync("d2400", at);

        counter.Reset();
        Assert.Equal(1, await rig.RunAsync());

        // Three chunks of at most 1,000 keys, one page each.
        Assert.Equal(3, counter.Queries);
        Assert.InRange(counter.MaxParameters, 1_000, 1_010);
    }

    [Fact]
    public async Task APageBoundaryInsideOneTickLosesNoRow()
    {
        await using var rig = new SweepRig(Names(3));
        DateTimeOffset start = rig.Ago(TimeSpan.FromHours(6));
        // 999 rows of d0, then three accounts on the same tick (the 1,000th
        // row of the first page), then 200 more rows of d0; every row is 10
        // seconds apart so none covers another.
        var rows = new List<(string Name, DateTimeOffset At)>();
        for (int i = 0; i < 999; i++)
        {
            rows.Add(("d0", start + TimeSpan.FromSeconds(10 * i)));
        }
        DateTimeOffset tie = start + TimeSpan.FromSeconds(10 * 999);
        rows.Add(("d0", tie));
        rows.Add(("d1", tie));
        rows.Add(("d2", tie));
        for (int i = 1; i <= 200; i++)
        {
            rows.Add(("d0", tie + TimeSpan.FromSeconds(10 * i)));
        }
        await rig.AddRowsAsync(rows);

        Assert.Equal(1_202, await rig.RunAsync());
    }

    [Fact]
    public async Task EveryTenantDatabaseIsVisitedAndOneFailureDoesNotStopTheOthers()
    {
        await using var rig = new SweepRig(["a"], tenants: 3);
        DateTimeOffset at = rig.Ago(TimeSpan.FromMinutes(10));
        await rig.AddRowAsync("a", at, tenant: "t0");
        await rig.AddRowAsync("a", at + TimeSpan.FromMinutes(1), tenant: "t1");
        await rig.AddRowAsync("a", at + TimeSpan.FromMinutes(2), tenant: "t2");
        rig.Catalog!.Failing.Add("t1");

        Assert.Equal(2, await rig.RunAsync());
        Assert.Equal(["t0", "t1", "t2"], rig.Catalog.Created);

        // The failed tenant keeps its mark and is retried; the others are
        // not read again.
        rig.Catalog.Failing.Clear();
        rig.Catalog.Created.Clear();
        await rig.FlushAsync();
        Assert.Equal(1, await rig.RunAsync());
        Assert.Equal(["t1"], rig.Catalog.Created);
        await rig.FlushAsync();
        Assert.Equal(3, (await rig.Fixture.SignalRowsAsync()).Count);
    }

    [Fact]
    public async Task ATenantsRowIsNotCoveredByAnotherTenantsSignal()
    {
        await using var rig = new SweepRig(["a"], tenants: 2);
        DateTimeOffset at = rig.Ago(TimeSpan.FromMinutes(10));
        // The same decoy key in two tenant databases (the registry is one):
        // the signal of tenant 0 covers tenant 0's row, and tenant 1's row
        // at another time is recovered.
        await rig.Fixture.WriteAsync(rig.Live("a", at));
        await rig.AddRowAsync("a", at, tenant: "t0");
        await rig.AddRowAsync("a", at + TimeSpan.FromMinutes(5), tenant: "t1");

        Assert.Equal(1, await rig.RunAsync());
    }

    [Fact]
    public async Task AHungTenantDatabaseTimesOutAndTheOthersAreStillSwept()
    {
        await using var rig = new SweepRig(["a"], tenants: 3);
        DateTimeOffset at = rig.Ago(TimeSpan.FromMinutes(10));
        await rig.AddRowAsync("a", at, tenant: "t0");
        await rig.AddRowAsync("a", at + TimeSpan.FromMinutes(1), tenant: "t1");
        await rig.AddRowAsync("a", at + TimeSpan.FromMinutes(2), tenant: "t2");
        rig.Catalog!.Hanging.Add("t0");
        // The timeout is of every tenant, so the two that answer need time on
        // a busy machine.
        using DecoySweep<SignalTestContext> sweep = rig.NewSweep(
            tenantTimeout: TimeSpan.FromSeconds(3)
        );

        Assert.Equal(2, await sweep.RunOnceAsync());

        // The hung tenant kept its mark and is read once it answers.
        rig.Catalog.Hanging.Clear();
        Assert.Equal(1, await sweep.RunOnceAsync());
    }

    [Fact]
    public async Task TheFirstPassAfterARestartNeverReachesTheRetentionPurgeEdge()
    {
        await using var rig = new SweepRig(["a"], configure: options =>
            options.SignalRetention = TimeSpan.FromDays(7)
        );
        DateTimeOffset at = rig.Ago(TimeSpan.FromMinutes(10));
        await rig.Fixture.WriteAsync(rig.Live("a", at));
        await rig.AddRowAsync("a", at);
        // Just past the expiry bucket of the signal: it is purged, its audit
        // row still exists.
        rig.Fixture.Clock.Advance(TimeSpan.FromDays(7) + TimeSpan.FromHours(2));
        await rig.Fixture.Retention.PurgeOnceAsync();
        Assert.Empty(await rig.Fixture.SignalRowsAsync());

        using DecoySweep<SignalTestContext> restarted = rig.NewSweep();
        Assert.Equal(0, await restarted.RunOnceAsync());
    }

    [Fact]
    public async Task StartRefusesWithoutAnIdentityContextFactory()
    {
        using ServiceProvider provider =
            new ServiceCollection().BuildServiceProvider();
        var shared = new SharedIdentityDatabases<SweepIdentityContext>(
            provider
        );
        await using var rig = new SweepRig(["a"]);
        using var sweep = new DecoySweep<SignalTestContext>(
            shared,
            () => DecoySnapshot.Empty,
            rig.Fixture.Crypto,
            rig.Fixture.SignalCodec,
            rig.Fixture.Writer,
            rig.Fixture,
            Microsoft.Extensions.Options.Options.Create(rig.Fixture.Options),
            rig.Fixture.Clock,
            NullLogger<DecoySweep<SignalTestContext>>.Instance
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                sweep.StartAsync(CancellationToken.None)
            );
        Assert.Contains("AddDbContextFactory", error.Message);

        // A catalog needs no factory.
        new CatalogIdentityDatabases(new FakeCatalog([])).Validate();
    }

    [Fact]
    public async Task TheCatalogRegistrationReplacesAnEarlierCatalog()
    {
        var services = new ServiceCollection();
        var first = new FakeCatalog([]);
        var second = new FakeCatalog([]);

        services.AddTasselliDetectionDatabases(first);
        services.AddTasselliDetectionDatabases(second);

        using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Same(
            second,
            provider.GetRequiredService<IDetectionDatabaseCatalog>()
        );
        Assert.Throws<ArgumentNullException>(() =>
            services.AddTasselliDetectionDatabases(null!)
        );
        await Task.CompletedTask;
    }

    [Fact]
    public void TheSweepIsAddedOnceAsAHostedServiceAndNeedsBothContexts()
    {
        var services = new ServiceCollection();
        var state = DetectionRegistrationState.For(services);

        Assert.Throws<InvalidOperationException>(() =>
            SweepRegistration.Add(services, state)
        );
        state.DetectionContext = typeof(SignalTestContext);
        Assert.Throws<InvalidOperationException>(() =>
            SweepRegistration.Add(services, state)
        );
        state.IdentityContext = typeof(SweepIdentityContext);
        SweepRegistration.Add(services, state);
        SweepRegistration.Add(services, state);

        Assert.Single(services, descriptor =>
            descriptor.ServiceType == typeof(DecoySweep<SignalTestContext>)
        );
        Assert.Single(services, descriptor =>
            descriptor.ServiceType == typeof(IHostedService)
        );
    }

    [Fact]
    public async Task ARowAndItsSignalAcrossTheNextBucketBoundaryAreMatched()
    {
        await using var rig = new SweepRig(["a"]);
        rig.Fixture.Clock.Advance(TimeSpan.FromMinutes(90));
        var boundary = new DateTimeOffset(rig.Fixture.Hour, TimeSpan.Zero);
        // The row is the last seconds of one bucket, the signal the first
        // second of the next.
        await rig.Fixture.WriteAsync(
            rig.Live("a", boundary + TimeSpan.FromSeconds(1))
        );
        await rig.AddRowAsync("a", boundary - TimeSpan.FromSeconds(2));

        Assert.Equal(0, await rig.RunAsync());
    }

    [Fact]
    public async Task ASignalAtTheNextBucketStartCoversARowFiveSecondsBefore()
    {
        await using var rig = new SweepRig(["a"]);
        rig.Fixture.Clock.Advance(TimeSpan.FromMinutes(90));
        var boundary = new DateTimeOffset(rig.Fixture.Hour, TimeSpan.Zero);
        await rig.Fixture.WriteAsync(rig.Live("a", boundary));
        await rig.AddRowAsync(
            "a",
            boundary - DecoySweep<SignalTestContext>.MatchWindow
        );

        Assert.Equal(0, await rig.RunAsync());
    }

    [Fact]
    public async Task AnEmptySnapshotOpensNoIdentityDatabase()
    {
        await using var rig = new SweepRig(["a"]);
        var catalog = new FakeCatalog(["t0"]);
        using var sweep = new DecoySweep<SignalTestContext>(
            new CatalogIdentityDatabases(catalog),
            () => DecoySnapshot.Empty,
            rig.Fixture.Crypto,
            rig.Fixture.SignalCodec,
            rig.Fixture.Writer,
            rig.Fixture,
            Microsoft.Extensions.Options.Options.Create(rig.Fixture.Options),
            rig.Fixture.Clock,
            NullLogger<DecoySweep<SignalTestContext>>.Instance
        );

        Assert.Equal(0, await sweep.RunOnceAsync());

        Assert.Empty(catalog.Created);
    }

    [Fact]
    public async Task APassCancelledOnItsOwnDoesNotStopTheLoop()
    {
        await using var rig = new SweepRig(["a"]);
        await rig.AddRowAsync("a", rig.Ago(TimeSpan.FromMinutes(10)));
        int calls = 0;
        using DecoySweep<SignalTestContext> sweep = rig.NewSweep(
            snapshot: current =>
                Interlocked.Increment(ref calls) == 1
                    ? throw new OperationCanceledException()
                    : current,
            clock: new ShortTimers(rig.Fixture.Clock)
        );

        await sweep.StartAsync(CancellationToken.None);
        try
        {
            for (
                int wait = 0;
                wait < 500 && (await rig.Fixture.SignalRowsAsync()).Count == 0;
                wait++
            )
            {
                await rig.FlushAsync();
                await Task.Delay(20);
            }
        }
        finally
        {
            await sweep.StopAsync(CancellationToken.None);
        }

        Assert.Single(await rig.Fixture.SignalRowsAsync());
        Assert.True(Volatile.Read(ref calls) >= 2);
        Assert.True(sweep.ExecuteTask!.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task AnErrorAsTheHostStopsEndsTheLoopWithoutAFault()
    {
        await using var rig = new SweepRig(["a"]);
        using var stopping = new CancellationTokenSource();
        using DecoySweep<SignalTestContext> sweep = rig.NewSweep(
            snapshot: _ =>
            {
                stopping.Cancel();
                throw new InvalidOperationException("Registry unavailable.");
            },
            clock: new ShortTimers(rig.Fixture.Clock)
        );

        await sweep.StartAsync(stopping.Token);
        await sweep.ExecuteTask!.WaitAsync(TimeSpan.FromSeconds(10));

        Assert.True(sweep.ExecuteTask.IsCompletedSuccessfully);
    }

    private static string[] Names(int count) =>
        [.. Enumerable.Range(0, count).Select(i => "d" + i)];

    private sealed class SweepIdentityContext(
        DbContextOptions<SweepIdentityContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
    }

    private sealed class FakeCatalog(string[] tenants)
        : IDetectionDatabaseCatalog
    {
        public HashSet<string> Failing { get; } = [];

        public HashSet<string> Hanging { get; } = [];

        public List<string> Created { get; } = [];

        public Func<string, DbContext>? Factory { get; set; }

        public async IAsyncEnumerable<string> TenantKeysAsync(
            [System.Runtime.CompilerServices.EnumeratorCancellation]
                CancellationToken cancellationToken
        )
        {
            foreach (string tenant in tenants)
            {
                await Task.Yield();
                yield return tenant;
            }
        }

        public async ValueTask<DbContext> CreateIdentityContextAsync(
            string tenantKey,
            CancellationToken cancellationToken
        )
        {
            Created.Add(tenantKey);
            if (Hanging.Contains(tenantKey))
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            return Failing.Contains(tenantKey)
                ? throw new InvalidOperationException("tenant database down")
                : Factory!(tenantKey);
        }
    }

    // The test clock's time, with every timer firing after 20 milliseconds.
    private sealed class ShortTimers(TestClock clock) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        ) => base.CreateTimer(callback, state, Short(dueTime), Short(period));

        private static TimeSpan Short(TimeSpan value) =>
            value == Timeout.InfiniteTimeSpan || value == TimeSpan.Zero
                ? value
                : TimeSpan.FromMilliseconds(20);
    }

    private sealed class AuditQueryCounter : DbCommandInterceptor
    {
        private int _queries;
        private int _maxParameters;

        public int Queries => Volatile.Read(ref _queries);

        public int MaxParameters => Volatile.Read(ref _maxParameters);

        public void Reset()
        {
            Volatile.Write(ref _queries, 0);
            Volatile.Write(ref _maxParameters, 0);
        }

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                command.CommandText.Contains(
                    "authentication_audit",
                    StringComparison.Ordinal
                )
            )
            {
                Interlocked.Increment(ref _queries);
                int count = command.Parameters.Count;
                int seen;
                while (
                    (seen = Volatile.Read(ref _maxParameters)) < count
                    && Interlocked.CompareExchange(
                        ref _maxParameters,
                        count,
                        seen
                    ) != seen
                ) { }
            }
            return base.ReaderExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }
    }

    // A detection fixture, one or more SQLite identity databases and a
    // decoy snapshot of the named accounts.
    private sealed class SweepRig : IAsyncDisposable
    {
        private readonly Action<
            DbContextOptionsBuilder<SweepIdentityContext>
        >? _customize;
        private readonly List<string> _files = [];
        private readonly Dictionary<
            string,
            DbContextOptions<SweepIdentityContext>
        > _identities = [];
        private readonly ServiceProvider? _provider;
        private readonly DecoySnapshot _snapshot;
        private readonly IIdentityDatabases _databases;

        public SignalFixture Fixture { get; }

        public Dictionary<string, DecoyEntry> Entries { get; }

        public FakeCatalog? Catalog { get; }

        public DecoySweep<SignalTestContext> Sweep { get; }

        public SweepRig(
            string[] names,
            int tenants = 0,
            string? drill = null,
            Action<DbContextOptionsBuilder<SweepIdentityContext>>? customize =
                null,
            Action<DetectionOptions>? configure = null
        )
        {
            Fixture = new SignalFixture(configure);
            _customize = customize;
            var entries = new List<DecoyEntry>();
            foreach (string name in names)
            {
                entries.Add(Entry(name, "tenant.one", false));
            }
            if (drill is not null)
            {
                entries.Add(Entry(drill, "tenant.one", true));
            }
            Entries = entries.ToDictionary(
                entry => entry.Login![..entry.Login!.IndexOf('@')],
                StringComparer.Ordinal
            );
            // Spread over several shards, as the registry does.
            ImmutableArray<DecoySnapshot.Shard>.Builder shards =
                ImmutableArray.CreateBuilder<DecoySnapshot.Shard>();
            for (int id = 0; id < 64; id++)
            {
                shards.Add(
                    new DecoySnapshot.Shard(
                        id,
                        "k",
                        1,
                        [.. entries.Where((_, index) => index % 64 == id)]
                    )
                );
            }
            _snapshot = DecoySnapshot.Build(
                shards.MoveToImmutable(),
                [Authority],
                10,
                1_500,
                1
            );
            if (tenants > 0)
            {
                string[] keys =
                [
                    .. Enumerable.Range(0, tenants).Select(i => "t" + i),
                ];
                foreach (string key in keys)
                {
                    _identities[key] = NewDatabase();
                }
                Catalog = new FakeCatalog(keys)
                {
                    Factory = key => new SweepIdentityContext(_identities[key]),
                };
                _databases = new CatalogIdentityDatabases(Catalog);
            }
            else
            {
                _identities[""] = NewDatabase();
                var services = new ServiceCollection();
                services.AddSingleton(
                    Microsoft.Extensions.Options.Options.Create(Fixture.Options)
                );
                services.AddSingleton<IDbContextFactory<SweepIdentityContext>>(
                    new Factory(_identities[""])
                );
                _provider = services.BuildServiceProvider();
                _databases = new SharedIdentityDatabases<SweepIdentityContext>(
                    _provider
                );
            }
            Sweep = NewSweep();
        }

        public DateTimeOffset Ago(TimeSpan by) =>
            Fixture.Clock.GetUtcNow() - by;

        public string Key(string name) =>
            AuthenticationRules.SubjectKey(
                new(Authority, TestUserIds.Of(name))
            );

        public DecoySweep<SignalTestContext> NewSweep(
            ISecuritySignalWriter? writer = null,
            TimeSpan? tenantTimeout = null,
            DrillPresence? drill = null,
            Func<DecoySnapshot, DecoySnapshot>? snapshot = null,
            TimeProvider? clock = null
        ) =>
            new(
                _databases,
                snapshot is null ? () => _snapshot : () => snapshot(_snapshot),
                Fixture.Crypto,
                Fixture.SignalCodec,
                writer ?? Fixture.Writer,
                Fixture,
                Microsoft.Extensions.Options.Options.Create(Fixture.Options),
                clock ?? Fixture.Clock,
                NullLogger<DecoySweep<SignalTestContext>>.Instance,
                drill
            )
            {
                TenantTimeout = tenantTimeout ?? TimeSpan.FromMinutes(2),
            };

        public Task<int> RunAsync() => Sweep.RunOnceAsync();

        public async Task FlushAsync()
        {
            while (await Fixture.Flush.FlushOnceAsync() > 0) { }
        }

        public SecuritySignal Live(string name, DateTimeOffset at) =>
            new(
                Guid.NewGuid(),
                SecurityRules.DecoyLoginAttempt,
                SecuritySeverity.High,
                at
            )
            {
                SubjectKey = Key(name),
                PlacementKey = Entries[name].PlacementKey,
                DecoyEntryId = Entries[name].Id,
                SourcePartition = "ip:198.51.100.7",
            };

        public Task AddRowAsync(
            string? name,
            DateTimeOffset at,
            string code = Rejected,
            string? tenant = null,
            string? accountKey = null
        ) =>
            AddRowsAsync(
                [(name!, at)],
                code,
                tenant,
                accountKey ?? (name is null ? null : Key(name))
            );

        public async Task AddRowsAsync(
            IEnumerable<(string Name, DateTimeOffset At)> rows,
            string code = Rejected,
            string? tenant = null,
            string? accountKey = null
        )
        {
            await using var context = new SweepIdentityContext(
                _identities[tenant ?? (_identities.ContainsKey("") ? "" : "t0")]
            );
            foreach ((string name, DateTimeOffset at) in rows)
            {
                context.Add(
                    new AuthenticationAuditRecord
                    {
                        Id = Guid.NewGuid(),
                        AuthorityHash = "hash",
                        AccountKey = accountKey
                            ?? (name is null ? null : Key(name)),
                        EventCode = code,
                        OccurredUtcTicks = at.UtcTicks,
                    }
                );
            }
            await context.SaveChangesAsync();
        }

        public async ValueTask DisposeAsync()
        {
            Sweep.Dispose();
            _provider?.Dispose();
            await Fixture.DisposeAsync();
            SqliteCleanup();
        }

        private static DecoyEntry Entry(
            string name,
            string placement,
            bool drill
        ) =>
            new(
                Guid.NewGuid(),
                DecoyKind.Account,
                placement,
                1,
                DateTimeOffset.UnixEpoch
            )
            {
                UserId = TestUserIds.Of(name),
                Login = name + "@decoy.example",
                Drill = drill,
            };

        private DbContextOptions<SweepIdentityContext> NewDatabase()
        {
            string path = Path.Combine(
                Path.GetTempPath(),
                "tasselli-sweep-" + Guid.NewGuid().ToString("N") + ".db"
            );
            _files.Add(path);
            DbContextOptionsBuilder<SweepIdentityContext> builder =
                new DbContextOptionsBuilder<SweepIdentityContext>().UseSqlite(
                    "Data Source=" + path + ";Pooling=False;Default Timeout=30"
                );
            _customize?.Invoke(builder);
            DbContextOptions<SweepIdentityContext> options = builder.Options;
            using var context = new SweepIdentityContext(options);
            context.Database.EnsureCreated();
            return options;
        }

        private void SqliteCleanup()
        {
            foreach (string file in _files)
            {
                foreach (
                    string name in new[] { file, file + "-wal", file + "-shm" }
                )
                {
                    try
                    {
                        File.Delete(name);
                    }
                    catch (IOException)
                    {
                        // A leftover temp file is harmless.
                    }
                }
            }
        }

        private sealed class Factory(
            DbContextOptions<SweepIdentityContext> options
        ) : IDbContextFactory<SweepIdentityContext>
        {
            public SweepIdentityContext CreateDbContext() => new(options);
        }
    }
}
