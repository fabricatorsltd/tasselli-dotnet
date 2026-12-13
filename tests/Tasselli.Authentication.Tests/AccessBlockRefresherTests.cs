using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

// The refresher that keeps the runtime block snapshot current.
public sealed class AccessBlockRefresherTests
{
    private static readonly IPAddress Scanner = IPAddress.Parse("203.0.113.7");
    private static readonly IPAddress Other = IPAddress.Parse("203.0.113.8");

    [Fact]
    public async Task StartLoadsTheBlocksAndTheTimerRefreshesThemEvery30Seconds()
    {
        var clock = new TimerClock();
        AccessPolicySnapshot snapshot = NewSnapshot(clock);
        var store = new ScriptedBlocks(_ =>
            Task.FromResult(Blocks("a", "203.0.113.7"))
        );
        using var refresher = new AccessBlockRefresher(store, snapshot, clock);

        await refresher.StartAsync(default);

        Assert.Equal(1, store.Calls);
        Assert.Equal(
            AccessBlockStatus.Blocked,
            snapshot.Blocks.Match(Scanner, clock.GetUtcNow()).Status
        );
        FakeTimer timer = Assert.Single(clock.Timers);
        Assert.Equal(TimeSpan.FromSeconds(30), timer.Period);
        Assert.Equal(TimeSpan.FromSeconds(30), AccessBlockRefresher.Interval);

        store.Next = _ => Task.FromResult(Blocks("b", "203.0.113.8"));
        clock.Now = clock.Now.AddSeconds(30);
        timer.Fire();
        await Eventually(() => store.Calls == 2);
        await Eventually(() =>
            snapshot.Blocks.Match(Other, clock.GetUtcNow()).Status
            == AccessBlockStatus.Blocked
        );
        Assert.Equal(
            AccessBlockStatus.None,
            snapshot.Blocks.Match(Scanner, clock.GetUtcNow()).Status
        );

        // A second start loads again and does not add a second timer.
        await refresher.StartAsync(default);
        Assert.Single(clock.Timers);
        Assert.Equal(3, store.Calls);
    }

    [Fact]
    public async Task AFailedReadKeepsThePreviousList()
    {
        var clock = new TimerClock();
        AccessPolicySnapshot snapshot = NewSnapshot(clock);
        var store = new ScriptedBlocks(_ =>
            Task.FromResult(Blocks("a", "203.0.113.7"))
        );
        using var refresher = new AccessBlockRefresher(store, snapshot, clock);
        Assert.True(await refresher.RefreshAsync(default));

        store.Next = _ => throw new InvalidOperationException("down");
        Assert.False(await refresher.RefreshAsync(default));
        store.Next = _ =>
            Task.FromException<ImmutableArray<SourceBlock>>(
                new TimeoutException()
            );
        Assert.False(await refresher.RefreshAsync(default));

        Assert.Equal(
            AccessBlockStatus.Blocked,
            snapshot.Blocks.Match(Scanner, clock.GetUtcNow()).Status
        );
    }

    [Fact]
    public async Task AFailedRefreshIsReportedAndCounted()
    {
        var clock = new TimerClock();
        AccessPolicySnapshot snapshot = NewSnapshot(clock);
        var store = new ScriptedBlocks(_ =>
            throw new InvalidOperationException("down")
        );
        List<Exception> reported = [];
        using var refresher = new AccessBlockRefresher(
            store,
            snapshot,
            clock,
            reported.Add
        );
        long counted = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Name == "tasselli.access.zone_store.errors")
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) => Interlocked.Add(ref counted, value)
        );
        listener.Start();

        Assert.False(await refresher.RefreshAsync(default));
        Assert.False(await refresher.RefreshAsync(default));

        Assert.Equal(2, reported.Count);
        Assert.IsType<InvalidOperationException>(reported[0]);
        Assert.Equal(2, Interlocked.Read(ref counted));
        // A caller that cancelled the refresh is not a failed store.
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        store.Next = token =>
            Task.FromCanceled<ImmutableArray<SourceBlock>>(token);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            refresher.RefreshAsync(cancelled.Token)
        );
        Assert.Equal(2, reported.Count);
    }

    [Fact]
    public async Task AListTheSnapshotRefusesKeepsThePreviousList()
    {
        var clock = new TimerClock();
        AccessPolicySnapshot snapshot = NewSnapshot(clock);
        var store = new ScriptedBlocks(_ =>
            Task.FromResult(Blocks("a", "203.0.113.7"))
        );
        using var refresher = new AccessBlockRefresher(store, snapshot, clock);
        Assert.True(await refresher.RefreshAsync(default));

        // A block over a host zone, as a deploy that added the zone leaves it.
        store.Next = _ => Task.FromResult(Blocks("a", "198.51.100.0/25"));
        Assert.False(await refresher.RefreshAsync(default));
        // More than 256 blocks.
        store.Next = _ =>
            Task.FromResult(
                ImmutableArray.CreateRange(
                    Enumerable
                        .Range(0, 257)
                        .Select(i => new SourceBlock(
                            "b" + i,
                            ["203.0.114." + i % 250],
                            "x",
                            clock.GetUtcNow().AddDays(1)
                        ))
                )
            );
        Assert.False(await refresher.RefreshAsync(default));

        Assert.Equal(
            AccessBlockStatus.Blocked,
            snapshot.Blocks.Match(Scanner, clock.GetUtcNow()).Status
        );
        Assert.Equal(1, snapshot.Blocks.RuntimeCount);
    }

    [Fact]
    public async Task ASlowReadNeverReplacesANewerList()
    {
        var clock = new TimerClock();
        AccessPolicySnapshot snapshot = NewSnapshot(clock);
        var slow = new TaskCompletionSource<ImmutableArray<SourceBlock>>();
        var store = new ScriptedBlocks(_ => slow.Task);
        using var refresher = new AccessBlockRefresher(store, snapshot, clock);

        // The first read begins, then a second one begins later and ends
        // first; the first one's older list arrives last.
        Task<bool> first = refresher.RefreshAsync(default);
        clock.Now = clock.Now.AddSeconds(30);
        store.Next = _ => Task.FromResult(Blocks("new", "203.0.113.8"));
        Assert.True(await refresher.RefreshAsync(default));
        slow.SetResult(Blocks("old", "203.0.113.7"));
        Assert.True(await first);

        Assert.Equal(
            AccessBlockStatus.Blocked,
            snapshot.Blocks.Match(Other, clock.GetUtcNow()).Status
        );
        Assert.Equal(
            AccessBlockStatus.None,
            snapshot.Blocks.Match(Scanner, clock.GetUtcNow()).Status
        );
    }

    [Fact]
    public async Task ABlockListThatNeverLoadsTurnsUnavailableAfterFiveMinutes()
    {
        var clock = new TimerClock();
        AccessPolicySnapshot snapshot = NewSnapshot(clock);
        var store = new ScriptedBlocks(_ =>
            throw new InvalidOperationException("down")
        );
        using var refresher = new AccessBlockRefresher(store, snapshot, clock);

        Assert.False(await refresher.RefreshAsync(default));
        clock.Now = clock.Now.AddMinutes(4);
        Assert.Equal(
            AccessBlockStatus.None,
            snapshot.Blocks.Match(Other, clock.GetUtcNow()).Status
        );
        clock.Now = clock.Now.AddMinutes(1).AddSeconds(1);
        Assert.False(await refresher.RefreshAsync(default));
        Assert.Equal(
            AccessBlockStatus.Unavailable,
            snapshot.Blocks.Match(Other, clock.GetUtcNow()).Status
        );

        store.Next = _ => Task.FromResult(Blocks("a", "203.0.113.7"));
        Assert.True(await refresher.RefreshAsync(default));
        Assert.Equal(
            AccessBlockStatus.None,
            snapshot.Blocks.Match(Other, clock.GetUtcNow()).Status
        );
    }

    [Fact]
    public async Task AFailedFirstLoadDoesNotThrowAndStillStartsTheTimer()
    {
        var clock = new TimerClock();
        AccessPolicySnapshot snapshot = NewSnapshot(clock);
        var store = new ScriptedBlocks(_ =>
            throw new InvalidOperationException("down")
        );
        using var refresher = new AccessBlockRefresher(store, snapshot, clock);

        await refresher.StartAsync(default);

        FakeTimer timer = Assert.Single(clock.Timers);
        store.Next = _ => Task.FromResult(Blocks("a", "203.0.113.7"));
        timer.Fire();
        await Eventually(() =>
            snapshot.Blocks.Match(Scanner, clock.GetUtcNow()).Status
            == AccessBlockStatus.Blocked
        );
    }

    [Fact]
    public async Task ATickDuringARunningRefreshIsSkippedAndDisposeStopsTheTimer()
    {
        var clock = new TimerClock();
        AccessPolicySnapshot snapshot = NewSnapshot(clock);
        var gate = new TaskCompletionSource<ImmutableArray<SourceBlock>>();
        var store = new ScriptedBlocks(_ =>
            Task.FromResult(Blocks("a", "203.0.113.7"))
        );
        var refresher = new AccessBlockRefresher(store, snapshot, clock);
        await refresher.StartAsync(default);
        FakeTimer timer = Assert.Single(clock.Timers);

        store.Next = _ => gate.Task;
        timer.Fire();
        await Eventually(() => store.Calls == 2);
        timer.Fire();
        timer.Fire();
        await Task.Delay(100);
        Assert.Equal(2, store.Calls);
        gate.SetResult(Blocks("b", "203.0.113.8"));
        await Eventually(() =>
            snapshot.Blocks.Match(Other, clock.GetUtcNow()).Status
            == AccessBlockStatus.Blocked
        );

        refresher.Dispose();
        Assert.True(timer.Disposed);
        store.Next = _ => Task.FromResult(Blocks("c", "203.0.113.9"));
        timer.Fire();
        await Task.Delay(100);
        Assert.Equal(2, store.Calls);
    }

    [Fact]
    public async Task ACancellationTheCallerDidNotAskForIsAFailedRead()
    {
        var clock = new TimerClock();
        AccessPolicySnapshot snapshot = NewSnapshot(clock);
        // A store whose own timeout cancels, as an HTTP client does.
        var store = new ScriptedBlocks(_ =>
            throw new OperationCanceledException("timed out")
        );
        List<Exception> reported = [];
        using var refresher = new AccessBlockRefresher(
            store,
            snapshot,
            clock,
            reported.Add
        );

        Assert.False(await refresher.RefreshAsync(default));

        Assert.IsType<OperationCanceledException>(Assert.Single(reported));
    }

    [Fact]
    public async Task EveryTickLetsTheNextOneRun()
    {
        var clock = new TimerClock();
        AccessPolicySnapshot snapshot = NewSnapshot(clock);
        var store = new ScriptedBlocks(_ =>
            Task.FromResult(Blocks("a", "203.0.113.7"))
        );
        using var refresher = new AccessBlockRefresher(store, snapshot, clock);
        await refresher.StartAsync(default);
        FakeTimer timer = Assert.Single(clock.Timers);

        // A list read that completes at once finishes the tick inside Fire.
        timer.Fire();
        Assert.Equal(2, store.Calls);
        timer.Fire();
        Assert.Equal(3, store.Calls);
    }

    [Fact]
    public async Task DisposeCancelsAndReleasesTheTokenOfARunningRead()
    {
        var clock = new TimerClock();
        AccessPolicySnapshot snapshot = NewSnapshot(clock);
        var store = new ScriptedBlocks(_ =>
            Task.FromResult(Blocks("a", "203.0.113.7"))
        );
        var refresher = new AccessBlockRefresher(store, snapshot, clock);
        await refresher.StartAsync(default);
        FakeTimer timer = Assert.Single(clock.Timers);
        var pending = new TaskCompletionSource<ImmutableArray<SourceBlock>>();
        CancellationToken seen = default;
        store.Next = token =>
        {
            seen = token;
            return pending.Task;
        };
        timer.Fire();
        Assert.Equal(2, store.Calls);
        Assert.False(seen.IsCancellationRequested);

        refresher.Dispose();

        Assert.True(seen.IsCancellationRequested);
        Assert.Throws<ObjectDisposedException>(() => seen.WaitHandle);
        pending.SetResult(Blocks("b", "203.0.113.8"));
    }

    [Fact]
    public async Task TheRefreshServiceStopsTheTimerOfAnEarlierStart()
    {
        var clock = new TimerClock();
        var store = new ScriptedBlocks(_ =>
            Task.FromResult(Blocks("a", "203.0.113.7"))
        );
        await using ServiceProvider provider = RefreshServices(clock, store);
        IHostedService refresh = Assert.Single(
            provider.GetServices<IHostedService>(),
            service => service.GetType().Name == "AccessBlockRefreshService"
        );

        await refresh.StartAsync(default);
        await refresh.StartAsync(default);

        Assert.Equal(2, clock.Timers.Count);
        Assert.True(clock.Timers[0].Disposed);
        Assert.False(clock.Timers[1].Disposed);

        await refresh.StopAsync(default);

        Assert.True(clock.Timers[1].Disposed);
    }

    [Fact]
    public async Task TheRefreshServiceStartsWithoutLoggingAfterAFailedOrRefusedRead()
    {
        var clock = new TimerClock();
        var store = new ScriptedBlocks(_ =>
            throw new InvalidOperationException("down")
        );
        await using ServiceProvider provider = RefreshServices(
            clock,
            store,
            options => options.HostZones = [Zone("hq", "198.51.100.0/24")]
        );
        IHostedService refresh = Assert.Single(
            provider.GetServices<IHostedService>(),
            service => service.GetType().Name == "AccessBlockRefreshService"
        );

        await refresh.StartAsync(default);
        // An id unique to this test: each id is named once per process.
        store.Next = _ =>
            Task.FromResult(
                Blocks(
                    "quiet-" + Guid.NewGuid().ToString("N"),
                    "198.51.100.0/25"
                )
            );
        await refresh.StartAsync(default);
        await refresh.StopAsync(default);

        Assert.Equal(2, store.Calls);
    }

    // AddTasselliAccess alone, with no ILoggerFactory: the refresh service
    // then logs nothing.
    private static ServiceProvider RefreshServices(
        TimerClock clock,
        ScriptedBlocks store,
        Action<TasselliAccessOptions>? more = null
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(clock);
        services.AddScoped<IAccessPolicyStore>(_ => store);
        services.AddTasselliAccess(options =>
        {
            options.AddressSource = ClientAddressSource.SocketPeer;
            more?.Invoke(options);
        });
        return services.BuildServiceProvider();
    }

    private static AccessPolicySnapshot NewSnapshot(TimerClock clock) =>
        AccessPolicySnapshot.Create(
            [Zone("hq", "198.51.100.0/24", referable: true)],
            [],
            [],
            null,
            Options(),
            clock.GetUtcNow()
        );

    private static ImmutableArray<SourceBlock> Blocks(
        string id,
        string network
    ) => [new SourceBlock(id, [network], "x", Now.AddDays(30))];

    private static async Task Eventually(Func<bool> condition)
    {
        for (int i = 0; i < 300 && !condition(); i++)
        {
            await Task.Delay(10);
        }
        Assert.True(condition());
    }

    private sealed class ScriptedBlocks(
        Func<CancellationToken, Task<ImmutableArray<SourceBlock>>> first
    ) : IAccessPolicyStore
    {
        private int _calls;

        public Func<
            CancellationToken,
            Task<ImmutableArray<SourceBlock>>
        > Next { get; set; } = first;

        public int Calls => Volatile.Read(ref _calls);

        public Task<ImmutableArray<SourceBlock>> ListBlocksAsync(
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _calls);
            return Next(cancellationToken);
        }

        public Task<AccessTenantPolicy> GetTenantPolicyAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AccessTenantSettings> GetTenantSettingsAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutTenantSettingsAsync(
            string tenantId,
            AccessTenantSettings settings,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutZoneAsync(
            string tenantId,
            TenantNetworkZone zone,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteZoneAsync(
            string tenantId,
            string zoneId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutRuleAsync(
            string tenantId,
            AccessRule rule,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteRuleAsync(
            string tenantId,
            string ruleId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutCountriesAsync(
            string tenantId,
            CountryConditions countries,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task PutBlockAsync(
            SourceBlock block,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteBlockAsync(
            string blockId,
            AccessChangeContext change,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class TimerClock : TimeProvider
    {
        private long _ticks = AccessPolicyTestSupport.Now.UtcTicks;

        public List<FakeTimer> Timers { get; } = [];

        public DateTimeOffset Now
        {
            get => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);
            set => Interlocked.Exchange(ref _ticks, value.UtcTicks);
        }

        public override DateTimeOffset GetUtcNow() => Now;

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            var timer = new FakeTimer(callback, state, period);
            Timers.Add(timer);
            return timer;
        }
    }

    private sealed class FakeTimer(
        TimerCallback callback,
        object? state,
        TimeSpan period
    ) : ITimer
    {
        public TimeSpan Period { get; } = period;

        public bool Disposed { get; private set; }

        public void Fire() => callback(state);

        public bool Change(TimeSpan dueTime, TimeSpan period) => true;

        public void Dispose() => Disposed = true;

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }
}
