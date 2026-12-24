using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Tasselli.Integrations.Tests;
using Tasselli.Tenancy;
using Xunit;

namespace Tasselli.Tests;

public sealed class TenantDatabasePassesTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task Passes_run_at_most_parallelism_databases_at_a_time()
    {
        var router = new FakeTenantRouter(0, 1, 2, 3, 4);
        var gates = new ConcurrentDictionary<short, TaskCompletionSource>();
        int active = 0;
        int peak = 0;
        var passes = Passes(
            router,
            new() { Parallelism = 2 },
            new ManualClock(),
            async (database, _) =>
            {
                int now = Interlocked.Increment(ref active);
                InterlockedMax(ref peak, now);
                await gates
                    .GetOrAdd(database.Index, _ =>
                        new(TaskCreationOptions.RunContinuationsAsynchronously)
                    )
                    .Task;
                Interlocked.Decrement(ref active);
                return false;
            }
        );

        IReadOnlyList<Task> first = await passes.StartDueAsync(default);
        IReadOnlyList<Task> blocked = await passes.StartDueAsync(default);
        Assert.Equal(2, first.Count);
        Assert.Empty(blocked);

        await WaitUntil(() => gates.Count == 2);
        gates[0].SetResult();
        await first[0].WaitAsync(Wait);
        IReadOnlyList<Task> next = await passes.StartDueAsync(default);
        _ = Assert.Single(next);

        await WaitUntil(() => gates.Count == 3);
        foreach (TaskCompletionSource gate in gates.Values)
        {
            gate.TrySetResult();
        }
        await Task.WhenAll([.. first, .. next]).WaitAsync(Wait);
        Assert.Equal(2, peak);
    }

    [Fact]
    public async Task An_idle_database_doubles_its_interval_up_to_the_ceiling()
    {
        var clock = new ManualClock();
        bool work = false;
        int runs = 0;
        var passes = Passes(
            new FakeTenantRouter(0),
            new()
            {
                MinimumInterval = TimeSpan.FromSeconds(1),
                IdleInterval = TimeSpan.FromSeconds(8),
            },
            clock,
            (_, _) =>
            {
                runs++;
                return ValueTask.FromResult(work);
            }
        );

        await RunDue(passes, 1);
        // Idle intervals: 2, 4, 8, then the 8-second ceiling.
        foreach (int seconds in new[] { 2, 4, 8, 8 })
        {
            clock.Advance(
                TimeSpan.FromSeconds(seconds) - TimeSpan.FromMilliseconds(1)
            );
            await RunDue(passes, 0);
            clock.Advance(TimeSpan.FromMilliseconds(1));
            await RunDue(passes, 1);
        }

        // Work found: passed again at once, then idle from the minimum.
        work = true;
        clock.Advance(TimeSpan.FromSeconds(8));
        await RunDue(passes, 1);
        work = false;
        await RunDue(passes, 1);
        clock.Advance(TimeSpan.FromSeconds(2) - TimeSpan.FromMilliseconds(1));
        await RunDue(passes, 0);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        await RunDue(passes, 1);
        Assert.Equal(8, runs);
    }

    [Fact]
    public async Task A_failing_database_is_skipped_for_the_failure_delay()
    {
        var clock = new ManualClock();
        var logger = new ListLogger();
        var runs = new ConcurrentQueue<short>();
        var passes = new TenantDatabasePasses(
            new FakeTenantRouter(1, 2),
            new() { IdleInterval = TimeSpan.FromSeconds(1) },
            (database, _) =>
            {
                runs.Enqueue(database.Index);
                return database.Index == 1
                    ? throw new InvalidOperationException("Host=secret-host")
                    : ValueTask.FromResult(false);
            },
            logger,
            clock
        );

        await RunDue(passes, 2);
        // A hint inside the skip does not pass the failing database early.
        passes.Hint(1);
        await RunDue(passes, 0);
        clock.Advance(TimeSpan.FromSeconds(29));
        passes.Hint(1);
        await RunDue(passes, 1);
        clock.Advance(TimeSpan.FromSeconds(1));
        await RunDue(passes, 2);

        Assert.Equal(2, runs.Count(index => index == 1));
        Assert.Equal(3, runs.Count(index => index == 2));
        Assert.All(logger.Messages, message =>
            Assert.DoesNotContain(
                "secret-host",
                message,
                StringComparison.Ordinal
            )
        );
        Assert.Contains(logger.Messages, message =>
            message.Contains(
                "InvalidOperationException",
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task A_hint_passes_the_database_at_once()
    {
        var clock = new ManualClock();
        var router = new FakeTenantRouter(0);
        var release = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        bool hold = false;
        int runs = 0;
        var passes = Passes(
            router,
            new() { IdleInterval = TimeSpan.FromMinutes(5) },
            clock,
            async (_, _) =>
            {
                Interlocked.Increment(ref runs);
                if (hold)
                {
                    await release.Task;
                }
                return false;
            }
        );
        await RunDue(passes, 1);
        await RunDue(passes, 0);

        passes.Hint(0);
        await RunDue(passes, 1);

        // A hint while the pass runs passes it again right after.
        hold = true;
        passes.Hint(0);
        IReadOnlyList<Task> running = await passes.StartDueAsync(default);
        _ = Assert.Single(running);
        passes.Hint(0);
        release.SetResult();
        await running[0].WaitAsync(Wait);
        hold = false;
        await RunDue(passes, 1);

        // An index not seen yet makes the next round read the router again,
        // no sooner than MinimumInterval after the last read.
        router.Add(9);
        passes.Hint(9);
        await RunDue(passes, 0);
        clock.Advance(TimeSpan.FromSeconds(1));
        await RunDue(passes, 1);
        Assert.Equal(5, runs);
    }

    [Fact]
    public async Task A_router_list_with_a_duplicate_index_keeps_the_previous_list()
    {
        var clock = new ManualClock();
        var router = new FakeTenantRouter(0, 1);
        var runs = new ConcurrentQueue<short>();
        var logger = new ListLogger();
        var passes = new TenantDatabasePasses(
            router,
            new()
            {
                RefreshInterval = TimeSpan.FromSeconds(1),
                MinimumInterval = TimeSpan.FromSeconds(1),
                IdleInterval = TimeSpan.FromSeconds(1),
            },
            (database, _) =>
            {
                runs.Enqueue(database.Index);
                return ValueTask.FromResult(false);
            },
            logger,
            clock
        );
        await RunDue(passes, 2);

        router.Add(1);
        router.Add(5);
        clock.Advance(TimeSpan.FromSeconds(1));
        await RunDue(passes, 2);

        Assert.DoesNotContain((short)5, runs);
        Assert.Contains(logger.Messages, message =>
            message.Contains("duplicate", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task A_database_listed_again_while_its_pass_runs_never_runs_twice()
    {
        var clock = new ManualClock();
        var router = new FakeTenantRouter(5);
        var gate = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        int active = 0;
        int peak = 0;
        int runs = 0;
        var passes = Passes(
            router,
            new()
            {
                RefreshInterval = TimeSpan.FromSeconds(1),
                IdleInterval = TimeSpan.FromMinutes(5),
            },
            clock,
            async (database, _) =>
            {
                InterlockedMax(ref peak, Interlocked.Increment(ref active));
                Interlocked.Increment(ref runs);
                await gate.Task;
                Interlocked.Decrement(ref active);
                return false;
            }
        );
        IReadOnlyList<Task> first = await passes.StartDueAsync(default);
        _ = Assert.Single(first);

        // Removed while it runs, then listed again and hinted: still one pass.
        router.Remove(5);
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Empty(await passes.StartDueAsync(default));
        router.Add(5);
        clock.Advance(TimeSpan.FromSeconds(1));
        passes.Hint(5);
        Assert.Empty(await passes.StartDueAsync(default));

        gate.SetResult();
        await Task.WhenAll(first).WaitAsync(Wait);
        // The hint during the pass runs it again once it ended.
        await RunDue(passes, 1);
        Assert.Equal(1, peak);
        Assert.Equal(2, runs);
    }

    [Fact]
    public async Task Run_wakes_on_a_hint_and_ends_on_cancellation()
    {
        var seen = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var again = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        int runs = 0;
        var passes = Passes(
            new FakeTenantRouter(3),
            new()
            {
                MinimumInterval = TimeSpan.FromSeconds(30),
                IdleInterval = TimeSpan.FromMinutes(1),
            },
            TimeProvider.System,
            (_, _) =>
            {
                (
                    Interlocked.Increment(ref runs) == 1 ? seen : again
                ).TrySetResult();
                return ValueTask.FromResult(false);
            }
        );
        using var stop = new CancellationTokenSource();
        Task loop = passes.RunAsync(stop.Token);

        await seen.Task.WaitAsync(Wait);
        // The next idle pass is a minute away; only the hint can run it now.
        passes.Hint(3);
        await again.Task.WaitAsync(Wait);
        await stop.CancelAsync();
        await loop.WaitAsync(Wait);
        Assert.Equal(2, runs);
    }

    [Fact]
    public async Task A_database_the_router_stops_listing_is_no_longer_passed()
    {
        var clock = new ManualClock();
        var router = new FakeTenantRouter(0, 1);
        var runs = new ConcurrentQueue<short>();
        var passes = Passes(
            router,
            new()
            {
                RefreshInterval = TimeSpan.FromSeconds(1),
                IdleInterval = TimeSpan.FromSeconds(1),
            },
            clock,
            (database, _) =>
            {
                runs.Enqueue(database.Index);
                return ValueTask.FromResult(false);
            }
        );
        await RunDue(passes, 2);

        router.Remove(1);
        clock.Advance(TimeSpan.FromSeconds(1));
        await RunDue(passes, 1);

        Assert.Equal(1, runs.Count(index => index == 1));
    }

    [Fact]
    public async Task A_database_dropped_during_its_pass_is_forgotten_when_the_pass_ends()
    {
        var clock = new ManualClock();
        var router = new FakeTenantRouter(5);
        var gate = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        int runs = 0;
        var passes = Passes(
            router,
            new() { IdleInterval = TimeSpan.FromMinutes(5) },
            clock,
            async (_, _) =>
            {
                if (Interlocked.Increment(ref runs) == 1)
                {
                    await gate.Task;
                }
                return false;
            }
        );
        IReadOnlyList<Task> first = await passes.StartDueAsync(default);
        _ = Assert.Single(first);
        router.Remove(5);
        clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Empty(await passes.StartDueAsync(default));
        gate.SetResult();
        await Task.WhenAll(first).WaitAsync(Wait);

        // Unknown again, so the hint reads the router after MinimumInterval
        // instead of waiting for the one-minute refresh.
        router.Add(5);
        passes.Hint(5);
        clock.Advance(TimeSpan.FromSeconds(1));
        await RunDue(passes, 1);
        Assert.Equal(2, runs);
    }

    [Fact]
    public async Task A_router_list_with_a_null_database_keeps_the_previous_list()
    {
        var logger = new ListLogger();
        var passes = new TenantDatabasePasses(
            Scripted(_ => [new(0), null]),
            new(),
            (_, _) => ValueTask.FromResult(false),
            logger,
            new ManualClock()
        );

        await RunDue(passes, 0);

        Assert.Contains(logger.Messages, message =>
            message.Contains(
                "a null or negative index",
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task A_router_that_fails_keeps_the_previous_list()
    {
        var clock = new ManualClock();
        var logger = new ListLogger();
        var passes = new TenantDatabasePasses(
            Scripted(
                _ => [new(0)],
                _ => throw new InvalidOperationException("Host=secret-host")
            ),
            new()
            {
                RefreshInterval = TimeSpan.FromSeconds(1),
                IdleInterval = TimeSpan.FromSeconds(1),
            },
            (_, _) => ValueTask.FromResult(false),
            logger,
            clock
        );
        await RunDue(passes, 1);

        clock.Advance(TimeSpan.FromSeconds(1));
        await RunDue(passes, 1);

        Assert.Contains(logger.Messages, message =>
            message.Contains(
                "failed with InvalidOperationException",
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task A_cancelled_router_read_ends_the_round_without_changing_the_list()
    {
        var clock = new ManualClock();
        int runs = 0;
        var passes = Passes(
            Scripted(
                _ => [new(0)],
                cancellationToken =>
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    return [];
                }
            ),
            new()
            {
                RefreshInterval = TimeSpan.FromSeconds(1),
                IdleInterval = TimeSpan.FromSeconds(1),
            },
            clock,
            (_, _) =>
            {
                runs++;
                return ValueTask.FromResult(false);
            }
        );
        await RunDue(passes, 1);
        clock.Advance(TimeSpan.FromSeconds(1));

        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            passes.StartDueAsync(stop.Token)
        );
        Assert.Equal(1, runs);
    }

    [Fact]
    public void Invalid_options_are_refused()
    {
        foreach (
            TenantDatabasePassesOptions options in new TenantDatabasePassesOptions[]
            {
                new() { Parallelism = 0 },
                new() { MinimumInterval = TimeSpan.Zero },
                new()
                {
                    MinimumInterval = TimeSpan.FromSeconds(10),
                    IdleInterval = TimeSpan.FromSeconds(5),
                },
                new() { FailureDelay = TimeSpan.Zero },
                new() { FailureDelay = TimeSpan.FromDays(2) },
                new() { IdleInterval = TimeSpan.FromDays(2) },
                new() { RefreshInterval = TimeSpan.Zero },
                new() { RefreshInterval = TimeSpan.FromDays(2) },
                new() { Parallelism = 257 },
            }
        )
        {
            Assert.Throws<ArgumentException>(() =>
                Passes(
                    new FakeTenantRouter(0),
                    options,
                    TimeProvider.System,
                    (_, _) => ValueTask.FromResult(false)
                )
            );
        }
    }

    [Fact]
    public void Options_at_their_limits_are_accepted()
    {
        foreach (
            TenantDatabasePassesOptions options in new TenantDatabasePassesOptions[]
            {
                new() { Parallelism = 1 },
                new() { Parallelism = 256 },
                new() { IdleInterval = TimeSpan.FromDays(1) },
                new() { FailureDelay = TimeSpan.FromDays(1) },
                new() { RefreshInterval = TimeSpan.FromDays(1) },
            }
        )
        {
            _ = Passes(
                new FakeTenantRouter(0),
                options,
                TimeProvider.System,
                (_, _) => ValueTask.FromResult(false)
            );
        }
    }

    [Fact]
    public async Task Run_waits_until_the_next_due_database()
    {
        var clock = new TimerClock();
        int runs = 0;
        var passes = Passes(
            new FakeTenantRouter(0),
            new() { MinimumInterval = TimeSpan.FromSeconds(1) },
            clock,
            (_, _) =>
            {
                Interlocked.Increment(ref runs);
                return ValueTask.FromResult(false);
            }
        );
        using var stop = new CancellationTokenSource();
        Task loop = passes.RunAsync(stop.Token);
        try
        {
            // The idle database is due in 2 seconds, before the 1 minute refresh.
            await WaitUntil(() =>
                clock.Waits.Contains(TimeSpan.FromSeconds(2))
            );
        }
        finally
        {
            await stop.CancelAsync();
        }
        await loop.WaitAsync(Wait);
        Assert.Equal(1, runs);
    }

    [Fact]
    public async Task Run_at_parallelism_waits_for_a_pass_to_end_not_for_a_due_database()
    {
        var clock = new TimerClock();
        var gate = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var passes = Passes(
            new FakeTenantRouter(0, 1),
            new() { Parallelism = 1 },
            clock,
            async (_, _) =>
            {
                await gate.Task;
                return false;
            }
        );
        using var stop = new CancellationTokenSource();
        Task loop = passes.RunAsync(stop.Token);
        try
        {
            // Database 1 is due now but cannot start: the loop sleeps until
            // the refresh instead of spinning on it.
            await WaitUntil(() => !clock.Waits.IsEmpty);
            Assert.Equal(TimeSpan.FromMinutes(1), Assert.Single(clock.Waits));
        }
        finally
        {
            gate.TrySetResult();
            await stop.CancelAsync();
        }
        await loop.WaitAsync(Wait);
    }

    [Fact]
    public async Task Every_pass_runs_in_the_frame_of_its_own_database()
    {
        var router = new FakeTenantRouter(0, 1, 2);
        var seen = new ConcurrentDictionary<short, (short?, short?)>();
        var together = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        int entered = 0;
        var passes = Passes(
            router,
            new() { Parallelism = 3 },
            new ManualClock(),
            async (database, _) =>
            {
                short? before = router.Current;
                if (Interlocked.Increment(ref entered) == 3)
                {
                    together.SetResult();
                }
                await together.Task.WaitAsync(Wait, CancellationToken.None);
                seen[database.Index] = (before, router.Current);
                return false;
            }
        );

        await RunDue(passes, 3);

        // Index 0 has no tenant, so no frame.
        Assert.Equal((null, null), seen[0]);
        Assert.Equal(((short)1, (short)1), seen[1]);
        Assert.Equal(((short)2, (short)2), seen[2]);
        Assert.Null(router.Current);
    }

    [Fact]
    public async Task A_frame_that_does_not_open_fails_the_pass()
    {
        var clock = new ManualClock();
        var router = new FakeTenantRouter(1, 2);
        router.Unavailable.Add(1);
        var runs = new ConcurrentQueue<short>();
        var passes = Passes(
            router,
            new() { IdleInterval = TimeSpan.FromSeconds(1) },
            clock,
            (database, _) =>
            {
                runs.Enqueue(database.Index);
                return ValueTask.FromResult(false);
            }
        );

        await RunDue(passes, 2);
        Assert.Equal([(short)2], runs);

        // Skipped for the failure delay, as any other failed pass.
        router.Unavailable.Clear();
        clock.Advance(TimeSpan.FromSeconds(29));
        passes.Hint(1);
        await RunDue(passes, 1);
        clock.Advance(TimeSpan.FromSeconds(1));
        await RunDue(passes, 2);
        Assert.Equal(1, runs.Count(index => index == 1));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Only_dispatch_leaves_out_a_database_that_accepts_none(
        bool dispatch
    )
    {
        var clock = new ManualClock();
        var router = new FakeTenantRouter(1, 2);
        router.Suspended.Add(1);
        var runs = new ConcurrentQueue<short>();
        var passes = Passes(
            router,
            new()
            {
                IdleInterval = TimeSpan.FromSeconds(1),
                DispatchOnly = dispatch,
            },
            clock,
            (database, _) =>
            {
                runs.Enqueue(database.Index);
                return ValueTask.FromResult(false);
            }
        );

        await RunDue(passes, 2);
        Assert.Equal(dispatch ? new short[] { 2 } : [1, 2], runs.Order());
        Assert.Equal(runs.Order(), router.Runs.Order());

        // It waits as an idle database, not as a failed one, and the end of
        // the suspension is seen without a new listing.
        router.Suspended.Clear();
        clock.Advance(TimeSpan.FromSeconds(1));
        await RunDue(passes, 2);
        Assert.Equal(dispatch ? 1 : 2, runs.Count(index => index == 1));
        Assert.Equal(1, router.Listings);
    }

    private static TenantDatabasePasses Passes(
        ITenantDatabaseRouter router,
        TenantDatabasePassesOptions options,
        TimeProvider clock,
        Func<TenantDatabase, CancellationToken, ValueTask<bool>> pass
    ) => new(router, options, pass, new ListLogger(), clock);

    // Lists one answer after the other, then the last again.
    private static FakeTenantRouter Scripted(
        params Func<CancellationToken, TenantDatabase?[]>[] listings
    )
    {
        int next = 0;
        return new()
        {
            List = token =>
                new(listings[Math.Min(next++, listings.Length - 1)](token)),
        };
    }

    private static async Task RunDue(TenantDatabasePasses passes, int expected)
    {
        IReadOnlyList<Task> started = await passes.StartDueAsync(default);
        await Task.WhenAll(started).WaitAsync(Wait);
        Assert.Equal(expected, started.Count);
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        using var timeout = new CancellationTokenSource(Wait);
        while (!condition())
        {
            await Task.Delay(5, timeout.Token);
        }
    }

    private static void InterlockedMax(ref int target, int value)
    {
        int current;
        while ((current = Volatile.Read(ref target)) < value)
        {
            if (
                Interlocked.CompareExchange(ref target, value, current)
                == current
            )
            {
                return;
            }
        }
    }

    private sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 3, 8, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan duration) => _now += duration;
    }

    // A fixed clock whose timers record their delay and never fire.
    private sealed class TimerClock : TimeProvider
    {
        private readonly DateTimeOffset _now = new(
            2026,
            12,
            3,
            8,
            0,
            0,
            TimeSpan.Zero
        );

        public ConcurrentQueue<TimeSpan> Waits { get; } = [];

        public override DateTimeOffset GetUtcNow() => _now;

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            Waits.Enqueue(dueTime);
            return new IdleTimer();
        }

        private sealed class IdleTimer : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;

            public void Dispose() { }

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class ListLogger : ILogger
    {
        public ConcurrentQueue<string> Messages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) =>
            Messages.Enqueue(
                formatter(state, exception) + (exception?.Message ?? "")
            );
    }
}
