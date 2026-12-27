using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection;
using Tasselli.Detection.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The idle wait of the hosted dispatcher.
public sealed partial class AlertDispatcherTests
{
    [Fact]
    public async Task AnIdleDispatcherWaitsLongerEachPassUpToTheCeiling()
    {
        await using var fixture = new DispatcherFixture();
        var timers = new RecordingTimers(fixture.Clock);
        using SecurityAlertDispatcher<DispatcherContext> dispatcher = Hosted(
            fixture,
            new ScriptedSink(fixture.SinkName),
            timers
        );

        await RunUntilAsync(dispatcher, () => timers.Delays.Length >= 7);

        Assert.Equal(
            [1, 2, 4, 8, 15, 15, 15],
            timers.Delays.Take(7).Select(delay => (int)delay.TotalSeconds)
        );
    }

    [Fact]
    public async Task AnIdleWaitNeverPassesTheNextRetry()
    {
        await using var fixture = new DispatcherFixture();
        await fixture.AddAsync(
            due: fixture.Clock.GetUtcNow().AddSeconds(3).UtcTicks
        );
        var timers = new RecordingTimers(fixture.Clock);
        using SecurityAlertDispatcher<DispatcherContext> dispatcher = Hosted(
            fixture,
            new ScriptedSink(fixture.SinkName),
            timers
        );

        await RunUntilAsync(dispatcher, () => timers.Delays.Length >= 5);

        // 1 s is the poll interval; the doubled waits stop at the 3 s the
        // pending row is due in.
        Assert.Equal(
            [1, 2, 3, 3, 3],
            timers.Delays.Take(5).Select(delay => (int)delay.TotalSeconds)
        );
    }

    [Fact]
    public async Task ARowThatCannotBeClaimedDoesNotShortenTheIdleWait()
    {
        await using var fixture = new DispatcherFixture();
        await fixture.AddAsync();
        var timers = new RecordingTimers(fixture.Clock);
        using SecurityAlertDispatcher<DispatcherContext> dispatcher = Hosted(
            fixture,
            new ScriptedSink(fixture.SinkName),
            timers,
            factory: new InterceptedFactory(
                fixture,
                new FailingUpdates(_ => true)
            )
        );

        await RunUntilAsync(dispatcher, () => timers.Delays.Length >= 6);

        Assert.Equal(
            [1, 2, 4, 8, 15, 15],
            timers.Delays.Take(6).Select(delay => delay.TotalSeconds)
        );
    }

    [Fact]
    public async Task ARetryAboutToBeDueIsWaitedForAtLeastThePollInterval()
    {
        await using var fixture = new DispatcherFixture();
        await fixture.AddAsync(
            due: fixture.Clock.GetUtcNow().AddMilliseconds(200).UtcTicks
        );
        var timers = new RecordingTimers(fixture.Clock);
        using SecurityAlertDispatcher<DispatcherContext> dispatcher = Hosted(
            fixture,
            new ScriptedSink(fixture.SinkName),
            timers
        );

        await RunUntilAsync(dispatcher, () => timers.Delays.Length >= 4);

        Assert.Equal(
            [1, 1, 1, 1],
            timers.Delays.Take(4).Select(delay => delay.TotalSeconds)
        );
    }

    [Fact]
    public async Task ACommittedDeliveryWakesTheIdleDispatcher()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName);
        var wake = new AlertDispatchWake();
        using SecurityAlertDispatcher<DispatcherContext> dispatcher = Hosted(
            fixture,
            sink,
            new NeverTimers(fixture.Clock),
            wake
        );
        await dispatcher.StartAsync(default);
        try
        {
            // The first pass finds nothing and the wait never ends by itself.
            await Task.Delay(200);
            await fixture.AddAsync();
            Assert.Empty(sink.Delivered);

            wake.Signal();

            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(10)
            );
            while (sink.Delivered.IsEmpty)
            {
                await Task.Delay(10, timeout.Token);
            }
        }
        finally
        {
            await dispatcher.StopAsync(default);
        }
    }

    // The first sink holds every call until the end; the wake reaches the
    // loop of the other one too.
    [Fact]
    public async Task ASinkThatHangsDoesNotDelayTheOthers()
    {
        await using var fixture = new DispatcherFixture();
        var release = new TaskCompletionSource();
        var hung = new ScriptedSink("hung")
        {
            BehaviorAsync = _ => release.Task,
        };
        var healthy = new ScriptedSink(fixture.SinkName);
        var wake = new AlertDispatchWake();
        await fixture.AddAsync(sink: "hung");
        using SecurityAlertDispatcher<DispatcherContext> dispatcher = Hosted(
            fixture,
            hung,
            new NeverTimers(fixture.Clock),
            wake,
            other: healthy
        );
        await dispatcher.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(30)
            );
            while (hung.Attempts.IsEmpty)
            {
                await Task.Delay(10, timeout.Token);
            }
            await fixture.AddAsync();
            wake.Signal();
            while (healthy.Delivered.IsEmpty)
            {
                await Task.Delay(10, timeout.Token);
            }
        }
        finally
        {
            release.TrySetResult();
            await dispatcher.StopAsync(default);
        }

        Assert.Single(hung.Attempts);
    }

    private static SecurityAlertDispatcher<DispatcherContext> Hosted(
        DispatcherFixture fixture,
        ISecurityAlertSink sink,
        TimeProvider clock,
        AlertDispatchWake? wake = null,
        IDbContextFactory<DispatcherContext>? factory = null,
        ISecurityAlertSink? other = null
    ) =>
        new(
            factory ?? fixture,
            other is null ? [sink] : [sink, other],
            fixture.Crypto,
            new PlainAlertCodec(),
            Options.Create(
                new DetectionOptions { MaxDeliveryAge = TimeSpan.FromHours(24) }
            ),
            clock,
            NullLogger<SecurityAlertDispatcher<DispatcherContext>>.Instance,
            wake
        );

    private static async Task RunUntilAsync(
        SecurityAlertDispatcher<DispatcherContext> dispatcher,
        Func<bool> done
    )
    {
        await dispatcher.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(30)
            );
            while (!done())
            {
                await Task.Delay(10, timeout.Token);
            }
        }
        finally
        {
            await dispatcher.StopAsync(default);
        }
    }

    // The test clock's time; every timer fires after 10 milliseconds and its
    // requested delay is recorded.
    private sealed class RecordingTimers(TestClock clock) : TimeProvider
    {
        private readonly List<TimeSpan> _delays = [];

        public TimeSpan[] Delays
        {
            get
            {
                lock (_delays)
                {
                    return [.. _delays];
                }
            }
        }

        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            if (dueTime > TimeSpan.Zero && dueTime != Timeout.InfiniteTimeSpan)
            {
                lock (_delays)
                {
                    _delays.Add(dueTime);
                }
                dueTime = TimeSpan.FromMilliseconds(10);
            }
            return base.CreateTimer(callback, state, dueTime, period);
        }
    }

    // The test clock's time; no timer ever fires.
    private sealed class NeverTimers(TestClock clock) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        ) =>
            base.CreateTimer(
                callback,
                state,
                Timeout.InfiniteTimeSpan,
                Timeout.InfiniteTimeSpan
            );
    }
}
