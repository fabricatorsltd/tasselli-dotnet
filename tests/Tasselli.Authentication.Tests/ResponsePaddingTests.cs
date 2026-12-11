using System.Diagnostics;
using Tasselli.Authentication;
using Xunit.Abstractions;

namespace Tasselli.Integrations.Tests;

// The padding of reset, email link and email confirmation requests: the
// total must not keep the request's own work time. A timer alone ended on a
// timer tick, so 0.2 ms and 2.7 ms of work came out about 0.5 ms apart (on a
// 1 ms tick), and neither ended near the minimum. An attempt passes when the
// medians of the two work times are within 200 us and at least half of each
// work time's totals end within 250 us of the minimum; a loaded machine can
// wake the padding later than its margin, so one of three attempts must
// pass. No attempt may end before the minimum. A plain timer stopped Margin
// early is the control: an attempt where most of those wake after the minimum
// says nothing about the padding, which then ends late too, and when all three
// are so (macOS CI machines) only the minimum is checked. Its collection keeps the
// other tests of this process off the thread pool while it measures; other
// test processes may still load the machine, which the attempts absorb. It
// runs on every platform leg (Platform=true), where timer ticks differ.
[Collection(ResponsePaddingCollection.Name)]
public sealed class ResponsePaddingTests(ITestOutputHelper output)
{
    // Above a Windows timer tick plus the margin, so the timer takes part
    // there too.
    private static readonly TimeSpan Minimum = TimeSpan.FromMilliseconds(40);

    [Fact]
    [Trait("Platform", "true")]
    public async Task TwoWorkTimesEndAtTheSameTimeAndNeverBeforeTheMinimum()
    {
        var shifts = new List<string>();
        int late = 0;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            (List<double> shorter, List<double> longer, double lateTimers) =
                await MeasureAsync();
            Assert.All(shorter.Concat(longer), total =>
                Assert.True(total >= Minimum.TotalMicroseconds, $"{total}us")
            );
            double shift = Median(longer) - Median(shorter);
            double near = Math.Min(Near(shorter), Near(longer));
            if (Math.Abs(shift) < 200 && near >= 0.5)
            {
                return;
            }
            shifts.Add(
                $"median shift {shift:F1}us, {Median(shorter):F1}us against {Median(longer):F1}us, {near:P0} near the minimum, {lateTimers:P0} late timers"
            );
            if (lateTimers > 0.5)
            {
                late++;
            }
        }
        if (late == 3)
        {
            output.WriteLine(
                "Not measured, the timers of this machine wake too late: "
                    + string.Join("; ", shifts)
            );
            return;
        }
        Assert.Fail(string.Join("; ", shifts));
    }

    [Fact]
    public async Task AFrozenClockEndsAfterAboutTheMinimumInRealTime()
    {
        var clock = new StrongAuthenticationTests.TestClock { Timestamp = 0 };
        long started = Stopwatch.GetTimestamp();

        await ResponsePadding.UntilAsync(
            clock,
            0,
            Minimum,
            CancellationToken.None
        );

        TimeSpan waited = Stopwatch.GetElapsedTime(started);
        Assert.InRange(
            waited,
            Minimum - ResponsePadding.Margin - TimeSpan.FromMilliseconds(2),
            Minimum + ResponsePadding.FrozenAfter + TimeSpan.FromSeconds(2)
        );
    }

    [Fact]
    public async Task AClockSlowerThanRealTimeIsNeverLeftBeforeTheMinimum()
    {
        var clock = new HalfSpeedClock();
        for (int round = 0; round < 5; round++)
        {
            long started = clock.GetTimestamp();

            await ResponsePadding.UntilAsync(
                clock,
                started,
                TimeSpan.FromMilliseconds(15),
                CancellationToken.None
            );

            Assert.True(
                clock.GetElapsedTime(started) >= TimeSpan.FromMilliseconds(15)
            );
        }
    }

    [Fact]
    public async Task AClockThatTicksEvery15MsIsNeverLeftBeforeTheMinimum()
    {
        var clock = new CoarseClock(TimeSpan.FromMilliseconds(15));
        foreach (int milliseconds in new[] { 5, 10, 40, 5, 10, 40 })
        {
            var minimum = TimeSpan.FromMilliseconds(milliseconds);
            long started = clock.GetTimestamp();

            await ResponsePadding.UntilAsync(
                clock,
                started,
                minimum,
                CancellationToken.None
            );

            Assert.True(clock.GetElapsedTime(started) >= minimum);
        }
    }

    [Fact]
    public async Task ACancelledRequestStopsWaiting()
    {
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ResponsePadding.UntilAsync(
                TimeProvider.System,
                TimeProvider.System.GetTimestamp(),
                TimeSpan.FromSeconds(1),
                cancelled.Token
            )
        );
    }

    // At the minimum exactly the request is done: it returns before any
    // wait that a cancellation could end.
    [Fact]
    public async Task AMinimumReachedExactlyReturnsEvenWhenCancelled()
    {
        var clock = new StrongAuthenticationTests.TestClock
        {
            Timestamp = Stopwatch.Frequency,
        };
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await ResponsePadding.UntilAsync(
            clock,
            0,
            clock.GetElapsedTime(0),
            cancelled.Token
        );
    }

    // A clock that has not moved after the spin is waited on for the time
    // left, not for the 1 ms floor.
    [Fact]
    public async Task AClockBehindTheMinimumIsWaitedOnForTheTimeLeft()
    {
        var clock = new TimerDrivenClock();

        await ResponsePadding.UntilAsync(
            clock,
            0,
            ResponsePadding.Margin,
            CancellationToken.None
        );

        Assert.Equal(ResponsePadding.Margin, clock.Delays[0]);
        Assert.True(clock.GetElapsedTime(0) >= ResponsePadding.Margin);
    }

    [Fact]
    public async Task AnOverrunReturnsAtOnce()
    {
        long started = TimeProvider.System.GetTimestamp() - Stopwatch.Frequency;
        long called = Stopwatch.GetTimestamp();

        await ResponsePadding.UntilAsync(
            TimeProvider.System,
            started,
            Minimum,
            CancellationToken.None
        );

        Assert.True(Stopwatch.GetElapsedTime(called) < Minimum);
    }

    // 40 interleaved rounds of 0.2 ms and 2.7 ms of work, after 5 that warm
    // the timer and the JIT; totals in microseconds. Each round also times a
    // plain timer that stops Margin early, and the last value is the share of
    // those that woke after the minimum.
    private static async Task<(
        List<double>,
        List<double>,
        double
    )> MeasureAsync()
    {
        int late = 0;
        double[] works = [0.2, 2.7];
        List<double>[] totals =
        [
            [],
            [],
        ];
        for (int round = 0; round < 45; round++)
        {
            long timer = TimeProvider.System.GetTimestamp();
            await Task.Delay(Minimum - ResponsePadding.Margin);
            if (
                round >= 5
                && TimeProvider.System.GetElapsedTime(timer) > Minimum
            )
            {
                late++;
            }
            int first = round % 2;
            foreach (int arm in new[] { first, 1 - first })
            {
                long started = TimeProvider.System.GetTimestamp();
                var work = TimeSpan.FromMilliseconds(works[arm]);
                while (TimeProvider.System.GetElapsedTime(started) < work) { }
                await ResponsePadding.UntilAsync(
                    TimeProvider.System,
                    started,
                    Minimum,
                    CancellationToken.None
                );
                if (round >= 5)
                {
                    totals[arm]
                        .Add(
                            TimeProvider
                                .System.GetElapsedTime(started)
                                .TotalMicroseconds
                        );
                }
            }
        }
        return (totals[0], totals[1], late / 40.0);
    }

    // The share of totals that end within 250 us of the minimum.
    private static double Near(List<double> totals) =>
        totals.Count(total => total < Minimum.TotalMicroseconds + 250)
        / (double)totals.Count;

    private static double Median(List<double> values) =>
        values.Order().ElementAt(values.Count / 2);

    // A timestamp that moves only in whole ticks.
    private sealed class CoarseClock(TimeSpan tick) : TimeProvider
    {
        private readonly long _tick = (long)(
            tick.TotalSeconds * Stopwatch.Frequency
        );

        public override long GetTimestamp() =>
            Stopwatch.GetTimestamp() / _tick * _tick;
    }

    // Moves only when one of its timers fires, by the delay that timer
    // was created with, and records each delay.
    private sealed class TimerDrivenClock : TimeProvider
    {
        private long _timestamp;

        public List<TimeSpan> Delays { get; } = [];

        public override long GetTimestamp() => Interlocked.Read(ref _timestamp);

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            Delays.Add(dueTime);
            Interlocked.Add(
                ref _timestamp,
                dueTime.Ticks * Stopwatch.Frequency / TimeSpan.TicksPerSecond
            );
            ThreadPool.QueueUserWorkItem(_ => callback(state));
            return new FiredTimer();
        }
    }

    private sealed class FiredTimer : ITimer
    {
        public bool Change(TimeSpan dueTime, TimeSpan period) => false;

        public void Dispose() { }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    // Half as fast as real time: the padding's spin gives up and waits on
    // the timer, more than once.
    private sealed class HalfSpeedClock : TimeProvider
    {
        public override long GetTimestamp() => Stopwatch.GetTimestamp() / 2;
    }
}

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ResponsePaddingCollection
{
    public const string Name = "Response padding";
}
