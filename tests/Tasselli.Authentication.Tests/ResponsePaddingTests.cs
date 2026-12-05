using System.Diagnostics;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// The padding of reset, email link and email confirmation requests: the
// total must not keep the request's own work time. A timer alone ended on a
// millisecond tick, so 0.2 ms and 2.7 ms of work came out about 0.5 ms apart
// in every attempt. A saturated machine can wake the padding late by more
// than its margin, so the shift check takes the best of three attempts; no
// attempt may end before the minimum. Alone in its collection, so the rest
// of the suite does not starve the thread pool while it measures.
[Collection(ResponsePaddingCollection.Name)]
public sealed class ResponsePaddingTests
{
    private static readonly TimeSpan Minimum = TimeSpan.FromMilliseconds(20);

    [Fact]
    public async Task TwoWorkTimesEndAtTheSameTimeAndNeverBeforeTheMinimum()
    {
        var shifts = new List<string>();
        for (int attempt = 0; attempt < 3; attempt++)
        {
            (List<double> shorter, List<double> longer) = await MeasureAsync();
            Assert.All(shorter.Concat(longer), total =>
                Assert.True(total >= Minimum.TotalMicroseconds, $"{total}us")
            );
            double shift = Median(longer) - Median(shorter);
            if (Math.Abs(shift) < 200)
            {
                return;
            }
            shifts.Add(
                $"median shift {shift:F1}us, {Median(shorter):F1}us against {Median(longer):F1}us"
            );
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
            TimeSpan.FromSeconds(5)
        );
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
    // the timer and the JIT; totals in microseconds.
    private static async Task<(List<double>, List<double>)> MeasureAsync()
    {
        double[] works = [0.2, 2.7];
        List<double>[] totals =
        [
            [],
            [],
        ];
        for (int round = 0; round < 45; round++)
        {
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
        return (totals[0], totals[1]);
    }

    private static double Median(List<double> values) =>
        values.Order().ElementAt(values.Count / 2);
}

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ResponsePaddingCollection
{
    public const string Name = "Response padding";
}
