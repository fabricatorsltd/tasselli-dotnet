using System.Diagnostics;

namespace Tasselli.Authentication;

// Holds a padded request until its minimum duration has passed on the
// clock. A timer alone ends on a timer tick, so the total kept the request's
// own work time modulo the tick (a skipped intent and mail showed); the
// timer now stops Margin early and a short spin ends at the deadline itself.
// When a loaded machine wakes the timer after the deadline, the request ends
// then, as before. A clock that does not keep up with real time ends a spin
// after twice the margin and waits on its timer, rechecking the deadline
// after each wait; a clock that has not moved for FrozenAfter of real waits
// (a frozen test clock) is left at that point.
internal static class ResponsePadding
{
    // Timers on Linux and macOS tick every millisecond and woke up to about
    // 2 ms late: at 2 ms the overshoot still showed, at 4 ms it did not.
    // Windows ticks every 15.6 ms by default, so its margin adds one tick.
    // Fixed on purpose: a margin that followed the observed lateness grew
    // with load, and the spin with it.
    internal static readonly TimeSpan Margin = TimeSpan.FromMilliseconds(
        OperatingSystem.IsWindows() ? 20 : 4
    );

    // Longer than any timestamp granularity a clock is expected to have,
    // so a coarse clock is not taken for a frozen one.
    internal static readonly TimeSpan FrozenAfter = TimeSpan.FromMilliseconds(
        100
    );

    /// <summary>Waits until minimum has passed since started (a clock timestamp); returns at once when it already has.</summary>
    public static async Task UntilAsync(
        TimeProvider clock,
        long started,
        TimeSpan minimum,
        CancellationToken cancellationToken
    )
    {
        TimeSpan coarse = minimum - clock.GetElapsedTime(started) - Margin;
        if (coarse > TimeSpan.Zero)
        {
            await Task.Delay(coarse, clock, cancellationToken);
        }
        TimeSpan spinLimit = Margin * 2;
        long moved = clock.GetTimestamp();
        long still = Stopwatch.GetTimestamp();
        while (true)
        {
            long spinning = Stopwatch.GetTimestamp();
            while (clock.GetElapsedTime(started) < minimum)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (Stopwatch.GetElapsedTime(spinning) > spinLimit)
                {
                    break;
                }
                Thread.SpinWait(20);
            }
            TimeSpan left = minimum - clock.GetElapsedTime(started);
            if (left <= TimeSpan.Zero)
            {
                return;
            }
            long now = clock.GetTimestamp();
            if (now != moved)
            {
                moved = now;
                still = Stopwatch.GetTimestamp();
            }
            else if (Stopwatch.GetElapsedTime(still) >= FrozenAfter)
            {
                return;
            }
            // The clock is slower than real time: wait on its timer, at
            // least a millisecond, then check the deadline again.
            await Task.Delay(
                left > TimeSpan.FromMilliseconds(1)
                    ? left
                    : TimeSpan.FromMilliseconds(1),
                clock,
                cancellationToken
            );
        }
    }
}
