using System.Diagnostics;

namespace Tasselli.Authentication;

// Holds a padded request until its minimum duration has passed on the
// clock. A timer alone ends on a timer tick, so the total kept the request's
// own work time modulo the tick (a skipped intent and mail showed); the
// timer now stops Margin early and a short spin ends at the deadline itself.
// Margin follows how late the timer has been observed to wake, so it covers
// a coarser tick (about 15.6 ms on Windows by default) and a loaded machine,
// within MaximumMargin. A clock that does not keep up with real time ends a
// spin after twice the margin and waits on its timer, rechecking the
// deadline after each wait; a frozen clock (a test clock) returns at that
// point instead, having waited about minimum in real time.
internal static class ResponsePadding
{
    // The least margin: timers on an idle machine woke up to about 2 ms
    // late, and at 2 ms the overshoot still showed, at 4 ms it did not.
    internal static readonly TimeSpan BaseMargin = TimeSpan.FromMilliseconds(4);

    // Caps the spin a late timer can cause, in CPU time per request.
    internal static readonly TimeSpan MaximumMargin = TimeSpan.FromMilliseconds(
        40
    );

    // How late the timer woke, at its highest, decaying by 1/64 per wait.
    // Windows starts at its default tick, so the first requests do not end
    // on one.
    private static long _late = OperatingSystem.IsWindows()
        ? TimeSpan.FromMilliseconds(16).Ticks
        : 0;

    /// <summary>How long before the deadline the timer stops: BaseMargin plus the observed lateness, at most MaximumMargin.</summary>
    internal static TimeSpan Margin
    {
        get
        {
            TimeSpan margin =
                BaseMargin + TimeSpan.FromTicks(Volatile.Read(ref _late));
            return margin < MaximumMargin ? margin : MaximumMargin;
        }
    }

    /// <summary>Waits until minimum has passed since started (a clock timestamp); returns at once when it already has.</summary>
    public static async Task UntilAsync(
        TimeProvider clock,
        long started,
        TimeSpan minimum,
        CancellationToken cancellationToken
    )
    {
        long entered = clock.GetTimestamp();
        TimeSpan margin = Margin;
        TimeSpan coarse = minimum - clock.GetElapsedTime(started) - margin;
        if (coarse > TimeSpan.Zero)
        {
            TimeSpan target = clock.GetElapsedTime(started) + coarse;
            await Task.Delay(coarse, clock, cancellationToken);
            Observe(clock.GetElapsedTime(started) - target);
        }
        TimeSpan spinLimit = margin * 2;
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
            long before = clock.GetTimestamp();
            if (left <= TimeSpan.Zero || before == entered)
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
            if (clock.GetTimestamp() == before)
            {
                return;
            }
        }
    }

    private static void Observe(TimeSpan late)
    {
        long observed = late > TimeSpan.Zero ? late.Ticks : 0;
        long current = Volatile.Read(ref _late);
        long next = Math.Max(observed, current - current / 64);
        // A lost race keeps a neighbour's value, which is as good.
        Interlocked.CompareExchange(ref _late, next, current);
    }
}
