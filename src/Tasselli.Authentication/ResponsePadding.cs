using System.Diagnostics;

namespace Tasselli.Authentication;

// Holds a padded request until its minimum duration has passed on the
// clock. A timer alone ends on a millisecond tick, so the total kept the
// request's own work time modulo a millisecond (a skipped intent and mail
// showed); the timer now stops Margin early and a short spin ends at the
// deadline itself. A clock that does not keep up with real time ends the
// spin after SpinLimit: one that moves waits the rest on its timer, a frozen
// one (a test clock) returns, having waited about minimum in real time.
internal static class ResponsePadding
{
    // Timers fired up to about 2 ms late under load; at 2 ms the overshoot
    // still showed, at 4 ms it did not.
    internal static readonly TimeSpan Margin = TimeSpan.FromMilliseconds(4);

    private static readonly TimeSpan SpinLimit = Margin * 2;

    /// <summary>Waits until minimum has passed since started (a clock timestamp); returns at once when it already has.</summary>
    public static async Task UntilAsync(
        TimeProvider clock,
        long started,
        TimeSpan minimum,
        CancellationToken cancellationToken
    )
    {
        long entered = clock.GetTimestamp();
        TimeSpan coarse = minimum - clock.GetElapsedTime(started) - Margin;
        if (coarse > TimeSpan.Zero)
        {
            await Task.Delay(coarse, clock, cancellationToken);
        }
        long spinning = Stopwatch.GetTimestamp();
        while (clock.GetElapsedTime(started) < minimum)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Stopwatch.GetElapsedTime(spinning) > SpinLimit)
            {
                TimeSpan left = minimum - clock.GetElapsedTime(started);
                if (left > TimeSpan.Zero && clock.GetTimestamp() != entered)
                {
                    await Task.Delay(left, clock, cancellationToken);
                }
                return;
            }
            Thread.SpinWait(20);
        }
    }
}
