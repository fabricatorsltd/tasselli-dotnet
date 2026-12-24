using System.Security.Cryptography;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// The retry schedule of a delivery, apart from the store so it can be tested.
internal static class WebhookRetry
{
    // A Retry-After answer lengthens the delay, up to this much, and never
    // shortens it.
    internal static readonly TimeSpan MaximumRetryAfter = TimeSpan.FromHours(1);

    // The delay after attempt n (1-based): an exponential with equal jitter,
    // which never collapses to zero.
    //   ceiling = min(MaximumBackoff, FirstBackoff * 2^(n-1))
    //   delay   = uniform(ceiling / 2, ceiling)
    // jitter answers a number in [0, 1].
    public static TimeSpan Delay(
        int attempt,
        WebhookOptions options,
        TimeSpan? retryAfter,
        Func<double>? jitter = null
    )
    {
        int exponent = Math.Clamp(attempt - 1, 0, 30);
        double ceiling = Math.Min(
            options.MaximumBackoff.Ticks,
            options.FirstBackoff.Ticks * Math.Pow(2, exponent)
        );
        double half = ceiling / 2;
        double fraction = (jitter ?? Jitter)();
        var delay = TimeSpan.FromTicks(
            (long)(half + Math.Clamp(fraction, 0, 1) * half)
        );
        TimeSpan asked =
            retryAfter > MaximumRetryAfter
                ? MaximumRetryAfter
                : retryAfter ?? TimeSpan.Zero;
        return asked > delay ? asked : delay;
    }

    // The ceiling alone, for tests of the bounds.
    public static TimeSpan Ceiling(int attempt, WebhookOptions options) =>
        TimeSpan.FromTicks(
            (long)
                Math.Min(
                    options.MaximumBackoff.Ticks,
                    options.FirstBackoff.Ticks
                        * Math.Pow(2, Math.Clamp(attempt - 1, 0, 30))
                )
        );

    // A random number in [0, 1], for one delay or several that must agree.
    public static double Jitter() =>
        RandomNumberGenerator.GetInt32(0, 1_000_001) / 1_000_000d;
}
