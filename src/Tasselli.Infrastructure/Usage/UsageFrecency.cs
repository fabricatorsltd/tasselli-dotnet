using Tasselli.Application.Usage;

namespace Tasselli.Infrastructure.Usage;

// The frecency of one entry: S(now) = sum of w * 2^(-(now - t_i) / h) over
// its counted uses. The row keeps the score at its last counted use and
// rank = log2(score) + t / h, so ordering by rank is ordering by the current
// score at any read time. t and h are in days since the Unix epoch, as
// doubles.
internal static class UsageFrecency
{
    private const double SecondsPerDay = 86_400;

    public static long EpochTicks { get; } = DateTime.UnixEpoch.Ticks;

    public static double Days(long ticks) =>
        (double)(ticks - EpochTicks) / TimeSpan.TicksPerDay;

    public static int HalfLifeSeconds(TimeSpan halfLife) =>
        (int)halfLife.TotalSeconds;

    public static double HalfLifeDays(int halfLifeSeconds) =>
        halfLifeSeconds / SecondsPerDay;

    // Whether a use at nowTicks is counted, or only sets the last use.
    public static bool Counts(
        UsageRow row,
        long nowTicks,
        TimeSpan coalesceWindow
    ) => nowTicks >= row.CountedUtcTicks + coalesceWindow.Ticks;

    // The values of a counted use; existing is null for a new row. A negative
    // time delta from clock skew between instances never raises a score.
    public static UsageCount Count(
        UsageRow? existing,
        long nowTicks,
        double weight,
        TimeSpan halfLife,
        double maximumScore
    )
    {
        int seconds = HalfLifeSeconds(halfLife);
        double days = HalfLifeDays(seconds);
        double score = weight;
        if (existing is not null)
        {
            double elapsed = Math.Max(
                0,
                (double)(nowTicks - existing.CountedUtcTicks)
                    / TimeSpan.TicksPerDay
            );
            score = existing.Score * Math.Pow(2, -elapsed / days) + weight;
        }
        score = Math.Min(maximumScore, score);
        return new UsageCount(
            score,
            Math.Log2(score) + Days(nowTicks) / days,
            seconds,
            nowTicks
        );
    }

    // The score of a row at nowTicks, for tests and the memory store's order.
    public static double ScoreAt(UsageRow row, long nowTicks)
    {
        double elapsed = Math.Max(
            0,
            (double)(nowTicks - row.CountedUtcTicks) / TimeSpan.TicksPerDay
        );
        return row.Score
            * Math.Pow(2, -elapsed / HalfLifeDays(row.RankHalfLifeSeconds));
    }

    // rank_new = rank_old + days(counted_at) * (1 / h_new - 1 / h_old)
    public static double Rebuilt(UsageRow row, int halfLifeSeconds) =>
        row.Rank
        + Days(row.CountedUtcTicks)
            * (
                1.0 / HalfLifeDays(halfLifeSeconds)
                - 1.0 / HalfLifeDays(row.RankHalfLifeSeconds)
            );
}
