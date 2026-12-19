namespace Tasselli.Application.Usage;

/// <summary>Trusted host configuration of usage memory. AddTasselliUsage checks IsValid at start.</summary>
public sealed class UsageOptions
{
    /// <summary>1 hour to 365 days, default 14 days.</summary>
    public TimeSpan HalfLife { get; set; } = TimeSpan.FromDays(14);

    /// <summary>30 seconds to 1 hour, default 60 seconds. A use inside the window of the last counted use changes the last use only.</summary>
    public TimeSpan CoalesceWindow { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>1 to 730 days, default 90 days without use.</summary>
    public TimeSpan Retention { get; set; } = TimeSpan.FromDays(90);

    /// <summary>Per subject and scope; 50 to 5000, default 500.</summary>
    public int MaximumEntriesPerScope { get; set; } = 500;

    /// <summary>1 to 32, default 32; also the forget cap.</summary>
    public int MaximumEventsPerBatch { get; set; } = 32;

    /// <summary>1 to 50, default 20.</summary>
    public int MaximumReadLimit { get; set; } = 20;

    /// <summary>10 to 1,000,000, default 10,000.</summary>
    public double MaximumScore { get; set; } = 10_000;

    /// <summary>Each 0.1 to 10; every kind needs an entry.</summary>
    public IDictionary<UsageKind, double> KindWeights { get; } =
        new Dictionary<UsageKind, double>
        {
            [UsageKind.Page] = 1,
            [UsageKind.Action] = 1,
            [UsageKind.Record] = 1,
        };

    /// <summary>100 ms to 10 s, default 2 s; shared by the steps of one read.</summary>
    public TimeSpan ResolverTimeout { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>1 s to 10 s, default 5 s; bounds one RecordAsync.</summary>
    public TimeSpan WriteTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>30 seconds to 30 minutes, default 2 minutes.</summary>
    public TimeSpan ErasureRerunAfter { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>1 minute to 24 hours, default 1 hour.</summary>
    public TimeSpan SweepInterval { get; set; } = TimeSpan.FromHours(1);

    /// <summary>True when every value is within its bounds and WriteTimeout plus 15 seconds is below CoalesceWindow.</summary>
    public bool IsValid() =>
        Within(HalfLife, TimeSpan.FromHours(1), TimeSpan.FromDays(365))
        && Within(
            CoalesceWindow,
            TimeSpan.FromSeconds(30),
            TimeSpan.FromHours(1)
        )
        && Within(Retention, TimeSpan.FromDays(1), TimeSpan.FromDays(730))
        && MaximumEntriesPerScope is >= 50 and <= 5000
        && MaximumEventsPerBatch is >= 1 and <= 32
        && MaximumReadLimit is >= 1 and <= 50
        && double.IsFinite(MaximumScore)
        && MaximumScore is >= 10 and <= 1_000_000
        && Enum.GetValues<UsageKind>()
            .All(kind =>
                KindWeights.TryGetValue(kind, out double weight)
                && double.IsFinite(weight)
                && weight is >= 0.1 and <= 10
            )
        && Within(
            ResolverTimeout,
            TimeSpan.FromMilliseconds(100),
            TimeSpan.FromSeconds(10)
        )
        && Within(
            WriteTimeout,
            TimeSpan.FromSeconds(1),
            TimeSpan.FromSeconds(10)
        )
        && Within(
            ErasureRerunAfter,
            TimeSpan.FromSeconds(30),
            TimeSpan.FromMinutes(30)
        )
        && Within(
            SweepInterval,
            TimeSpan.FromMinutes(1),
            TimeSpan.FromHours(24)
        )
        // A retried batch must land inside one coalesce window: the BFF
        // timeout, the Kit's retry delay and the write timeout add up to it.
        && WriteTimeout + TimeSpan.FromSeconds(15) < CoalesceWindow;

    private static bool Within(
        TimeSpan value,
        TimeSpan minimum,
        TimeSpan maximum
    ) => value >= minimum && value <= maximum;
}
