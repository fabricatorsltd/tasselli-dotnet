using Fabricators.Application.Security.Detection;

namespace Fabricators.Detection;

// The bounds of DetectionOptions, checked at registration and on start.
internal static class DetectionOptionsRules
{
    // Null when the options are usable, else what is wrong (never a value).
    public static string? Check(DetectionOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (
            options.Key.IsDefault
            || options.Key.Length < DetectionOptions.MinimumKeyBytes
        )
        {
            return DetectionErrors.KeyMissing;
        }
        if (
            options.BucketSize < TimeSpan.FromMinutes(5)
            || options.BucketSize > TimeSpan.FromHours(1)
            || options.BucketSize.Ticks % TimeSpan.TicksPerMinute != 0
            || TimeSpan.TicksPerHour % options.BucketSize.Ticks != 0
        )
        {
            return "BucketSize is a whole number of minutes from 5 minutes to 1 hour that divides an hour.";
        }
        if (options.QueueCapacity is < 1 or > 1_000_000)
        {
            return "QueueCapacity is 1 to 1,000,000.";
        }
        if (
            options.FlushInterval < TimeSpan.FromMilliseconds(50)
            || options.FlushInterval > TimeSpan.FromSeconds(30)
        )
        {
            return "FlushInterval is 50 milliseconds to 30 seconds.";
        }
        if (
            options.MaxAlertsPerSourcePerHour < 1
            || options.MaxAlertsPerPlacementPerHour < 1
            || options.MaxSourcesPerDecoyPerHour < 1
            || options.MaxDrillAlertsPerRun < 1
        )
        {
            return "Every alert cap is at least 1.";
        }
        if (
            options.SignalRetention < TimeSpan.FromDays(7)
            || options.SignalRetention > TimeSpan.FromDays(730)
        )
        {
            return "SignalRetention is 7 days to 2 years.";
        }
        if (!Enum.IsDefined(options.SourcePrecision))
        {
            return "SourcePrecision is Full or Truncated.";
        }
        // The dispatcher measures a delivery's age from the end of its
        // creation bucket, so a shorter limit would fail every delivery.
        if (options.MaxDeliveryAge < options.BucketSize)
        {
            return "MaxDeliveryAge is at least BucketSize.";
        }
        return null;
    }
}
