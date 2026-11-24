using System.Collections.Immutable;

namespace Fabricators.Detection;

/// <summary>How much of a client network partition signals keep.</summary>
public enum NetworkPrecision
{
    /// <summary>The partition as the login paths use it.</summary>
    Full = 1,

    /// <summary>IPv4 truncated to /24 before sealing.</summary>
    Truncated = 2,
}

/// <summary>Trusted host configuration of signals and alerts. ToString is redacted.</summary>
public sealed class DetectionOptions
{
    /// <summary>The minimum detection key length in bytes.</summary>
    public const int MinimumKeyBytes = 32;

    /// <summary>The detection key: seals signals and deliveries and keys every tag; at least 32 random bytes. There is no retired-key support: rotating this key makes existing sealed rows unreadable (purge on rotate).</summary>
    public ImmutableArray<byte> Key { get; set; } = [];

    /// <summary>The time bucket of tags and clear columns, 5 minutes to 1 hour.</summary>
    public TimeSpan BucketSize { get; set; } = TimeSpan.FromHours(1);

    /// <summary>The in-memory queue capacity per severity.</summary>
    public int QueueCapacity { get; set; } = 10_000;

    /// <summary>How often queued signals are flushed.</summary>
    public TimeSpan FlushInterval { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>Alerts per source and hour before suppression.</summary>
    public int MaxAlertsPerSourcePerHour { get; set; } = 20;

    /// <summary>Alerts per placement and hour before suppression.</summary>
    public int MaxAlertsPerPlacementPerHour { get; set; } = 50;

    /// <summary>Distinct sources per decoy and hour before suppression.</summary>
    public int MaxSourcesPerDecoyPerHour { get; set; } = 10;

    /// <summary>Alerts per drill run before the drill cap.</summary>
    public int MaxDrillAlertsPerRun { get; set; } = 50;

    /// <summary>Signal retention, 7 days to 2 years.</summary>
    public TimeSpan SignalRetention { get; set; } = TimeSpan.FromDays(180);

    /// <summary>Full or Truncated (IPv4 /24) source partitions.</summary>
    public NetworkPrecision SourcePrecision { get; set; } =
        NetworkPrecision.Full;

    /// <summary>Deliveries older than this are marked Failed.</summary>
    public TimeSpan MaxDeliveryAge { get; set; } = TimeSpan.FromHours(24);

    /// <summary>Redacted.</summary>
    public override string ToString() => "[detection options]";
}
