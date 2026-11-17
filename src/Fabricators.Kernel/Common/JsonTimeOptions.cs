namespace Fabricators.Kernel.Common;

/// <summary>Output policy for offset-qualified JSON timestamps.</summary>
public sealed class JsonTimeOptions
{
    public bool ConfigureTimestamps { get; set; } = true;
    public bool ConfigureNumbers { get; set; } = true;
    public System.Text.Json.Serialization.JsonNumberHandling NumberHandling { get; set; } =
        System.Text.Json.Serialization.JsonNumberHandling.Strict;

    /// <summary>Explicit per-write zone resolver; mutually exclusive with UTC-only output.</summary>
    public Func<TimeZoneInfo>? OutputZone { get; set; }

    /// <summary>
    /// Normalize DateTimeOffset output to UTC instead of preserving its offset.
    /// Input always normalizes to UTC; DateTime output always requires UTC kind.
    /// </summary>
    public bool NormalizeOutputToUtc { get; set; }
}
