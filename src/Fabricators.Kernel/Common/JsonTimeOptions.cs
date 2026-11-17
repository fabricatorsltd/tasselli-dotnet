namespace Fabricators.Kernel.Common;

/// <summary>Output policy for offset-qualified JSON timestamps.</summary>
public sealed class JsonTimeOptions
{
    /// <summary>
    /// Normalize DateTimeOffset output to UTC instead of preserving its offset.
    /// Input always normalizes to UTC; DateTime output always requires UTC kind.
    /// </summary>
    public bool NormalizeOutputToUtc { get; set; }
}
