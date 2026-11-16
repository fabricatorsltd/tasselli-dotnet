namespace Fabricators.Templating.Scriban;

/// <summary>Bounds the private, process-local cache of parsed template syntax.</summary>
public sealed class TemplateCacheOptions
{
    public bool Enabled { get; set; } = true;
    public int MaximumEntries { get; set; } = 128;
    public TimeSpan Duration { get; set; } = TimeSpan.FromMinutes(30);

    public bool IsValid() =>
        MaximumEntries is >= 1 and <= 4096
        && Duration >= TimeSpan.FromSeconds(1)
        && Duration <= TimeSpan.FromDays(1);
}

/// <summary>Contains counts only, never source text, keys or render data.</summary>
public sealed record TemplateCacheStatistics(
    long ParseCount,
    int CachedEntries
);
