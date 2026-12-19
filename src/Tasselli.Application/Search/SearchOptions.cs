namespace Tasselli.Application.Search;

/// <summary>
/// Trusted host configuration of search. The options change without a
/// restart through a validated snapshot; the bulkhead and breaker sizes stay
/// fixed for the life of the process.
/// </summary>
public sealed class SearchOptions
{
    /// <summary>After trimming; 1 to 10, default 2.</summary>
    public int MinimumQueryLength { get; set; } = 2;

    /// <summary>16 to 500, default 200.</summary>
    public int MaximumQueryLength { get; set; } = 200;

    /// <summary>200 ms to 15 s, default 2 s.</summary>
    public TimeSpan Deadline { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>100 ms to 15 s, default 1 s; cut to Deadline at use.</summary>
    public TimeSpan ProviderTimeout { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>Bounds the scope source, the binder, the availability call and all permission checks of one request together; 100 ms to 10 s, default 2 s.</summary>
    public TimeSpan AuthorizationTimeout { get; set; } =
        TimeSpan.FromSeconds(2);

    /// <summary>1 to 100, default 20.</summary>
    public int MaximumResultsPerProvider { get; set; } = 20;

    /// <summary>1 to 200, default 50.</summary>
    public int MaximumResults { get; set; } = 50;

    /// <summary>0 to 32, default 8.</summary>
    public int MaximumFilters { get; set; } = 8;

    /// <summary>1 to MaximumFilters (at least 1), default 4.</summary>
    public int MaximumFiltersPerInterpreter { get; set; } = 4;

    /// <summary>1 ms to 500 ms, default 20 ms; a slower interpreter is logged, never interrupted.</summary>
    public TimeSpan InterpreterBudget { get; set; } =
        TimeSpan.FromMilliseconds(20);

    /// <summary>Per provider and instance; 1 to 256, default 16. Fixed after start.</summary>
    public int MaximumConcurrentCalls { get; set; } = 16;

    /// <summary>Per provider and instance; 1 to MaximumConcurrentCalls, default 4. Fixed after start.</summary>
    public int MaximumAbandonedCalls { get; set; } = 4;

    /// <summary>5 s to 5 min, default 30 s. Fixed after start.</summary>
    public TimeSpan BreakDuration { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Each greater than 0 and at most 10; a provider without an entry weighs 1.</summary>
    public IDictionary<string, double> Weights { get; } =
        new Dictionary<string, double>(StringComparer.Ordinal);

    /// <summary>Each 100 ms to 15 s.</summary>
    public IDictionary<string, TimeSpan> ProviderTimeouts { get; } =
        new Dictionary<string, TimeSpan>(StringComparer.Ordinal);
}
