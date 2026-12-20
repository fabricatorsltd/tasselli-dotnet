using OpenTelemetry.Metrics;

namespace Tasselli.Observability;

// The meter provider of the metrics whose views drop tags, built with the
// main provider and disposed, which flushes it, when the host disposes the
// main provider; a ForceFlush of the main provider does not reach it. Null
// when no reader would export from it.
internal sealed class RedactedMeterProvider(Func<MeterProvider?> build)
    : IDisposable
{
    private readonly Lazy<MeterProvider?> provider = new(build);
    private int disposed;

    public MeterProvider? Provider => provider.Value;

    // Both the main provider and the container dispose it.
    public void Dispose()
    {
        if (
            Interlocked.Exchange(ref disposed, 1) == 0
            && provider.IsValueCreated
        )
        {
            provider.Value?.Dispose();
        }
    }
}

// A further reader of the redacted metrics provider, registered by tests.
internal sealed record RedactedMetricsReader(Func<MetricReader> Create);
