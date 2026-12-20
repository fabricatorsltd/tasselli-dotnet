using OpenTelemetry.Metrics;

namespace Tasselli.Observability;

// The meter provider of the metrics whose views drop tags, built with the
// main provider and disposed with the host, which flushes it. Null when no
// reader would export from it.
internal sealed class RedactedMeterProvider(Func<MeterProvider?> build)
    : IDisposable
{
    private readonly Lazy<MeterProvider?> provider = new(build);

    public MeterProvider? Provider => provider.Value;

    public void Dispose()
    {
        if (provider.IsValueCreated)
        {
            provider.Value?.Dispose();
        }
    }
}

// A further reader of the redacted metrics provider, registered by tests.
internal sealed record RedactedMetricsReader(Func<MetricReader> Create);
