using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

namespace Tasselli.Observability;

/// <summary>
/// The database providers whose driver telemetry Tasselli can add.
/// </summary>
[Flags]
public enum DatabaseProviderTelemetry
{
    /// <summary>No driver telemetry.</summary>
    None = 0,

    /// <summary>The <c>Npgsql</c> activity source and meter.</summary>
    Npgsql = 1,

    /// <summary>The SqlClient instrumentation for traces and metrics.</summary>
    SqlClient = 2,
}

// Database spans and metrics behind the opt-in options (RFC 0005).
internal static class DatabaseTelemetry
{
    public static void Validate(ObservabilityOptions options) { }

    public static void ConfigureTracing(
        TracerProviderBuilder tracing,
        ObservabilityOptions options
    )
    {
        if (options.IncludeDatabaseTraces)
        {
            tracing.AddSource(ObservabilityRegistration.DatabaseSourceName);
        }
    }

    public static void ConfigureMetrics(
        MeterProviderBuilder metrics,
        ObservabilityOptions options
    )
    {
        if (options.IncludeDatabaseMetrics)
        {
            metrics.AddMeter("Microsoft.EntityFrameworkCore");
        }
    }
}
