using System.Diagnostics;
using OpenTelemetry;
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

    /// <summary>The Npgsql activity source and meter.</summary>
    Npgsql = 1,

    /// <summary>The SqlClient instrumentation for traces and metrics.</summary>
    SqlClient = 2,
}

// Database spans and metrics behind the opt-in options (RFC 0005).
internal static class DatabaseTelemetry
{
    internal const string NpgsqlName = "Npgsql";
    internal const string SqlClientName =
        "OpenTelemetry.Instrumentation.SqlClient";
    internal const string ConnectionState = "db.client.connection.state";

    // The complete set of tags a database span or driver metric keeps.
    internal static readonly string[] AllowedTags =
    [
        "db.system.name",
        "db.system",
        "db.operation.name",
        "db.operation",
        "db.collection.name",
        "db.response.status_code",
        "db.operation.batch.size",
        "server.address",
        "server.port",
        "error.type",
    ];

    public static void Validate(ObservabilityOptions options)
    {
        const DatabaseProviderTelemetry known =
            DatabaseProviderTelemetry.Npgsql
            | DatabaseProviderTelemetry.SqlClient;
        if (
            (options.DatabaseProviders & ~known) != 0
            || !AreValid(options.AdditionalDatabaseSources)
            || !AreValid(options.AdditionalDatabaseMeters)
        )
        {
            throw new ArgumentException("Invalid observability configuration.");
        }
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The tracer provider owns and disposes its processors."
    )]
    public static void ConfigureTracing(
        TracerProviderBuilder tracing,
        ObservabilityOptions options
    )
    {
        if (options.IncludeDatabaseTraces)
        {
            tracing.AddSource(ObservabilityRegistration.DatabaseSourceName);
        }
        if (options.DatabaseProviders.HasFlag(DatabaseProviderTelemetry.Npgsql))
        {
            tracing.AddSource(NpgsqlName);
        }
        if (
            options.DatabaseProviders.HasFlag(
                DatabaseProviderTelemetry.SqlClient
            )
        )
        {
            tracing.AddSqlClientInstrumentation();
        }
        foreach (string source in options.AdditionalDatabaseSources)
        {
            tracing.AddSource(source);
        }
        if (
            options.IncludeDatabaseTraces
            || options.DatabaseProviders != DatabaseProviderTelemetry.None
            || options.AdditionalDatabaseSources.Count > 0
        )
        {
            // Before the exporters the caller adds next.
            tracing.AddProcessor(
                new DatabaseSpanFilter([
                    NpgsqlName,
                    SqlClientName,
                    .. options.AdditionalDatabaseSources,
                ])
            );
        }
    }

    public static void ConfigureMetrics(
        MeterProviderBuilder metrics,
        ObservabilityOptions options
    )
    {
        if (options.DatabaseProviders.HasFlag(DatabaseProviderTelemetry.Npgsql))
        {
            metrics.AddMeter(NpgsqlName);
        }
        if (
            options.DatabaseProviders.HasFlag(
                DatabaseProviderTelemetry.SqlClient
            )
        )
        {
            metrics.AddSqlClientInstrumentation();
        }
        foreach (string meter in options.AdditionalDatabaseMeters)
        {
            metrics.AddMeter(meter);
        }
    }

    public static void ConfigureMetricView(
        MeterProviderBuilder metrics,
        ObservabilityOptions options
    )
    {
        HashSet<string> driverMeters = DriverMeters(options);
        if (driverMeters.Count > 0)
        {
            string[] keys = [.. AllowedTags, ConnectionState];
            metrics.AddView(instrument =>
                driverMeters.Contains(instrument.Meter.Name)
                    ? new MetricStreamConfiguration { TagKeys = keys }
                    : null
            );
        }
    }

    // OpenTelemetry matches source and meter names ignoring case.
    public static HashSet<string> DriverMeters(ObservabilityOptions options)
    {
        var names = new HashSet<string>(
            options.AdditionalDatabaseMeters,
            StringComparer.OrdinalIgnoreCase
        );
        if (options.DatabaseProviders.HasFlag(DatabaseProviderTelemetry.Npgsql))
        {
            names.Add(NpgsqlName);
        }
        if (
            options.DatabaseProviders.HasFlag(
                DatabaseProviderTelemetry.SqlClient
            )
        )
        {
            names.Add(SqlClientName);
        }
        return names;
    }

    // No wildcards: the span filter and the metric views match whole names,
    // so a pattern would subscribe names they do not cover.
    private static bool AreValid(IList<string> names) =>
        names.All(name =>
            !string.IsNullOrWhiteSpace(name)
            && name.Length <= 200
            && name.IndexOfAny(['*', '?']) < 0
        );

    // Removes everything from a database span that is not on the allowlist,
    // and hides a failed one from the exporters that run after it.
    private sealed class DatabaseSpanFilter(string[] driverSources)
        : BaseProcessor<Activity>
    {
        private readonly HashSet<string> sources = new(
            driverSources,
            StringComparer.OrdinalIgnoreCase
        );

        public override void OnEnd(Activity data)
        {
            bool isDatabase = sources.Contains(data.Source.Name);
            if (!isDatabase)
            {
                foreach (KeyValuePair<string, object?> tag in data.TagObjects)
                {
                    if (tag.Key.StartsWith("db.", StringComparison.Ordinal))
                    {
                        isDatabase = true;
                        break;
                    }
                }
            }
            if (!isDatabase)
            {
                return;
            }
            if (CarriesError(data) || IsFailedDriverSpan(data))
            {
                data.ActivityTraceFlags &= ~ActivityTraceFlags.Recorded;
            }
            List<string>? remove = null;
            foreach (KeyValuePair<string, object?> tag in data.TagObjects)
            {
                if (Array.IndexOf(AllowedTags, tag.Key) < 0)
                {
                    (remove ??= []).Add(tag.Key);
                }
            }
            if (remove is not null)
            {
                foreach (string key in remove)
                {
                    data.SetTag(key, null);
                }
            }
            data.DisplayName = Name(data);
        }

        // A driver span that ends in Error is hidden even without text: the
        // command span still shows the failure. The command spans of
        // Tasselli carry no text and stay.
        private static bool IsFailedDriverSpan(Activity data) =>
            data.Status == ActivityStatusCode.Error
            && data.Source.Name != ObservabilityRegistration.DatabaseSourceName;

        private static bool CarriesError(Activity data)
        {
            if (!string.IsNullOrEmpty(data.StatusDescription))
            {
                return true;
            }
            foreach (ActivityEvent e in data.Events)
            {
                if (e.Name == "exception")
                {
                    return true;
                }
            }
            foreach (KeyValuePair<string, object?> tag in data.TagObjects)
            {
                if (
                    tag.Key == "otel.status_description"
                    || tag.Key.StartsWith(
                        "exception.",
                        StringComparison.Ordinal
                    )
                )
                {
                    return true;
                }
            }
            return false;
        }

        private static string Name(Activity data)
        {
            string? operation = Text(data, "db.operation.name")
                ?? Text(data, "db.operation");
            string? collection = Text(data, "db.collection.name");
            if (operation is not null)
            {
                return collection is null
                    ? operation
                    : operation + " " + collection;
            }
            return Text(data, "db.system.name")
                ?? Text(data, "db.system")
                ?? "database";
        }

        private static string? Text(Activity data, string key) =>
            data.GetTagItem(key) is string { Length: > 0 } value ? value : null;
    }
}
