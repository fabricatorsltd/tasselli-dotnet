using System.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using Serilog.Formatting.Compact;

namespace Tasselli.Observability;

public sealed class ObservabilityOptions
{
    public string ServiceName { get; set; } = "";
    public string ServiceVersion { get; set; } = "";
    public Uri? OtlpEndpoint { get; set; }
    public double TraceSamplingRatio { get; set; } = 1;
    public bool EnableConsoleSink { get; set; } = true;

    /// <summary>
    /// Opt in to raw ASP.NET request events, which may include full URLs.
    /// Tasselli already supplies sanitized request completion events.
    /// </summary>
    public bool IncludeFrameworkRequestLogs { get; set; }

    /// <summary>
    /// Subscribes to the .NET <c>System.Runtime</c> meter: GC, memory, CPU,
    /// thread pool, lock contention and exception counts.
    /// </summary>
    public bool IncludeRuntimeMetrics { get; set; }

    /// <summary>
    /// Exports the <c>Tasselli.Database</c> command spans that
    /// <c>AddTasselliDatabaseTracing</c> records.
    /// </summary>
    public bool IncludeDatabaseTraces { get; set; }

    /// <summary>
    /// Subscribes to the <c>Microsoft.EntityFrameworkCore</c> meter.
    /// </summary>
    public bool IncludeDatabaseMetrics { get; set; }

    /// <summary>
    /// Driver spans and metrics of the known database providers, filtered to
    /// an allowlist of tags.
    /// </summary>
    public DatabaseProviderTelemetry DatabaseProviders { get; set; }

    /// <summary>
    /// Activity source names of other database drivers, filtered like the
    /// known providers.
    /// </summary>
    public IList<string> AdditionalDatabaseSources { get; } = [];

    /// <summary>
    /// Meter names of other database drivers, filtered like the known
    /// providers.
    /// </summary>
    public IList<string> AdditionalDatabaseMeters { get; } = [];

    /// <summary>
    /// Adds the formatted message to exported log records. Argument values
    /// already leave as attributes; the body repeats them as text.
    /// </summary>
    public bool IncludeFormattedMessage { get; set; }
}

public static class ObservabilityRegistration
{
    public const string SourceName = "Tasselli.Observability";

    /// <summary>
    /// The activity source of the database command spans.
    /// </summary>
    public const string DatabaseSourceName = "Tasselli.Database";

    public static IHostApplicationBuilder AddTasselliObservability(
        this IHostApplicationBuilder builder,
        Action<ObservabilityOptions> configure,
        Action<LoggerConfiguration>? configureLogger = null
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configure);
        var options = new ObservabilityOptions();
        configure(options);
        Register(builder.Services, options, configureLogger);
        return builder;
    }

    public static IHostBuilder AddTasselliObservability(
        this IHostBuilder builder,
        Action<HostBuilderContext, ObservabilityOptions> configure,
        Action<HostBuilderContext, LoggerConfiguration>? configureLogger = null
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configure);
        return builder.ConfigureServices(
            (context, services) =>
            {
                var options = new ObservabilityOptions();
                configure(context, options);
                Register(services, options, logger =>
                    configureLogger?.Invoke(context, logger)
                );
            }
        );
    }

    private static void Register(
        IServiceCollection services,
        ObservabilityOptions options,
        Action<LoggerConfiguration>? configureLogger
    )
    {
        if (
            string.IsNullOrWhiteSpace(options.ServiceName)
            || options.ServiceName.Length > 100
            || options.ServiceVersion.Length > 100
            || options.TraceSamplingRatio is < 0 or > 1
            || double.IsNaN(options.TraceSamplingRatio)
            || options.OtlpEndpoint is not null
                && (
                    !options.OtlpEndpoint.IsAbsoluteUri
                    || options.OtlpEndpoint.Scheme is not ("http" or "https")
                )
        )
        {
            throw new ArgumentException("Invalid observability configuration.");
        }
        DatabaseTelemetry.Validate(options);
        services.AddLogging(logging => logging.ClearProviders());
        bool includeFrameworkRequests = options.IncludeFrameworkRequestLogs;
        services.AddSerilog(
            (_, logger) =>
            {
                logger
                    .Enrich.FromLogContext()
                    .Enrich.With<TraceCorrelationEnricher>()
                    .Filter.ByExcluding(value =>
                        IsSensitiveFrameworkLog(value, includeFrameworkRequests)
                    );
                if (options.EnableConsoleSink)
                {
                    logger.WriteTo.Console(new CompactJsonFormatter());
                }
                configureLogger?.Invoke(logger);
            },
            writeToProviders: options.OtlpEndpoint is not null
        );
        services
            .AddOpenTelemetry()
            .ConfigureResource(resource =>
                resource.AddService(
                    options.ServiceName,
                    serviceVersion: options.ServiceVersion
                )
            )
            .WithTracing(tracing =>
            {
                tracing
                    .SetSampler(
                        new ParentBasedSampler(
                            new TraceIdRatioBasedSampler(
                                options.TraceSamplingRatio
                            )
                        )
                    )
                    .AddSource([.. TelemetryNames.Sources])
                    .AddHttpClientInstrumentation(x =>
                    {
                        x.RecordException = false;
                        x.EnrichWithHttpRequestMessage = (activity, _) =>
                            RemoveUrl(activity);
                        x.EnrichWithHttpResponseMessage = (activity, _) =>
                            RemoveUrl(activity);
                    });
                DatabaseTelemetry.ConfigureTracing(tracing, options);
                if (options.OtlpEndpoint is not null)
                {
                    tracing.AddOtlpExporter(x =>
                        x.Endpoint = options.OtlpEndpoint
                    );
                }
            })
            .WithMetrics(metrics =>
            {
                metrics
                    .AddMeter([.. TelemetryNames.Meters])
                    .AddHttpClientInstrumentation();
                if (options.IncludeRuntimeMetrics)
                {
                    metrics.AddMeter("System.Runtime");
                }
                DatabaseTelemetry.ConfigureMetrics(metrics, options);
                if (options.OtlpEndpoint is not null)
                {
                    metrics.AddOtlpExporter(x =>
                        x.Endpoint = options.OtlpEndpoint
                    );
                }
            });
        if (options.OtlpEndpoint is not null)
        {
            services.AddLogging(builder =>
                builder.AddOpenTelemetry(logging =>
                {
                    logging.SetResourceBuilder(
                        ResourceBuilder
                            .CreateDefault()
                            .AddService(
                                options.ServiceName,
                                serviceVersion: options.ServiceVersion
                            )
                    );
                    logging.IncludeFormattedMessage =
                        options.IncludeFormattedMessage;
                    logging.IncludeScopes = false;
                    logging.AddOtlpExporter(x =>
                        x.Endpoint = options.OtlpEndpoint
                    );
                })
            );
        }
    }

    private static void RemoveUrl(Activity activity)
    {
        activity.SetTag("url.full", null);
        activity.SetTag("http.url", null);
        activity.SetTag("url.query", null);
        activity.SetTag("url.path", null);
        activity.SetTag("http.target", null);
    }

    private static bool IsSensitiveFrameworkLog(
        LogEvent logEvent,
        bool includeFrameworkRequests
    ) =>
        logEvent.Properties.TryGetValue(
            "SourceContext",
            out LogEventPropertyValue? value
        )
        && value is ScalarValue { Value: string category }
        && (
            !includeFrameworkRequests
                && category == "Microsoft.AspNetCore.Hosting.Diagnostics"
            || category == "Microsoft.EntityFrameworkCore.Database.Command"
        )
        && logEvent.Level < LogEventLevel.Error;

    private sealed class TraceCorrelationEnricher : ILogEventEnricher
    {
        public void Enrich(
            LogEvent logEvent,
            ILogEventPropertyFactory propertyFactory
        )
        {
            Activity? activity = Activity.Current;
            if (activity is null)
            {
                return;
            }
            logEvent.AddPropertyIfAbsent(
                propertyFactory.CreateProperty(
                    "TraceId",
                    activity.TraceId.ToString()
                )
            );
            logEvent.AddPropertyIfAbsent(
                propertyFactory.CreateProperty(
                    "SpanId",
                    activity.SpanId.ToString()
                )
            );
        }
    }
}
