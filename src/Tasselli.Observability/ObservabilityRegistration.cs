using System.Diagnostics;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry;
using OpenTelemetry.Exporter;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using Serilog.Formatting.Compact;
using ILogger = Microsoft.Extensions.Logging.ILogger;

namespace Tasselli.Observability;

public sealed class ObservabilityOptions
{
    /// <summary>
    /// The service name of the resource. When blank, the
    /// <c>OTEL_SERVICE_NAME</c> variable is used; with neither, registration
    /// throws.
    /// </summary>
    public string ServiceName { get; set; } = "";
    public string ServiceVersion { get; set; } = "";

    /// <summary>
    /// The base URI of the OTLP collector, with the meaning of
    /// <c>OTEL_EXPORTER_OTLP_ENDPOINT</c>, and it wins over the endpoint
    /// variables. Over http/protobuf the signal path (<c>v1/traces</c>,
    /// <c>v1/metrics</c>, <c>v1/logs</c>) is appended, so do not include it;
    /// over gRPC the URI is used as given. The off switches
    /// <c>OTEL_SDK_DISABLED</c> and <c>OTEL_&lt;SIGNAL&gt;_EXPORTER=none</c>
    /// still win.
    /// </summary>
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

    /// <summary>
    /// Removes the destination from outbound HttpClient telemetry: host,
    /// port and peer address tags of the client spans and of the
    /// <c>System.Net.Http</c> metrics, the text of the exception event of a
    /// failed request, and the <c>System.Net.NameResolution</c> metrics.
    /// Recommended for any host that calls tenant- or customer-chosen URLs.
    /// </summary>
    public bool RedactOutboundHttpDestinations { get; set; }

    /// <summary>
    /// Further System.Net.Http metric tags that
    /// <c>RedactOutboundHttpDestinations</c> keeps, such as tags a host adds
    /// with HttpClient metrics enrichment. Registration refuses a blank or
    /// repeated key and any destination key, such as <c>server.address</c>.
    /// </summary>
    public IList<string> KeepOutboundHttpMetricTags { get; } = [];
}

public static partial class ObservabilityRegistration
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
        Register(
            builder.Services,
            builder.Configuration,
            options,
            configureLogger
        );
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
                Register(services, context.Configuration, options, logger =>
                    configureLogger?.Invoke(context, logger)
                );
            }
        );
    }

    private static void Register(
        IServiceCollection services,
        IConfiguration configuration,
        ObservabilityOptions options,
        Action<LoggerConfiguration>? configureLogger
    )
    {
        string serviceName = ResolveServiceName(options, configuration);
        if (
            serviceName.Length > 100
            || options.ServiceVersion.Length > 100
            || options.TraceSamplingRatio is < 0 or > 1
            || double.IsNaN(options.TraceSamplingRatio)
            || options.OtlpEndpoint is not null
                && !EndpointAcceptable(options.OtlpEndpoint)
        )
        {
            throw new ArgumentException("Invalid observability configuration.");
        }
        SignalExport traces = ResolveSignal(options, configuration, "traces");
        SignalExport metrics = ResolveSignal(options, configuration, "metrics");
        SignalExport logs = ResolveSignal(options, configuration, "logs");
        DatabaseTelemetry.Validate(options);
        OutboundHttpTelemetry.Validate(options);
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
            writeToProviders: logs.Enabled
        );
        services
            .AddOpenTelemetry()
            .ConfigureResource(resource =>
                resource.AddService(
                    serviceName,
                    serviceVersion: options.ServiceVersion
                )
            )
            .WithTracing(tracing =>
            {
                tracing
                    .SetSampler(new TraceSampler(options.TraceSamplingRatio))
                    .AddSource([.. TelemetryNames.Sources])
                    .AddHttpClientInstrumentation(x =>
                    {
                        x.RecordException = false;
                        x.EnrichWithHttpRequestMessage = (activity, _) =>
                            RemoveUrl(activity);
                        x.EnrichWithHttpResponseMessage = (activity, _) =>
                            RemoveUrl(activity);
                    });
                OutboundHttpTelemetry.ConfigureTracing(tracing, options);
                DatabaseTelemetry.ConfigureTracing(tracing, options);
                McpSdkTelemetry.ConfigureTracing(tracing);
                if (traces.Enabled)
                {
                    tracing.AddOtlpExporter(traces.Configure);
                }
            })
            .WithMetrics(metricsBuilder =>
            {
                ConfigureMetrics(metricsBuilder, options);
                ((IDeferredMeterProviderBuilder)metricsBuilder).Configure(
                    (provider, builder) =>
                    {
                        // Built with the main provider and disposed with it.
                        RedactedMeterProvider redacted =
                            provider.GetRequiredService<RedactedMeterProvider>();
                        builder.AddInstrumentation(() => redacted);
                        if (redacted.Provider is null)
                        {
                            // A host's own subscription to a redacted meter
                            // is filtered here.
                            ConfigureRedactingViews(builder, options);
                            return;
                        }
                        // It is exported there, so a host's own subscription
                        // here is dropped: no second series, no exemplar.
                        HashSet<string> names = RedactedMeterNames(options);
                        builder.AddView(instrument =>
                            names.Contains(instrument.Meter.Name)
                                ? MetricStreamConfiguration.Drop
                                : null
                        );
                    }
                );
                if (metrics.Enabled)
                {
                    metricsBuilder.AddOtlpExporter(metrics.Configure);
                }
            });
        services.TryAddSingleton(provider => new RedactedMeterProvider(() =>
            BuildRedactedMeterProvider(provider, serviceName, options, metrics)
        ));
        // Once, even when AddTasselliObservability runs twice.
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, ExportStartupLog>(
                services => new ExportStartupLog(
                    services.GetRequiredService<ILoggerFactory>(),
                    [traces, metrics, logs]
                )
            )
        );
        if (logs.Enabled)
        {
            services.AddLogging(builder =>
                builder.AddOpenTelemetry(logging =>
                {
                    logging.SetResourceBuilder(
                        ResourceBuilder
                            .CreateDefault()
                            .AddService(
                                serviceName,
                                serviceVersion: options.ServiceVersion
                            )
                    );
                    logging.IncludeFormattedMessage =
                        options.IncludeFormattedMessage;
                    logging.IncludeScopes = false;
                    // Before the exporter, which sees the redacted record.
                    McpSdkTelemetry.ConfigureLogging(logging);
                    logging.AddOtlpExporter(logs.Configure);
                })
            );
        }
    }

    // The metrics that no view filters, which follow the host's exemplar
    // filter.
    private static void ConfigureMetrics(
        MeterProviderBuilder metrics,
        ObservabilityOptions options
    )
    {
        metrics.AddMeter([
            .. TelemetryNames.Meters.Where(x => x != TelemetryNames.McpSdk),
        ]);
        if (!options.RedactOutboundHttpDestinations)
        {
            metrics.AddHttpClientInstrumentation();
        }
        if (options.IncludeRuntimeMetrics)
        {
            metrics.AddMeter("System.Runtime");
        }
        if (options.IncludeDatabaseMetrics)
        {
            metrics.AddMeter("Microsoft.EntityFrameworkCore");
        }
    }

    // OpenTelemetry matches meter names ignoring case.
    private static HashSet<string> RedactedMeterNames(
        ObservabilityOptions options
    )
    {
        HashSet<string> names = DatabaseTelemetry.DriverMeters(options);
        names.Add(TelemetryNames.McpSdk);
        if (options.RedactOutboundHttpDestinations)
        {
            names.Add(OutboundHttpTelemetry.HttpSourceName);
            names.Add(OutboundHttpTelemetry.NameResolutionMeterName);
        }
        return names;
    }

    private static void ConfigureRedactingViews(
        MeterProviderBuilder metrics,
        ObservabilityOptions options
    )
    {
        OutboundHttpTelemetry.ConfigureMetrics(metrics, options);
        DatabaseTelemetry.ConfigureMetricView(metrics, options);
        McpSdkTelemetry.ConfigureMetrics(metrics);
    }

    // The metrics whose views drop tags get a provider of their own with
    // exemplars off: an exemplar carries the tags a view drops as filtered
    // attributes. It reads the host configuration, as the main provider does,
    // for the exporter, the export interval and the resource. Without a
    // reader it is not built.
    private static MeterProvider? BuildRedactedMeterProvider(
        IServiceProvider services,
        string serviceName,
        ObservabilityOptions options,
        SignalExport metrics
    )
    {
        MetricReader[] readers =
        [
            .. services
                .GetServices<RedactedMetricsReader>()
                .Select(x => x.Create()),
        ];
        if (!metrics.Enabled && readers.Length == 0)
        {
            return null;
        }
        IConfiguration configuration =
            services.GetRequiredService<IConfiguration>();
        MeterProviderBuilder builder = Sdk.CreateMeterProviderBuilder()
            .ConfigureServices(x => x.AddSingleton(configuration))
            .ConfigureResource(resource =>
                resource.AddService(
                    serviceName,
                    serviceVersion: options.ServiceVersion
                )
            )
            .SetExemplarFilter(ExemplarFilterType.AlwaysOff)
            .AddMeter(TelemetryNames.McpSdk);
        if (options.RedactOutboundHttpDestinations)
        {
            builder.AddHttpClientInstrumentation();
        }
        DatabaseTelemetry.ConfigureMetrics(builder, options);
        ConfigureRedactingViews(builder, options);
        foreach (MetricReader reader in readers)
        {
            builder.AddReader(reader);
        }
        if (metrics.Enabled)
        {
            builder.AddOtlpExporter(metrics.Configure);
        }
        return builder.Build();
    }

    private static string ResolveServiceName(
        ObservabilityOptions options,
        IConfiguration configuration
    )
    {
        string? name = string.IsNullOrWhiteSpace(options.ServiceName)
            ? configuration["OTEL_SERVICE_NAME"]
            : options.ServiceName;
        return string.IsNullOrWhiteSpace(name)
            ? throw new ArgumentException(
                "Invalid observability configuration."
            )
            : name;
    }

    private static SignalExport ResolveSignal(
        ObservabilityOptions options,
        IConfiguration configuration,
        string signal
    )
    {
        string exporterVariable = $"OTEL_{signal.ToUpperInvariant()}_EXPORTER";
        if (
            string.Equals(
                configuration["OTEL_SDK_DISABLED"]?.Trim(),
                "true",
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            return SignalExport.Off(signal, "OTEL_SDK_DISABLED");
        }
        if (
            string.Equals(
                configuration[exporterVariable]?.Trim(),
                "none",
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            return SignalExport.Off(signal, exporterVariable + "=none");
        }
        if (options.OtlpEndpoint is { } endpoint)
        {
            return SignalExport.FromOption(signal, endpoint);
        }
        foreach (
            string variable in (string[])
                [
                    $"OTEL_EXPORTER_OTLP_{signal.ToUpperInvariant()}_ENDPOINT",
                    "OTEL_EXPORTER_OTLP_ENDPOINT",
                ]
        )
        {
            string? value = configuration[variable];
            if (string.IsNullOrWhiteSpace(value))
            {
                continue;
            }
            if (
                !Uri.TryCreate(value.Trim(), UriKind.Absolute, out Uri? uri)
                || !EndpointAcceptable(uri)
            )
            {
                throw new ArgumentException(
                    "Invalid observability configuration."
                );
            }
            return SignalExport.FromVariable(
                signal,
                variable,
                uri,
                variable != "OTEL_EXPORTER_OTLP_ENDPOINT"
            );
        }
        return SignalExport.Off(signal, "no endpoint");
    }

    // An absolute http or https URI without user info, query or fragment, so
    // no credential rides in the endpoint and the signal path appended to it
    // stays intact.
    private static bool EndpointAcceptable(Uri endpoint) =>
        endpoint.IsAbsoluteUri
        && endpoint.Scheme is "http" or "https"
        && endpoint.UserInfo.Length == 0
        && endpoint.Query.Length == 0
        && endpoint.Fragment.Length == 0;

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

    private sealed record SignalExport(
        string Signal,
        bool Enabled,
        string Source,
        Uri? Endpoint,
        Uri? OptionEndpoint,
        Uri? ExactEndpoint = null
    )
    {
        public static SignalExport Off(string signal, string reason) =>
            new(signal, false, reason, null, null);

        public static SignalExport FromOption(string signal, Uri endpoint) =>
            new(
                signal,
                true,
                nameof(ObservabilityOptions.OtlpEndpoint),
                endpoint,
                endpoint
            );

        public static SignalExport FromVariable(
            string signal,
            string variable,
            Uri endpoint,
            bool signalSpecific
        ) =>
            new(
                signal,
                true,
                variable,
                endpoint,
                null,
                signalSpecific ? endpoint : null
            );

        // A base URI the host chose gets the signal path when the exporter
        // speaks http/protobuf. The general variable is left to the SDK. A
        // signal variable is set as given, because the SDK does not read it
        // from the host configuration (OpenTelemetry 1.21.0).
        public void Configure(OtlpExporterOptions exporter)
        {
            if (ExactEndpoint is not null)
            {
                exporter.Endpoint = ExactEndpoint;
                return;
            }
            if (OptionEndpoint is null)
            {
                return;
            }
            if (exporter.Protocol != OtlpExportProtocol.HttpProtobuf)
            {
                exporter.Endpoint = OptionEndpoint;
                return;
            }
            var builder = new UriBuilder(OptionEndpoint);
            builder.Path = builder.Path.TrimEnd('/') + "/v1/" + Signal;
            exporter.Endpoint = builder.Uri;
        }
    }

    private sealed class ExportStartupLog(
        ILoggerFactory loggerFactory,
        IReadOnlyList<SignalExport> signals
    ) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken)
        {
            ILogger logger = loggerFactory.CreateLogger(SourceName);
            foreach (SignalExport signal in signals)
            {
                if (signal.Endpoint is null)
                {
                    ExportLog.Off(logger, signal.Signal, signal.Source);
                }
                else
                {
                    ExportLog.On(
                        logger,
                        signal.Signal,
                        signal.Source,
                        signal.Endpoint.Scheme,
                        signal.Endpoint.Host,
                        signal.Endpoint.Port
                    );
                }
            }
            // The OTLP headers go to every endpoint; over http to another
            // host they travel in cleartext.
            foreach (
                Uri endpoint in signals
                    .Select(signal => signal.Endpoint)
                    .OfType<Uri>()
                    .Where(endpoint =>
                        endpoint.Scheme == Uri.UriSchemeHttp
                        && !endpoint.IsLoopback
                    )
                    .DistinctBy(endpoint => (endpoint.Host, endpoint.Port))
            )
            {
                ExportLog.Cleartext(
                    logger,
                    endpoint.Scheme,
                    endpoint.Host,
                    endpoint.Port
                );
            }
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }

    private static partial class ExportLog
    {
        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Telemetry export for {Signal} is on, from {Source}, to {Scheme}://{Host}:{Port}."
        )]
        public static partial void On(
            ILogger logger,
            string signal,
            string source,
            string scheme,
            string host,
            int port
        );

        [LoggerMessage(
            Level = LogLevel.Warning,
            Message = "Telemetry export to {Scheme}://{Host}:{Port} is not encrypted: the OTLP headers are sent in cleartext."
        )]
        public static partial void Cleartext(
            ILogger logger,
            string scheme,
            string host,
            int port
        );

        [LoggerMessage(
            Level = LogLevel.Information,
            Message = "Telemetry export for {Signal} is off: {Reason}."
        )]
        public static partial void Off(
            ILogger logger,
            string signal,
            string reason
        );
    }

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
