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

namespace Fabricators.Observability;

public sealed class ObservabilityOptions
{
    public string ServiceName { get; set; } = "";
    public string ServiceVersion { get; set; } = "";
    public Uri? OtlpEndpoint { get; set; }
    public double TraceSamplingRatio { get; set; } = 1;
    public bool EnableConsoleSink { get; set; } = true;

    /// <summary>
    /// Opt in to raw ASP.NET request events, which may include full URLs.
    /// Foundation already supplies sanitized request completion events.
    /// </summary>
    public bool IncludeFrameworkRequestLogs { get; set; }
}

public static class ObservabilityRegistration
{
    public const string SourceName = "Fabricators.Observability";

    public static IHostApplicationBuilder AddFabricatorsObservability(
        this IHostApplicationBuilder builder,
        Action<ObservabilityOptions> configure,
        Action<LoggerConfiguration>? configureLogger = null
    ) => builder.AddFoundationObservability(configure, configureLogger);

    public static IHostApplicationBuilder AddFoundationObservability(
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

    public static IHostBuilder AddFoundationObservability(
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
                    .AddSource(SourceName, "Fabricators.Mcp")
                    .AddHttpClientInstrumentation(x =>
                    {
                        x.RecordException = false;
                        x.EnrichWithHttpRequestMessage = (activity, _) =>
                            RemoveUrl(activity);
                        x.EnrichWithHttpResponseMessage = (activity, _) =>
                            RemoveUrl(activity);
                    });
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
                    .AddMeter(
                        SourceName,
                        "Fabricators.Mcp",
                        "Fabricators.Authentication"
                    )
                    .AddHttpClientInstrumentation();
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
                    logging.IncludeFormattedMessage = false;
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
