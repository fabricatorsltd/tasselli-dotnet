using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using Fabricators.Observability;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

namespace Fabricators.Observability.AspNetCore;

public sealed class RequestDiagnosticsOptions
{
    public bool ExposeInDevelopment { get; set; } = true;
    public string? DisclosurePolicy { get; set; }
}

public static class RequestDiagnostics
{
    private static readonly Meter Meter = new(
        ObservabilityRegistration.SourceName
    );
    private static readonly Histogram<double> ResponseStart =
        Meter.CreateHistogram<double>(
            "fabricators.http.response_start.duration",
            "ms"
        );

    public static IApplicationBuilder UseFabricatorsRequestDiagnostics(
        this IApplicationBuilder app,
        Action<RequestDiagnosticsOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        var options = new RequestDiagnosticsOptions();
        configure?.Invoke(options);
        return app.Use(
            async (context, next) =>
            {
                long start = Stopwatch.GetTimestamp();
                var measurements = new RequestMeasurements();
                using IDisposable scope = measurements.Activate();
                context.Response.OnStarting(async () =>
                {
                    double elapsed = Stopwatch
                        .GetElapsedTime(start)
                        .TotalMilliseconds;
                    ResponseStart.Record(
                        elapsed,
                        new KeyValuePair<string, object?>(
                            "http.route",
                            Route(context)
                        ),
                        new KeyValuePair<string, object?>(
                            "http.response.status_code",
                            context.Response.StatusCode
                        )
                    );
                    IWebHostEnvironment environment =
                        context.RequestServices.GetRequiredService<IWebHostEnvironment>();
                    bool allowed =
                        options.ExposeInDevelopment
                        && environment.IsDevelopment();
                    if (!allowed && options.DisclosurePolicy is not null)
                    {
                        IAuthorizationService authorization =
                            context.RequestServices.GetRequiredService<IAuthorizationService>();
                        allowed = (
                            await authorization.AuthorizeAsync(
                                context.User,
                                context,
                                options.DisclosurePolicy
                            )
                        ).Succeeded;
                    }
                    if (!allowed)
                    {
                        return;
                    }
                    TimingSnapshot snapshot = measurements.Snapshot;
                    string header = string.Create(
                        CultureInfo.InvariantCulture,
                        $"backend;dur={elapsed:F3}"
                    );
                    if (snapshot.DatabaseCount > 0)
                    {
                        header += string.Create(
                            CultureInfo.InvariantCulture,
                            $", db;dur={snapshot.DatabaseMilliseconds:F3};desc=\"count={snapshot.DatabaseCount}\""
                        );
                    }
                    if (snapshot.CacheCount > 0)
                    {
                        header += string.Create(
                            CultureInfo.InvariantCulture,
                            $", cache;dur={snapshot.CacheMilliseconds:F3};desc=\"count={snapshot.CacheCount}\""
                        );
                    }
                    context.Response.Headers["Server-Timing"] = header;
                    if (Activity.Current is { } activity)
                    {
                        context.Response.Headers["X-Fabricators-TraceId"] =
                            activity.TraceId.ToString();
                    }
                });
                ILogger logger = context
                    .RequestServices.GetRequiredService<ILoggerFactory>()
                    .CreateLogger("Fabricators.Http");
                try
                {
                    await next(context);
                    if (logger.IsEnabled(LogLevel.Information))
                    {
                        logger.LogInformation(
                            "HTTP {Method} {Route} completed with {Status}",
                            Method(context),
                            Route(context),
                            context.Response.StatusCode
                        );
                    }
                }
                catch (Exception error)
                {
                    if (logger.IsEnabled(LogLevel.Error))
                    {
                        logger.LogError(
                            "HTTP {Method} {Route} failed with {ErrorType}",
                            Method(context),
                            Route(context),
                            error.GetType().Name
                        );
                    }
                    throw;
                }
            }
        );
    }

    public static IServiceCollection AddFabricatorsHttpDiagnostics(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOpenTelemetry()
            .WithTracing(tracing =>
                tracing.AddAspNetCoreInstrumentation(options =>
                {
                    options.RecordException = false;
                    options.EnrichWithHttpRequest = (activity, _) =>
                        SanitizeUrl(activity, "(pending route)");
                    options.EnrichWithHttpResponse = (activity, response) =>
                        SanitizeUrl(activity, Route(response.HttpContext));
                })
            )
            .WithMetrics(metrics => metrics.AddAspNetCoreInstrumentation());
        return services;
    }

    private static void SanitizeUrl(Activity activity, string route)
    {
        activity.SetTag("url.full", null);
        activity.SetTag("http.url", null);
        activity.SetTag("url.query", null);
        activity.SetTag("http.target", null);
        activity.SetTag("url.path", route);
    }

    private static string Method(HttpContext context) =>
        context.Request.Method switch
        {
            "GET"
            or "POST"
            or "PUT"
            or "PATCH"
            or "DELETE"
            or "HEAD"
            or "OPTIONS" => context.Request.Method,
            _ => "OTHER",
        };

    private static string Route(HttpContext context) =>
        (context.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText
        ?? "(unmatched)";
}
