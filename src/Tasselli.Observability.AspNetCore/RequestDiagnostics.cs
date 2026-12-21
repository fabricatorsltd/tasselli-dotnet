using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Observability.AspNetCore;

public sealed class RequestDiagnosticsOptions
{
    /// <summary>
    /// Low-level compatibility opt-in; prefer the permission-gated Tasselli
    /// middleware.
    /// </summary>
    public bool ExposeInDevelopment { get; set; }
    public string? DisclosurePolicy { get; set; }

    /// <summary>
    /// Optional enrichment check. When supplied, this is the sole disclosure
    /// decision; false never falls back to Development or an authorization policy.
    /// </summary>
    public Func<
        HttpContext,
        CancellationToken,
        Task<bool>
    >? DisclosurePredicate { get; set; }
    public string? JsonHeaderName { get; set; }
    public Func<RequestTimingReport, object>? JsonPayloadFactory { get; set; }
}

public sealed record RequestTimingReport(
    double BackendMilliseconds,
    TimingSnapshot Measurements,
    int HttpStatus,
    string? TraceId
);

public static class RequestDiagnostics
{
    private static readonly Meter Meter = new(
        ObservabilityRegistration.SourceName
    );
    private static readonly Histogram<double> ResponseStart =
        Meter.CreateHistogram<double>(
            "tasselli.http.response_start.duration",
            "ms"
        );

    private static readonly Action<
        ILogger,
        string,
        string,
        int,
        Exception?
    > RequestCompleted = LoggerMessage.Define<string, string, int>(
        LogLevel.Information,
        default,
        "HTTP {Method} {Route} completed with {Status}"
    );

    public static IApplicationBuilder UseTasselliRequestDiagnosticsWithPolicy(
        this IApplicationBuilder app,
        Action<RequestDiagnosticsOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        var options = new RequestDiagnosticsOptions();
        configure?.Invoke(options);
        if (
            options.JsonHeaderName is { } name
            && (
                name.Length is < 3 or > 64
                || !name.StartsWith("X-", StringComparison.OrdinalIgnoreCase)
                || name.Any(character =>
                    !char.IsAsciiLetterOrDigit(character) && character != '-'
                )
            )
        )
        {
            throw new ArgumentException("Invalid timing JSON header name.");
        }
        return app.Use(
            async (context, next) =>
            {
                var measurements = new RequestMeasurements();
                using IDisposable scope = measurements.Activate();
                context.Response.OnStarting(async () =>
                {
                    TimingSnapshot snapshot = measurements.Snapshot;
                    double elapsed = snapshot.TotalMilliseconds;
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
                    context.Response.Headers[TasselliTraceId.HeaderName] =
                        TasselliTraceId.Get(context);
                    if (!AllowsDiagnosticHeaders(context.Response))
                    {
                        return;
                    }
                    IWebHostEnvironment environment =
                        context.RequestServices.GetRequiredService<IWebHostEnvironment>();
                    bool allowed =
                        options.ExposeInDevelopment
                        && environment.IsDevelopment();
                    if (options.DisclosurePredicate is not null)
                    {
                        allowed = await options.DisclosurePredicate(
                            context,
                            context.RequestAborted
                        );
                    }
                    else if (!allowed && options.DisclosurePolicy is not null)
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
                    string header = string.Create(
                        CultureInfo.InvariantCulture,
                        $"backend;dur={elapsed:F3}, total;dur={elapsed:F3}, endpoint;dur={snapshot.EndpointMilliseconds:F3}"
                    );
                    foreach (TimingPhase phase in snapshot.Phases)
                    {
                        header += string.Create(
                            CultureInfo.InvariantCulture,
                            $", {phase.Name};dur={phase.Milliseconds:F3}"
                        );
                    }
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
                    if (
                        StringValues.IsNullOrEmpty(
                            context.Response.Headers.CacheControl
                        )
                    )
                    {
                        context.Response.Headers.CacheControl = "no-store";
                    }
                    context.Response.Headers["Server-Timing"] = header;
                    if (options.JsonHeaderName is not null)
                    {
                        var report = new RequestTimingReport(
                            elapsed,
                            snapshot,
                            context.Response.StatusCode,
                            Activity.Current?.TraceId.ToString()
                        );
                        string json = JsonSerializer.Serialize(
                            options.JsonPayloadFactory?.Invoke(report)
                                ?? report,
                            JsonSerializerOptions.Web
                        );
                        if (json.Length <= 8192)
                        {
                            context.Response.Headers[options.JsonHeaderName] =
                                json;
                        }
                    }
                });
                ILogger logger = context
                    .RequestServices.GetRequiredService<ILoggerFactory>()
                    .CreateLogger("Tasselli.Http");
                try
                {
                    await next(context);
                    if (logger.IsEnabled(LogLevel.Information))
                    {
                        RequestCompleted(
                            logger,
                            Method(context),
                            Route(context),
                            context.Response.StatusCode,
                            null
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

    public static IServiceCollection AddTasselliHttpDiagnostics(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddTasselliRequestCorrelation();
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

    /// <summary>
    /// Place after the middleware whose forward phase has completed.
    /// </summary>
    public static IApplicationBuilder StampTasselliTimingPhase(
        this IApplicationBuilder app,
        string name
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        RequestMeasurements.ValidatePhaseName(name);
        return app.Use(
            (context, next) =>
            {
                RequestMeasurements.Current?.CompletePhase(name);
                return next(context);
            }
        );
    }

    private static bool AllowsDiagnosticHeaders(HttpResponse response)
    {
        if (
            response.StatusCode == StatusCodes.Status304NotModified
            || !StringValues.IsNullOrEmpty(response.Headers.Expires)
            || !StringValues.IsNullOrEmpty(response.Headers.ETag)
            || !StringValues.IsNullOrEmpty(response.Headers.LastModified)
            || !StringValues.IsNullOrEmpty(response.Headers.Age)
        )
        {
            return false;
        }
        StringValues value = response.Headers.CacheControl;
        // Respect explicit application caching, including revalidation. Private
        // diagnostic headers must not become part of a cached representation.
        return StringValues.IsNullOrEmpty(value)
            || CacheControlHeaderValue.TryParse(
                value.ToString(),
                out CacheControlHeaderValue? policy
            ) && policy.NoStore;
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
