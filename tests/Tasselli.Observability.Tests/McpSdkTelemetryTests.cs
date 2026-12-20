using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OpenTelemetry;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using Tasselli.Mcp;
using Tasselli.Mcp.AspNetCore;
using Tasselli.Mcp.Contracts;
using Tasselli.Observability;
using Tasselli.Observability.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The MCP SDK source and meter are always subscribed. What a caller sends as
// a tool name, prompt name, resource URI, method or request id must not reach
// an exporter.
[Collection(TelemetryRegistrationCollection.Name)]
public sealed class McpSdkTelemetryTests
{
    private const string Sdk = "Experimental.ModelContextProtocol";

    private static readonly string[] MetricTags =
    [
        "gen_ai.operation.name",
        "network.transport",
        "network.protocol.name",
        "error.type",
        "rpc.response.status_code",
    ];

    private static readonly string[] SpanTags =
    [
        .. MetricTags,
        "mcp.method.name",
        "gen_ai.tool.name",
        "mcp.protocol.version",
    ];

    [Fact]
    public async Task CallerTextNeverReachesAnExporter()
    {
        string canary = Guid.NewGuid().ToString("N");
        var spans = new ConcurrentQueue<SpanSnapshot>();
        var metrics = new ConcurrentQueue<MetricPoints>();
        await using WebApplication app = await StartAsync(spans, metrics);
        using HttpClient http = app.GetTestClient();

        await PostAsync(
            http,
            "tools/call",
            new { name = "tool-" + canary, arguments = new { } },
            canary
        );
        await PostAsync(
            http,
            "prompts/get",
            new { name = "p-" + canary },
            canary
        );
        await PostAsync(
            http,
            "resources/read",
            new { uri = "test://resource/" + canary },
            canary
        );
        await PostAsync(http, "method-" + canary, new { }, canary);
        await PostAsync(http, "ping", new { }, canary, version: canary);
        await PostAsync(http, "tools/list", new { }, canary);

        TracerProvider tracer =
            app.Services.GetRequiredService<TracerProvider>();
        // The SDK ends its span just after the response is written.
        string[] expected =
        [
            "tools/call unknown",
            "prompts/get",
            "resources/read",
            "_OTHER",
            "tools/list",
        ];
        for (
            int i = 0;
            i < 100
                && !expected.All(name =>
                    spans.Any(x => x.Source == Sdk && x.Name == name)
                );
            i++
        )
        {
            await Task.Delay(50);
            tracer.ForceFlush();
        }
        FlushMetrics(app.Services);

        SpanSnapshot[] sdk = [.. spans.Where(x => x.Source == Sdk)];
        SpanSnapshot call = Assert.Single(sdk, x =>
            x.Name == "tools/call unknown"
        );
        Assert.Equal("unknown", call.Tags["gen_ai.tool.name"]);
        Assert.Equal(ActivityStatusCode.Error, call.Status);
        Assert.Null(call.StatusDescription);
        Assert.Contains(sdk, x => x.Name == "_OTHER");
        Assert.Contains(sdk, x => x.Name == "resources/read");
        Assert.Contains(sdk, x => x.Name == "prompts/get");
        Assert.All(sdk, span =>
            Assert.All(span.Tags.Keys, key => Assert.Contains(key, SpanTags))
        );
        Assert.DoesNotContain(sdk.SelectMany(x => x.Strings()), text =>
            text.Contains(canary, StringComparison.Ordinal)
        );

        MetricPoints[] sdkMetrics = [.. metrics.Where(x => x.Meter == Sdk)];
        MetricPoints duration = Assert.Single(sdkMetrics, x =>
            x.Name == "mcp.server.operation.duration"
        );
        Assert.Equal(
            [0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1, 2, 5, 10, 30, 60, 120, 300],
            duration.Bounds![..^1]
        );
        Assert.Contains(duration.Tags, tags =>
            tags.ContainsKey("gen_ai.operation.name")
        );
        Assert.All(
            sdkMetrics.SelectMany(x => x.Tags).SelectMany(x => x.Keys),
            key => Assert.Contains(key, MetricTags)
        );
        Assert.DoesNotContain(
            sdkMetrics
                .SelectMany(x => x.Tags)
                .SelectMany(x => x.Values)
                .Select(x => x?.ToString() ?? ""),
            text => text.Contains(canary, StringComparison.Ordinal)
        );
    }

    // The SDK validates the protocol version header today; the filter does
    // not rely on it.
    [Theory]
    [InlineData("2025-06-18", "2025-06-18")]
    [InlineData("9999-01-01", "_OTHER")]
    public async Task ProtocolVersionIsBoundedOnSpansAndLeavesTheMetrics(
        string sent,
        string kept
    )
    {
        var spans = new ConcurrentQueue<SpanSnapshot>();
        var metrics = new ConcurrentQueue<MetricPoints>();
        await using WebApplication app = await StartAsync(
            spans,
            metrics,
            options => options.TraceSamplingRatio = 1.0
        );
        using var source = new ActivitySource(Sdk);
        using var meter = new Meter(Sdk);
        Histogram<double> duration = meter.CreateHistogram<double>(
            "tasselli.test.mcp.duration"
        );

        using (Activity? activity = source.StartActivity("ping"))
        {
            Assert.NotNull(activity);
            activity.SetTag("mcp.method.name", "ping");
            activity.SetTag("mcp.protocol.version", sent);
        }
        duration.Record(
            1,
            new KeyValuePair<string, object?>("mcp.protocol.version", sent)
        );
        app.Services.GetRequiredService<TracerProvider>().ForceFlush();
        FlushMetrics(app.Services);

        SpanSnapshot span = Assert.Single(spans, x => x.Source == Sdk);
        Assert.Equal(kept, span.Tags["mcp.protocol.version"]);
        MetricPoints recorded = Assert.Single(metrics, x =>
            x.Name == "tasselli.test.mcp.duration"
        );
        Assert.DoesNotContain(recorded.Tags.SelectMany(x => x.Keys), key =>
            key == "mcp.protocol.version"
        );
    }

    // Without HTTP instrumentation ASP.NET Core still starts a request
    // activity, unrecorded and outside OpenTelemetry. The transport span
    // under it follows the ratio as a root, or the flags of a remote parent.
    [Theory]
    [InlineData(1.0, null, true)]
    [InlineData(0.0, null, false)]
    [InlineData(0.0, "01", true)]
    [InlineData(1.0, "00", false)]
    public async Task TransportSpanWithoutHttpDiagnosticsFollowsTheSampler(
        double ratio,
        string? flags,
        bool exported
    )
    {
        var spans = new ConcurrentQueue<SpanSnapshot>();
        await using WebApplication app = await StartAsync(
            spans,
            new(),
            options => options.TraceSamplingRatio = ratio,
            httpDiagnostics: false
        );
        using HttpClient http = app.GetTestClient();

        string traceId = ActivityTraceId.CreateRandom().ToHexString();
        await PostAsync(
            http,
            "tools/list",
            new { },
            "transport",
            traceParent: flags is null
                ? null
                : $"00-{traceId}-{ActivitySpanId.CreateRandom().ToHexString()}-{flags}"
        );
        await WaitForTransportAsync(app, spans, exported);

        SpanSnapshot[] transport =
        [
            .. spans.Where(x => x.Name == "tasselli.mcp.transport"),
        ];
        Assert.Equal(exported ? 1 : 0, transport.Length);
        Assert.DoesNotContain(spans, x => x.Source == "Microsoft.AspNetCore");
        if (exported && flags is not null)
        {
            Assert.Equal(traceId, transport[0].TraceId);
        }
        if (exported && flags is null)
        {
            // Under the request activity: the root ratio decided, not a
            // missing parent.
            Assert.NotEqual(
                default(ActivitySpanId).ToHexString(),
                transport[0].ParentSpanId
            );
        }
        if (exported)
        {
            Assert.Contains(spans, x => x.Source == Sdk);
        }
        else
        {
            Assert.Empty(spans);
        }
    }

    // With HTTP instrumentation the server span decides, as before: the
    // transport span nests under it, and a remote unsampled parent hides the
    // whole request.
    [Theory]
    [InlineData(null, true)]
    [InlineData("00", false)]
    public async Task TransportSpanWithHttpDiagnosticsFollowsTheServerSpan(
        string? flags,
        bool exported
    )
    {
        var spans = new ConcurrentQueue<SpanSnapshot>();
        await using WebApplication app = await StartAsync(
            spans,
            new(),
            configureHost: builder =>
                builder.Services.AddTasselliRequestCorrelation(options =>
                    options.IncomingTraceContext = TraceContextTrust.Any
                )
        );
        using HttpClient http = app.GetTestClient();

        await PostAsync(
            http,
            "tools/list",
            new { },
            "transport",
            traceParent: flags is null
                ? null
                : $"00-{ActivityTraceId.CreateRandom().ToHexString()}-{ActivitySpanId.CreateRandom().ToHexString()}-{flags}"
        );
        await WaitForTransportAsync(app, spans, exported);

        if (!exported)
        {
            Assert.Empty(spans);
            return;
        }
        // The server span ends after the response.
        TracerProvider tracer =
            app.Services.GetRequiredService<TracerProvider>();
        for (
            int i = 0;
            i < 100 && !spans.Any(x => x.Source == "Microsoft.AspNetCore");
            i++
        )
        {
            await Task.Delay(50);
            tracer.ForceFlush();
        }
        SpanSnapshot server = Assert.Single(spans, x =>
            x.Source == "Microsoft.AspNetCore"
        );
        SpanSnapshot transport = Assert.Single(spans, x =>
            x.Name == "tasselli.mcp.transport"
        );
        Assert.Equal(server.SpanId, transport.ParentSpanId);
    }

    // The SDK continues the trace in params._meta. By default it leaves the
    // body first: no exported span carries the caller's trace id or state,
    // and the SDK span nests under the transport span. Trusted, the SDK span
    // and the tool span under it continue the caller's trace.
    [Theory]
    [InlineData(false, "01")]
    [InlineData(false, "00")]
    [InlineData(true, "01")]
    public async Task CallerTraceContextInMetaFollowsTheOption(
        bool trust,
        string flags
    )
    {
        string canary = Guid.NewGuid().ToString("N");
        string traceId = ActivityTraceId.CreateRandom().ToHexString();
        var spans = new ConcurrentQueue<SpanSnapshot>();
        await using WebApplication app = await StartAsync(
            spans,
            new(),
            trustCallerTraceContext: trust
        );
        using HttpClient http = app.GetTestClient();

        await PostAsync(
            http,
            "tools/call",
            new
            {
                name = "call_tool",
                arguments = new
                {
                    toolId = "maker.app.read",
                    version = "0",
                    contractHash = new string('0', 64),
                    arguments = new { },
                },
                _meta = new
                {
                    traceparent = $"00-{traceId}-{ActivitySpanId.CreateRandom().ToHexString()}-{flags}",
                    tracestate = "canary=" + canary,
                },
            },
            canary
        );
        TracerProvider tracer =
            app.Services.GetRequiredService<TracerProvider>();
        for (
            int i = 0;
            i < 100
                && !(
                    spans.Any(x => x.Source == Sdk)
                    && spans.Any(x =>
                        x.Name.StartsWith(
                            "execute_tool ",
                            StringComparison.Ordinal
                        )
                    )
                    && spans.Any(x => x.Name == "tasselli.mcp.transport")
                );
            i++
        )
        {
            await Task.Delay(50);
            tracer.ForceFlush();
        }

        SpanSnapshot sdk = Assert.Single(spans, x => x.Source == Sdk);
        Assert.Equal("tools/call call_tool", sdk.Name);
        SpanSnapshot tool = Assert.Single(spans, x =>
            x.Name.StartsWith("execute_tool ", StringComparison.Ordinal)
        );
        SpanSnapshot transport = Assert.Single(spans, x =>
            x.Name == "tasselli.mcp.transport"
        );
        Assert.Equal(sdk.SpanId, tool.ParentSpanId);
        Assert.NotEqual(traceId, transport.TraceId);
        if (trust)
        {
            Assert.Equal(traceId, sdk.TraceId);
            Assert.Equal(traceId, tool.TraceId);
            return;
        }
        Assert.Equal(transport.SpanId, sdk.ParentSpanId);
        Assert.Equal(transport.TraceId, tool.TraceId);
        Assert.DoesNotContain(spans.SelectMany(x => x.Strings()), text =>
            text.Contains(traceId, StringComparison.Ordinal)
            || text.Contains(canary, StringComparison.Ordinal)
        );
    }

    // A sampled parent in params._meta cannot force recording past
    // TraceSamplingRatio.
    [Fact]
    public async Task CallerTraceContextInMetaCannotForceSampling()
    {
        var spans = new ConcurrentQueue<SpanSnapshot>();
        await using WebApplication app = await StartAsync(
            spans,
            new(),
            options => options.TraceSamplingRatio = 0
        );
        using HttpClient http = app.GetTestClient();

        await PostAsync(
            http,
            "tools/list",
            new
            {
                _meta = new
                {
                    traceparent = $"00-{ActivityTraceId.CreateRandom().ToHexString()}-{ActivitySpanId.CreateRandom().ToHexString()}-01",
                },
            },
            "forced"
        );
        await WaitForTransportAsync(app, spans, exported: false);

        Assert.Empty(spans);
    }

    // The SDK logs the client name, the method and the exception of a failed
    // handler, which quotes the tool name. The OTLP copy keeps none of them;
    // the Serilog sinks still get the whole event.
    [Fact]
    public async Task CallerTextNeverReachesTheLogExport()
    {
        string canary = Guid.NewGuid().ToString("N");
        using var records = new LogCapture();
        var events = new EventCapture();
        await using WebApplication app = await StartAsync(
            new(),
            new(),
            options =>
            {
                options.OtlpEndpoint = new Uri("http://127.0.0.1:9");
                options.IncludeFormattedMessage = true;
            },
            logger => logger.WriteTo.Sink(events),
            builder =>
                builder.Logging.AddOpenTelemetry(options =>
                    options.AddProcessor(records)
                )
        );
        using HttpClient http = app.GetTestClient();

        await PostAsync(
            http,
            "tools/call",
            new { name = "tool-" + canary, arguments = new { } },
            canary
        );
        await PostAsync(http, "method-" + canary, new { }, canary);
        for (
            int i = 0;
            i < 100
                && !(
                    events.Texts.Any(x =>
                        x.Contains("tool-" + canary, StringComparison.Ordinal)
                    )
                    && events.Texts.Any(x =>
                        x.Contains("method-" + canary, StringComparison.Ordinal)
                    )
                );
            i++
        )
        {
            await Task.Delay(50);
        }

        Assert.Contains(events.Texts, x =>
            x.Contains("tool-" + canary, StringComparison.Ordinal)
        );
        LogSnapshot[] sdk =
        [
            .. records.Logs.Where(x =>
                x.Category.StartsWith(
                    "ModelContextProtocol",
                    StringComparison.Ordinal
                )
            ),
        ];
        Assert.Contains(sdk, x => x.Level == LogLevel.Warning);
        Assert.Contains(sdk, x => x.Level == LogLevel.Information);
        Assert.DoesNotContain(records.Logs.SelectMany(x => x.Texts), text =>
            text.Contains(canary, StringComparison.Ordinal)
        );
    }

    // An exported transport span ends the wait; a missing one is given a
    // second to show up.
    private static async Task WaitForTransportAsync(
        WebApplication app,
        ConcurrentQueue<SpanSnapshot> spans,
        bool exported
    )
    {
        TracerProvider tracer =
            app.Services.GetRequiredService<TracerProvider>();
        for (
            int i = 0;
            i < (exported ? 100 : 20)
                && !spans.Any(x => x.Name == "tasselli.mcp.transport");
            i++
        )
        {
            await Task.Delay(50);
            tracer.ForceFlush();
        }
    }

    private static async Task PostAsync(
        HttpClient http,
        string method,
        object parameters,
        string canary,
        string? version = null,
        string? traceParent = null
    )
    {
        string body = JsonSerializer.Serialize(
            new
            {
                jsonrpc = "2.0",
                id = "id-" + canary,
                method,
                @params = parameters,
            }
        );
        using var request = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = new StringContent(
                body,
                Encoding.UTF8,
                "application/json"
            ),
        };
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.Accept.ParseAdd("text/event-stream");
        if (version is not null)
        {
            request.Headers.Add("MCP-Protocol-Version", version);
        }
        if (traceParent is not null)
        {
            request.Headers.Add("traceparent", traceParent);
        }
        using HttpResponseMessage response = await http.SendAsync(request);
        _ = await response.Content.ReadAsStringAsync();
    }

    private static void FlushMetrics(IServiceProvider services)
    {
        services.GetRequiredService<MeterProvider>().ForceFlush();
        services
            .GetRequiredService<RedactedMeterProvider>()
            .Provider?.ForceFlush();
    }

    private static async Task<WebApplication> StartAsync(
        ConcurrentQueue<SpanSnapshot> spans,
        ConcurrentQueue<MetricPoints> metrics,
        Action<ObservabilityOptions>? configure = null,
        Action<LoggerConfiguration>? configureLogger = null,
        Action<WebApplicationBuilder>? configureHost = null,
        bool httpDiagnostics = true,
        bool trustCallerTraceContext = false
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.AddTasselliObservability(
            options =>
            {
                options.ServiceName = "mcp-sdk-fixture";
                options.EnableConsoleSink = false;
                configure?.Invoke(options);
            },
            configureLogger
        );
        // A real host has the server span, so the SDK spans have a sampled
        // parent.
        if (httpDiagnostics)
        {
            builder.Services.AddTasselliHttpDiagnostics();
        }
        builder.Services.ConfigureOpenTelemetryTracerProvider(tracing =>
            tracing.AddProcessor(
                new SimpleActivityExportProcessor(new SpanExporter(spans))
            )
        );
        builder.Services.ConfigureOpenTelemetryMeterProvider(meters =>
            meters.AddReader(
                new BaseExportingMetricReader(new MetricExporter(metrics))
            )
        );
        // The SDK meter is on the provider of the redacted metrics.
        builder.Services.AddSingleton(
            new RedactedMetricsReader(() =>
                new BaseExportingMetricReader(new MetricExporter(metrics))
            )
        );
        configureHost?.Invoke(builder);
        builder
            .Services.AddAuthorizationBuilder()
            .AddPolicy("mcp", policy => policy.RequireAssertion(_ => true));
        var authority = new Authority();
        builder.Services.AddSingleton<IMcpCallerBinder>(authority);
        builder.Services.AddSingleton<IMcpToolAuthorization>(authority);
        builder.Services.AddTasselliMcpHttp(
            new([
                new TypedMcpTool<Input, string>(
                    "maker.app.read",
                    "maker.app",
                    "1.0.0",
                    "Read",
                    true,
                    false,
                    ["read"],
                    (_, input, _, _) => Task.FromResult(input.Name)
                ),
            ])
        );
        WebApplication app = builder.Build();
        app.UseAuthorization();
        app.MapTasselliMcp("/mcp", "mcp", trustCallerTraceContext);
        await app.StartAsync();
        return app;
    }

    public sealed record Input(string Name);

    private sealed record MetricPoints(
        string Meter,
        string Name,
        List<Dictionary<string, object?>> Tags,
        double[]? Bounds
    );

    private sealed class Authority : IMcpCallerBinder, IMcpToolAuthorization
    {
        public Task<McpCaller> BindAsync(
            ClaimsPrincipal principal,
            CancellationToken cancellationToken
        ) => Task.FromResult(new McpCaller(principal, "tenant/fixture"));

        public Task<bool> AllowsAsync(
            McpCaller caller,
            ToolDescriptor tool,
            CancellationToken cancellationToken
        ) => Task.FromResult(true);
    }

    private sealed record LogSnapshot(
        string Category,
        LogLevel Level,
        string[] Texts
    );

    // Registered after Tasselli's processors: it sees what the OTLP exporter
    // sends.
    private sealed class LogCapture : BaseProcessor<LogRecord>
    {
        public ConcurrentQueue<LogSnapshot> Logs { get; } = new();

        public override void OnEnd(LogRecord data)
        {
            var texts = new List<string>
            {
                data.Body ?? "",
                data.FormattedMessage ?? "",
                data.Exception?.ToString() ?? "",
            };
            foreach (
                KeyValuePair<string, object?> attribute in data.Attributes ?? []
            )
            {
                texts.Add(attribute.Key);
                texts.Add(attribute.Value?.ToString() ?? "");
            }
            Logs.Enqueue(
                new LogSnapshot(
                    data.CategoryName ?? "",
                    data.LogLevel,
                    [.. texts]
                )
            );
        }
    }

    private sealed class EventCapture : ILogEventSink
    {
        public ConcurrentQueue<string> Texts { get; } = new();

        public void Emit(LogEvent logEvent)
        {
            Texts.Enqueue(
                logEvent.RenderMessage(CultureInfo.InvariantCulture)
                    + " "
                    + logEvent.Exception?.ToString()
            );
        }
    }

    private sealed class SpanExporter(ConcurrentQueue<SpanSnapshot> sink)
        : BaseExporter<Activity>
    {
        public override ExportResult Export(in Batch<Activity> batch)
        {
            foreach (Activity activity in batch)
            {
                sink.Enqueue(SpanSnapshot.Of(activity));
            }
            return ExportResult.Success;
        }
    }

    private sealed class MetricExporter(ConcurrentQueue<MetricPoints> sink)
        : BaseExporter<Metric>
    {
        public override ExportResult Export(in Batch<Metric> batch)
        {
            foreach (Metric metric in batch)
            {
                var tags = new List<Dictionary<string, object?>>();
                double[]? bounds = null;
                foreach (MetricPoint point in metric.GetMetricPoints())
                {
                    var values = new Dictionary<string, object?>();
                    foreach (KeyValuePair<string, object?> tag in point.Tags)
                    {
                        values[tag.Key] = tag.Value;
                    }
                    tags.Add(values);
                    if (metric.MetricType == MetricType.Histogram)
                    {
                        var list = new List<double>();
                        foreach (
                            HistogramBucket bucket in point.GetHistogramBuckets()
                        )
                        {
                            list.Add(bucket.ExplicitBound);
                        }
                        bounds = [.. list];
                    }
                }
                sink.Enqueue(
                    new MetricPoints(
                        metric.MeterName,
                        metric.Name,
                        tags,
                        bounds
                    )
                );
            }
            return ExportResult.Success;
        }
    }
}
