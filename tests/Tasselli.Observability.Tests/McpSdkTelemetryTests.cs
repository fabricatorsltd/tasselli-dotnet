using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using OpenTelemetry;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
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
        "mcp.protocol.version",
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
        MeterProvider meter = app.Services.GetRequiredService<MeterProvider>();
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
        meter.ForceFlush();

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

    private static async Task PostAsync(
        HttpClient http,
        string method,
        object parameters,
        string canary,
        string? version = null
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
        using HttpResponseMessage response = await http.SendAsync(request);
        _ = await response.Content.ReadAsStringAsync();
    }

    private static async Task<WebApplication> StartAsync(
        ConcurrentQueue<SpanSnapshot> spans,
        ConcurrentQueue<MetricPoints> metrics
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.AddTasselliObservability(options =>
        {
            options.ServiceName = "mcp-sdk-fixture";
            options.EnableConsoleSink = false;
        });
        // A real host has the server span, so the SDK spans have a sampled
        // parent.
        builder.Services.AddTasselliHttpDiagnostics();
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
        app.MapTasselliMcp("/mcp", "mcp");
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
