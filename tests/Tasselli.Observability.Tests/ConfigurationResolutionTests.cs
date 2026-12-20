using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using Serilog.Core;
using Serilog.Events;
using Tasselli.Observability;

namespace Tasselli.Integrations.Tests;

// Values come from the builder's in-memory configuration, never from the
// process environment. Meters and sources are process-wide, so these tests
// share the collection that runs alone.
[Collection(TelemetryRegistrationCollection.Name)]
public sealed class ConfigurationResolutionTests
{
    private const string Category = "Tasselli.Observability";
    private const string General = "OTEL_EXPORTER_OTLP_ENDPOINT";
    private const string TracesVariable = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT";

    public static TheoryData<
        string,
        string?,
        string,
        string,
        string
    > Outcomes =>
        new()
        {
            {
                "",
                null,
                "off no endpoint",
                "off no endpoint",
                "off no endpoint"
            },
            {
                General + "=http://collector.example:4317",
                null,
                "on " + General + " http://collector.example:4317",
                "on " + General + " http://collector.example:4317",
                "on " + General + " http://collector.example:4317"
            },
            {
                TracesVariable + "=https://traces.example",
                null,
                "on " + TracesVariable + " https://traces.example:443",
                "off no endpoint",
                "off no endpoint"
            },
            {
                General
                    + "=http://general.example:1;"
                    + TracesVariable
                    + "=http://traces.example:2",
                null,
                "on " + TracesVariable + " http://traces.example:2",
                "on " + General + " http://general.example:1",
                "on " + General + " http://general.example:1"
            },
            {
                General + "=http://variable.example:1",
                "https://option.example",
                "on OtlpEndpoint https://option.example:443",
                "on OtlpEndpoint https://option.example:443",
                "on OtlpEndpoint https://option.example:443"
            },
            {
                TracesVariable + "=http://variable.example:1",
                "http://option.example:9",
                "on OtlpEndpoint http://option.example:9",
                "on OtlpEndpoint http://option.example:9",
                "on OtlpEndpoint http://option.example:9"
            },
            {
                "OTEL_SDK_DISABLED=true",
                "http://option.example:9",
                "off OTEL_SDK_DISABLED",
                "off OTEL_SDK_DISABLED",
                "off OTEL_SDK_DISABLED"
            },
            {
                "OTEL_SDK_DISABLED=TRUE;" + General + "=http://v.example:1",
                null,
                "off OTEL_SDK_DISABLED",
                "off OTEL_SDK_DISABLED",
                "off OTEL_SDK_DISABLED"
            },
            {
                "OTEL_SDK_DISABLED=false",
                "http://option.example:9",
                "on OtlpEndpoint http://option.example:9",
                "on OtlpEndpoint http://option.example:9",
                "on OtlpEndpoint http://option.example:9"
            },
            {
                "OTEL_TRACES_EXPORTER=none",
                "http://option.example:9",
                "off OTEL_TRACES_EXPORTER=none",
                "on OtlpEndpoint http://option.example:9",
                "on OtlpEndpoint http://option.example:9"
            },
            {
                "OTEL_METRICS_EXPORTER=none",
                "http://option.example:9",
                "on OtlpEndpoint http://option.example:9",
                "off OTEL_METRICS_EXPORTER=none",
                "on OtlpEndpoint http://option.example:9"
            },
            {
                "OTEL_LOGS_EXPORTER=None",
                "http://option.example:9",
                "on OtlpEndpoint http://option.example:9",
                "on OtlpEndpoint http://option.example:9",
                "off OTEL_LOGS_EXPORTER=none"
            },
            {
                "OTEL_LOGS_EXPORTER=none;" + General + "=http://v.example:1",
                null,
                "on " + General + " http://v.example:1",
                "on " + General + " http://v.example:1",
                "off OTEL_LOGS_EXPORTER=none"
            },
            {
                "OTEL_TRACES_EXPORTER=otlp;OTEL_METRICS_EXPORTER=console",
                "http://option.example:9",
                "on OtlpEndpoint http://option.example:9",
                "on OtlpEndpoint http://option.example:9",
                "on OtlpEndpoint http://option.example:9"
            },
        };

    [Fact]
    public async Task ServiceNameOptionBeatsVariable()
    {
        using IHost host = await StartAsync(
            "OTEL_SERVICE_NAME=from-variable",
            x => x.ServiceName = "from-option"
        );
        Assert.Equal("from-option", ServiceNameOf(host));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task ServiceNameVariableFillsABlankOption(string option)
    {
        using IHost host = await StartAsync(
            "OTEL_SERVICE_NAME=from-variable",
            x => x.ServiceName = option
        );
        Assert.Equal("from-variable", ServiceNameOf(host));
    }

    [Theory]
    [InlineData("")]
    [InlineData("OTEL_SERVICE_NAME=")]
    [InlineData("OTEL_SERVICE_NAME=  ")]
    [InlineData("OTEL_RESOURCE_ATTRIBUTES=service.name=only-attribute")]
    public void ServiceNameMissingThrows(string values)
    {
        Assert.Throws<ArgumentException>(() =>
            Builder(values).AddTasselliObservability(_ => { })
        );
    }

    [Fact]
    public void ServiceNameLongerThan100Throws()
    {
        string name = new('a', 101);
        Assert.Throws<ArgumentException>(() =>
            Builder("OTEL_SERVICE_NAME=" + name)
                .AddTasselliObservability(_ => { })
        );
        Assert.Throws<ArgumentException>(() =>
            Builder("").AddTasselliObservability(x => x.ServiceName = name)
        );
        Builder("OTEL_SERVICE_NAME=" + new string('a', 100))
            .AddTasselliObservability(_ => { });
    }

    [Theory]
    [InlineData(General + "=not-a-uri")]
    [InlineData(General + "=/relative/path")]
    [InlineData(General + "=ftp://collector.example")]
    [InlineData(TracesVariable + "=collector.example:4318")]
    [InlineData("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=file:///tmp/x")]
    [InlineData("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=grpc://collector.example")]
    [InlineData(General + "=http://user:secret@collector.example:4318")]
    [InlineData(General + "=http://token@collector.example:4318")]
    [InlineData(General + "=http://collector.example:4318/?key=value")]
    [InlineData(General + "=http://collector.example:4318/?")]
    [InlineData(General + "=http://collector.example:4318/#part")]
    [InlineData(General + "=http://collector.example:4318/#")]
    [InlineData(
        TracesVariable + "=https://user:secret@collector.example/v1/traces"
    )]
    [InlineData(TracesVariable + "=https://collector.example/v1/traces?x=1")]
    [InlineData(
        "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=https://collector.example/v1/metrics#x"
    )]
    [InlineData(
        "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=https://collector.example/v1/logs?"
    )]
    public void InvalidEndpointVariableThrows(string values)
    {
        Assert.Throws<ArgumentException>(() =>
            Builder(values).AddTasselliObservability(Named)
        );
    }

    [Theory]
    [InlineData("ftp://collector.example")]
    [InlineData("http://user:secret@collector.example:4318")]
    [InlineData("http://token@collector.example:4318")]
    [InlineData("http://collector.example:4318/?key=value")]
    [InlineData("http://collector.example:4318/?")]
    [InlineData("http://collector.example:4318/#part")]
    [InlineData("http://collector.example:4318/#")]
    [InlineData("/relative/path")]
    public void InvalidEndpointOptionThrows(string endpoint)
    {
        Assert.Throws<ArgumentException>(() =>
            Builder("")
                .AddTasselliObservability(x =>
                {
                    x.ServiceName = "svc";
                    x.OtlpEndpoint = new Uri(
                        endpoint,
                        UriKind.RelativeOrAbsolute
                    );
                })
        );
    }

    [Theory]
    [InlineData("http://collector.example:4318")]
    [InlineData("https://collector.example/otlp/")]
    public void EndpointOptionWithAPathIsAccepted(string endpoint)
    {
        Builder("")
            .AddTasselliObservability(x =>
            {
                x.ServiceName = "svc";
                x.OtlpEndpoint = new Uri(endpoint);
            });
    }

    [Fact]
    public async Task InvalidEndpointVariableThrowsOnTheHostBuilderToo()
    {
        IHostBuilder builder = new HostBuilder()
            .ConfigureAppConfiguration(x =>
                x.AddInMemoryCollection(Parse(General + "=nope"))
            )
            .AddTasselliObservability((_, x) => x.ServiceName = "svc");
        Assert.Throws<ArgumentException>(() => builder.Build());
        var sink = new CapturingSink();
        using IHost host = new HostBuilder()
            .ConfigureAppConfiguration(x =>
                x.AddInMemoryCollection(
                    Parse(General + "=http://collector.example:4317")
                )
            )
            .AddTasselliObservability(
                (_, x) =>
                {
                    x.ServiceName = "svc";
                    x.EnableConsoleSink = false;
                },
                (_, logger) => logger.WriteTo.Sink(sink)
            )
            .Build();
        await host.StartAsync();
        Assert.Equal(
            "on OTEL_EXPORTER_OTLP_ENDPOINT http://collector.example:4317",
            Describe(sink)["traces"]
        );
    }

    [Theory]
    [MemberData(nameof(Outcomes))]
    public async Task StartupEventsMatchTheOutcome(
        string values,
        string? endpoint,
        string traces,
        string metrics,
        string logs
    )
    {
        var sink = new CapturingSink();
        using IHost host = await StartAsync(
            values,
            x =>
            {
                x.ServiceName = "svc";
                x.OtlpEndpoint = endpoint is null ? null : new Uri(endpoint);
            },
            sink
        );
        Dictionary<string, string> actual = Describe(sink);
        Assert.Equal(traces, actual["traces"]);
        Assert.Equal(metrics, actual["metrics"]);
        Assert.Equal(logs, actual["logs"]);
        Assert.Equal(3, actual.Count);
        Assert.All(sink.Events.Where(x => IsExportEvent(x)), x =>
            Assert.Equal(LogEventLevel.Information, x.Level)
        );
    }

    [Fact]
    public async Task StartupEventNeverCarriesThePath()
    {
        var sink = new CapturingSink();
        using IHost host = await StartAsync(
            "",
            x =>
            {
                x.ServiceName = "svc";
                x.OtlpEndpoint = new Uri(
                    "https://collector.example:4318/tenant-9/path"
                );
            },
            sink
        );
        string text = string.Join(
            "\n",
            sink.Events.Select(x =>
                x.RenderMessage(CultureInfo.InvariantCulture)
                + string.Join(",", x.Properties.Select(p => p.Value))
            )
        );
        Assert.DoesNotContain("tenant-9", text);
        Assert.Contains("collector.example", text);
    }

    [Fact]
    public async Task CleartextEndpointToAnotherHostWarnsOncePerEndpoint()
    {
        var sink = new CapturingSink();
        using IHost host = await StartAsync(
            General
                + "=http://collector.example:4317;"
                + TracesVariable
                + "=http://localhost:4318",
            Named,
            sink
        );
        LogEvent warning = Assert.Single(sink.Events, IsCleartextEvent);
        Assert.Equal("http", Text(warning, "Scheme"));
        Assert.Equal("collector.example", Text(warning, "Host"));
        Assert.Equal("4317", Text(warning, "Port"));

        var secure = new CapturingSink();
        using IHost other = await StartAsync(
            General + "=https://collector.example:4317",
            Named,
            secure
        );
        Assert.DoesNotContain(secure.Events, IsCleartextEvent);
    }

    [Fact]
    public async Task CallingTwiceLogsEachStartupEventOnce()
    {
        var sink = new CapturingSink();
        HostApplicationBuilder builder = Builder("");
        for (int i = 0; i < 2; i++)
        {
            builder.AddTasselliObservability(
                x =>
                {
                    x.ServiceName = "svc";
                    x.EnableConsoleSink = false;
                },
                logger => logger.WriteTo.Sink(sink)
            );
        }
        using IHost host = builder.Build();
        await host.StartAsync();
        Assert.Equal(3, Describe(sink).Count);
        Assert.Equal(3, sink.Events.Count(IsExportEvent));
    }

    [Fact]
    public async Task OnlyTheLogsExporterTurnsOnSerilogProviders()
    {
        using IHost off = await StartAsync("OTEL_LOGS_EXPORTER=none", x =>
            x.OtlpEndpoint = new Uri("http://127.0.0.1:1")
        );
        Assert.Empty(
            off.Services.GetServices<ILoggerProvider>()
                .OfType<OpenTelemetryLoggerProvider>()
        );
        using IHost on = await StartAsync("OTEL_TRACES_EXPORTER=none", x =>
            x.OtlpEndpoint = new Uri("http://127.0.0.1:1")
        );
        Assert.Single(
            on.Services.GetServices<ILoggerProvider>()
                .OfType<OpenTelemetryLoggerProvider>()
        );
    }

    [Fact]
    public async Task HttpProtobufAppendsTheSignalPathToTheOptionBase()
    {
        await using Collector collector = await Collector.StartAsync(
            HttpProtocols.Http1
        );
        using IHost host = await StartAsync(
            "OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf",
            x => x.OtlpEndpoint = new Uri(collector.Address, "otlp/")
        );
        await EmitAsync(host);
        Assert.Contains("/otlp/v1/traces", collector.Paths);
        Assert.Contains("/otlp/v1/metrics", collector.Paths);
        Assert.Contains("/otlp/v1/logs", collector.Paths);
    }

    [Fact]
    public async Task HttpProtobufAppendsToABaseWithoutPath()
    {
        await using Collector collector = await Collector.StartAsync(
            HttpProtocols.Http1
        );
        using IHost host = await StartAsync(
            "OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf",
            x => x.OtlpEndpoint = collector.Address
        );
        await EmitAsync(host);
        Assert.Contains("/v1/traces", collector.Paths);
        Assert.Contains("/v1/metrics", collector.Paths);
        Assert.Contains("/v1/logs", collector.Paths);
    }

    [Fact]
    public async Task GrpcKeepsTheOptionBaseUnchanged()
    {
        await using Collector collector = await Collector.StartAsync(
            HttpProtocols.Http2
        );
        using IHost host = await StartAsync(
            "OTEL_EXPORTER_OTLP_PROTOCOL=grpc",
            x => x.OtlpEndpoint = collector.Address
        );
        await EmitAsync(host);
        Assert.Contains(
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            collector.Paths
        );
        Assert.Contains(
            "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export",
            collector.Paths
        );
        Assert.Contains(
            "/opentelemetry.proto.collector.logs.v1.LogsService/Export",
            collector.Paths
        );
        Assert.DoesNotContain(collector.Paths, x => x.Contains("/v1/"));
    }

    [Fact]
    public async Task VariableEndpointIsLeftToTheSdk()
    {
        await using Collector collector = await Collector.StartAsync(
            HttpProtocols.Http1
        );
        using IHost host = await StartAsync(
            $"OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf;{General}={collector.Address}base",
            _ => { }
        );
        await EmitAsync(host);
        Assert.Contains("/base/v1/traces", collector.Paths);
        Assert.Contains("/base/v1/metrics", collector.Paths);
        Assert.Contains("/base/v1/logs", collector.Paths);
    }

    [Fact]
    public async Task SignalVariablesRouteEachSignalAsGiven()
    {
        await using Collector general = await Collector.StartAsync(
            HttpProtocols.Http1
        );
        await using Collector traces = await Collector.StartAsync(
            HttpProtocols.Http1
        );
        await using Collector metrics = await Collector.StartAsync(
            HttpProtocols.Http1
        );
        using IHost host = await StartAsync(
            $"OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf;{General}={general.Address}base;{TracesVariable}={traces.Address}t;OTEL_EXPORTER_OTLP_METRICS_ENDPOINT={metrics.Address}m",
            _ => { }
        );
        await EmitAsync(host);
        // A signal endpoint is used as given, without a signal path.
        Assert.Contains("/t", traces.Paths);
        Assert.Contains("/m", metrics.Paths);
        Assert.Contains("/base/v1/logs", general.Paths);
        Assert.DoesNotContain("/base/v1/traces", general.Paths);
        Assert.DoesNotContain("/base/v1/metrics", general.Paths);
    }

    [Fact]
    public async Task OffSwitchesWinOverTheOptionEndpoint()
    {
        await using Collector disabled = await Collector.StartAsync(
            HttpProtocols.Http1
        );
        using (
            IHost host = await StartAsync(
                "OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf;OTEL_SDK_DISABLED=true",
                x => x.OtlpEndpoint = disabled.Address
            )
        )
        {
            await EmitAsync(host);
        }
        Assert.Empty(disabled.Paths);
        await using Collector some = await Collector.StartAsync(
            HttpProtocols.Http1
        );
        using (
            IHost host = await StartAsync(
                "OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf;OTEL_TRACES_EXPORTER=none;OTEL_LOGS_EXPORTER=none",
                x => x.OtlpEndpoint = some.Address
            )
        )
        {
            await EmitAsync(host);
        }
        Assert.Contains("/v1/metrics", some.Paths);
        Assert.DoesNotContain("/v1/traces", some.Paths);
        Assert.DoesNotContain("/v1/logs", some.Paths);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task IncludeFormattedMessageReachesTheOtlpLogBody(bool include)
    {
        await using Collector collector = await Collector.StartAsync(
            HttpProtocols.Http1
        );
        using IHost host = await StartAsync(
            "OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf",
            x =>
            {
                x.OtlpEndpoint = collector.Address;
                x.IncludeFormattedMessage = include;
            }
        );
        await EmitAsync(host);
        string body = collector.Body("/v1/logs");
        Assert.Contains("hello {Who}", body);
        // Serilog renders the message, so a string argument keeps its quotes.
        Assert.Equal(include, body.Contains("hello \"world\""));
    }

    // The environment variable or a host's own filter turns exemplars on; the
    // redacted metrics go to a second provider that exports none.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RedactedMetricsLeaveOnAProviderWithoutExemplars(
        bool hostFilter
    )
    {
        await using Collector collector = await Collector.StartAsync(
            HttpProtocols.Http1
        );
        // An hour between exports: only the flush at shutdown sends them.
        IHost host = await StartAsync(
            "OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf;OTEL_METRIC_EXPORT_INTERVAL=3600000;OTEL_TRACES_EXPORTER=none;OTEL_LOGS_EXPORTER=none"
                + (hostFilter ? "" : ";OTEL_METRICS_EXEMPLAR_FILTER=always_on"),
            x =>
            {
                x.OtlpEndpoint = collector.Address;
                x.RedactOutboundHttpDestinations = true;
                x.AdditionalDatabaseMeters.Add("Test.Driver");
            },
            // The host also subscribes the redacted meters on the main
            // provider, which must not export them a second time.
            meters: hostFilter
                ? x =>
                    x.SetExemplarFilter(ExemplarFilterType.AlwaysOn)
                        .AddHttpClientInstrumentation()
                        .AddMeter(
                            "Test.Driver",
                            "Experimental.ModelContextProtocol"
                        )
                : null
        );
        using var meter = new Meter(Category);
        using var driver = new Meter("Test.Driver");
        using var mcp = new Meter("Experimental.ModelContextProtocol");
        byte[] traceId = new byte[16];
        using (Activity activity = new("exemplar-probe"))
        {
            activity.Start();
            activity.TraceId.CopyTo(traceId);
            meter.CreateCounter<long>("tasselli.test.probe").Add(1);
            driver
                .CreateHistogram<double>("test.driver.duration")
                .Record(
                    1,
                    new("db.system.name", "test"),
                    new("test.dropped", "secret")
                );
            mcp.CreateHistogram<double>("test.mcp.duration")
                .Record(
                    1,
                    new("error.type", "x"),
                    new("test.dropped", "secret")
                );
            using var client = new HttpClient();
            using HttpResponseMessage response = await client.GetAsync(
                new Uri(collector.Address, "probe")
            );
        }
        // Both providers report the same service instance.
        string instance = host
            .Services.GetRequiredService<TracerProvider>()
            .GetResource()
            .Attributes.Single(x => x.Key == "service.instance.id")
            .Value.ToString()!;
        await host.StopAsync();
        host.Dispose();
        byte[][] bodies = collector.Bodies("/v1/metrics");
        Assert.All(bodies, x => Assert.True(Has(x, instance)));
        foreach (
            string name in (string[])
                [
                    "http.client.request.duration",
                    "test.driver.duration",
                    "test.mcp.duration",
                ]
        )
        {
            Assert.Equal(1, bodies.Sum(x => Count(x, name)));
        }
        byte[][] main = [.. bodies.Where(x => Has(x, "tasselli.test.probe"))];
        byte[][] redacted =
        [
            .. bodies.Where(x => Has(x, "http.client.request.duration")),
        ];
        Assert.NotEmpty(main);
        Assert.NotEmpty(redacted);
        Assert.All(main, x => Assert.True(Has(x, traceId)));
        Assert.All(main, x =>
            Assert.False(
                Has(x, "System.Net.Http")
                    || Has(x, "test.driver.duration")
                    || Has(x, "test.mcp.duration")
            )
        );
        Assert.All(redacted, x =>
            Assert.True(
                Has(x, "test.driver.duration")
                    && Has(x, "test.mcp.duration")
                    && !Has(x, "tasselli.test.probe")
                    && !Has(x, traceId)
            )
        );
        Assert.All(bodies, x =>
            Assert.False(Has(x, "server.address") || Has(x, "test.dropped"))
        );
    }

    [Theory]
    [InlineData("", true)]
    [InlineData("OTEL_METRICS_EXPORTER=none", false)]
    [InlineData("OTEL_SDK_DISABLED=true", false)]
    public async Task TheRedactedMetricsProviderExistsOnlyWithMetricsExport(
        string values,
        bool expected
    )
    {
        using IHost host = await StartAsync(values, x =>
            x.OtlpEndpoint = new Uri("http://127.0.0.1:1")
        );
        _ = host.Services.GetRequiredService<MeterProvider>();
        Assert.Equal(
            expected,
            host.Services.GetRequiredService<RedactedMeterProvider>().Provider
                is not null
        );
    }

    [Fact]
    public async Task IncludeRuntimeMetricsSubscribesSystemRuntime()
    {
        using (
            IHost off = await StartAsync(
                "",
                x => x.IncludeRuntimeMetrics = false,
                reader: true
            )
        )
        {
            using var meter = new Meter("System.Runtime");
            Assert.False(meter.CreateCounter<long>("probe").Enabled);
        }
        using IHost on = await StartAsync(
            "",
            x => x.IncludeRuntimeMetrics = true,
            reader: true
        );
        using var enabled = new Meter("System.Runtime");
        Assert.True(enabled.CreateCounter<long>("probe").Enabled);
    }

    // Flushes traces and metrics, then stops the host, which flushes logs.
    private static async Task EmitAsync(IHost host)
    {
        using var source = new ActivitySource(Category);
        using var meter = new Meter(Category);
        ILogger logger = host
            .Services.GetRequiredService<ILoggerFactory>()
            .CreateLogger("probe");
        using (source.StartActivity("probe"))
        {
            meter.CreateCounter<long>("tasselli.test.probe").Add(1);
            if (logger.IsEnabled(LogLevel.Information))
            {
                logger.LogInformation("hello {Who}", "world");
            }
        }
        host.Services.GetRequiredService<TracerProvider>().ForceFlush(10_000);
        host.Services.GetRequiredService<MeterProvider>().ForceFlush(10_000);
        await host.StopAsync();
        host.Dispose();
    }

    private static bool Has(byte[] body, string text) =>
        Has(body, Encoding.UTF8.GetBytes(text));

    private static bool Has(byte[] body, byte[] value) =>
        body.AsSpan().IndexOf(value) >= 0;

    private static int Count(byte[] body, string text) =>
        body.AsSpan().Count(Encoding.UTF8.GetBytes(text));

    private static string ServiceNameOf(IHost host) =>
        host
            .Services.GetRequiredService<TracerProvider>()
            .GetResource()
            .Attributes.Single(x => x.Key == "service.name")
            .Value.ToString()!;

    private static void Named(ObservabilityOptions options) =>
        options.ServiceName = "svc";

    private static bool IsExportEvent(LogEvent value) =>
        value.Properties.TryGetValue(
            "SourceContext",
            out LogEventPropertyValue? c
        )
        && c is ScalarValue { Value: Category }
        && value.Properties.ContainsKey("Signal");

    private static bool IsCleartextEvent(LogEvent value) =>
        value.Level == LogEventLevel.Warning
        && value.Properties.TryGetValue(
            "SourceContext",
            out LogEventPropertyValue? c
        )
        && c is ScalarValue { Value: Category };

    private static Dictionary<string, string> Describe(CapturingSink sink)
    {
        var result = new Dictionary<string, string>();
        foreach (LogEvent value in sink.Events.Where(IsExportEvent))
        {
            string signal = Text(value, "Signal");
            result.Add(
                signal,
                value.Properties.ContainsKey("Reason")
                    ? "off " + Text(value, "Reason")
                    : $"on {Text(value, "Source")} {Text(value, "Scheme")}://{Text(value, "Host")}:{Text(value, "Port")}"
            );
        }
        return result;
    }

    private static string Text(LogEvent value, string name) =>
        ((ScalarValue)value.Properties[name]).Value!.ToString()!;

    private static HostApplicationBuilder Builder(string values)
    {
        var builder = new HostApplicationBuilder(
            new HostApplicationBuilderSettings { DisableDefaults = true }
        );
        builder.Configuration.AddInMemoryCollection(Parse(values));
        return builder;
    }

    private static Dictionary<string, string?> Parse(string values) =>
        values
            .Split(';', StringSplitOptions.RemoveEmptyEntries)
            .Select(x => x.Split('=', 2))
            .ToDictionary(x => x[0], x => (string?)x[1]);

    private static async Task<IHost> StartAsync(
        string values,
        Action<ObservabilityOptions> configure,
        CapturingSink? sink = null,
        bool reader = false,
        Action<MeterProviderBuilder>? meters = null
    )
    {
        HostApplicationBuilder builder = Builder(values);
        builder.AddTasselliObservability(
            options =>
            {
                options.ServiceName = "svc";
                options.EnableConsoleSink = false;
                configure(options);
            },
            logger =>
            {
                if (sink is not null)
                {
                    logger.WriteTo.Sink(sink);
                }
            }
        );
        if (meters is not null)
        {
            builder.Services.ConfigureOpenTelemetryMeterProvider(meters);
        }
        if (reader)
        {
            // Without a reader the meter provider subscribes to nothing.
            builder.Services.ConfigureOpenTelemetryMeterProvider(metrics =>
                metrics.AddReader(
                    new PeriodicExportingMetricReader(new NoExporter(), 60_000)
                )
            );
        }
        IHost host = builder.Build();
        await host.StartAsync();
        if (reader)
        {
            _ = host.Services.GetRequiredService<MeterProvider>();
        }
        return host;
    }

    private sealed class CapturingSink : ILogEventSink
    {
        private readonly ConcurrentQueue<LogEvent> events = new();

        public IReadOnlyCollection<LogEvent> Events => events;

        public void Emit(LogEvent logEvent) => events.Enqueue(logEvent);
    }

    private sealed class NoExporter : BaseExporter<Metric>
    {
        public override ExportResult Export(in Batch<Metric> batch) =>
            ExportResult.Success;
    }

    private sealed class Collector : IAsyncDisposable
    {
        private readonly WebApplication app;
        private readonly ConcurrentQueue<(string Path, byte[] Body)> requests =
            new();

        public Uri Address { get; }

        public IReadOnlyList<string> Paths => [.. requests.Select(x => x.Path)];

        private Collector(WebApplication app, Uri address)
        {
            this.app = app;
            Address = address;
        }

        public byte[][] Bodies(string path) =>
            [.. requests.Where(x => x.Path == path).Select(x => x.Body)];

        public string Body(string path) =>
            string.Concat(
                requests
                    .Where(x => x.Path == path)
                    .Select(x => Encoding.UTF8.GetString(x.Body))
            );

        public static async Task<Collector> StartAsync(HttpProtocols protocols)
        {
            WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(x =>
                x.Listen(IPAddress.Loopback, 0, o => o.Protocols = protocols)
            );
            WebApplication app = builder.Build();
            Collector? collector = null;
            app.Run(async context =>
            {
                using var buffer = new MemoryStream();
                await context.Request.Body.CopyToAsync(buffer);
                collector!.requests.Enqueue(
                    (context.Request.Path.Value!, buffer.ToArray())
                );
                if (
                    context.Request.ContentType?.StartsWith(
                        "application/grpc",
                        StringComparison.Ordinal
                    ) == true
                )
                {
                    context.Response.ContentType = "application/grpc";
                    await context.Response.Body.WriteAsync(new byte[5]);
                    context.Response.AppendTrailer("grpc-status", "0");
                }
            });
            await app.StartAsync();
            string address = app
                .Services.GetRequiredService<IServer>()
                .Features.Get<IServerAddressesFeature>()!
                .Addresses.Single();
            collector = new Collector(app, new Uri(address.TrimEnd('/') + "/"));
            return collector;
        }

        public async ValueTask DisposeAsync()
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }
    }
}
