using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Net;
using System.Net.Http.Metrics;
using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry.Metrics;
using Tasselli.Observability;

namespace Tasselli.Integrations.Tests;

// RedactOutboundHttpDestinations, against real sockets: a custom handler
// would skip the runtime's diagnostics and metrics handlers. The URLs name
// localhost, so the calls also resolve a name. The listeners are
// process-wide, so these tests run alone.
[Collection(TelemetryRegistrationCollection.Name)]
public sealed class OutboundHttpTelemetryTests
{
    private const string HttpMeter = "System.Net.Http";
    private const string NameResolutionMeter = "System.Net.NameResolution";
    private const string HttpSourceName = "System.Net.Http";
    private const string CallerSourceName = "Test.Outbound.Caller";
    private const string InsideMeter = ObservabilityRegistration.SourceName;
    private const string InsideMetric = "tasselli.test.inside";

    private static readonly string[] DestinationTags =
    [
        "server.address",
        "server.port",
        "network.peer.address",
        "network.peer.port",
    ];

    private static readonly string[] AllowedMetricTags =
    [
        "http.request.method",
        "http.response.status_code",
        "http.connection.state",
        "network.protocol.version",
        "url.scheme",
        "error.type",
    ];

    [Fact]
    public async Task RedactedOutboundSpansCarryNoDestination()
    {
        Outcome outcome = await CallAsync(redact: true);
        SpanSnapshot[] spans = ClientSpans(outcome.Spans);
        Assert.Equal(2, spans.Length);
        Assert.All(spans, span =>
        {
            Assert.DoesNotContain(span.Tags.Keys, key =>
                DestinationTags.Contains(key)
                || key.StartsWith("url.", StringComparison.Ordinal)
            );
            Assert.All(Texts(span), text => AssertNoDestination(text, outcome));
        });
        SpanSnapshot failed = Assert.Single(spans, x =>
            x.Status == ActivityStatusCode.Error
        );
        Assert.Equal("connection_error", failed.Tags["error.type"]);
        Assert.Null(failed.StatusDescription);
        Dictionary<string, object?> exception = Assert.Single(failed.EventTags);
        Assert.Equal(
            typeof(HttpRequestException).FullName,
            exception["exception.type"]
        );
        Assert.Equal("", exception["exception.message"]);
        Assert.Equal("", exception["exception.stacktrace"]);
        SpanSnapshot ok = Assert.Single(spans, x =>
            x.Status != ActivityStatusCode.Error
        );
        Assert.Equal(200, ok.Tags["http.response.status_code"]);
        Assert.Equal("GET", ok.Tags["http.request.method"]);
    }

    [Fact]
    public async Task RedactedOutboundMetricsCarryNoDestination()
    {
        Outcome outcome = await CallAsync(redact: true);
        MetricSnapshot[] http =
        [
            .. outcome.Metrics.Where(x => x.Meter == HttpMeter),
        ];
        Assert.Contains(http, x => x.Name == "http.client.request.duration");
        Assert.Contains(http, x => x.Name == "http.client.open_connections");
        Assert.Contains(http, x => x.Name == "http.client.connection.duration");
        // One stream per instrument: the view replaces it, it adds none.
        Assert.Equal(http.Length, http.Select(x => x.Name).Distinct().Count());
        Assert.All(http.SelectMany(x => x.Points), point =>
            Assert.All(point.TagKeys, key =>
                Assert.Contains(key, AllowedMetricTags)
            )
        );
        Assert.DoesNotContain(outcome.Metrics, x =>
            x.Meter == NameResolutionMeter
        );
    }

    [Fact]
    public async Task WithoutTheOptionOutboundTelemetryKeepsTheDestination()
    {
        // A redacting host first: its process-wide listener must go with it.
        await CallAsync(redact: true);
        Outcome outcome = await CallAsync(redact: false);
        SpanSnapshot[] spans = ClientSpans(outcome.Spans);
        Assert.Equal(2, spans.Length);
        Assert.All(spans, span =>
            Assert.Equal("localhost", span.Tags["server.address"])
        );
        SpanSnapshot failed = Assert.Single(spans, x =>
            x.Status == ActivityStatusCode.Error
        );
        Assert.Contains(
            "localhost:"
                + outcome.ClosedPort.ToString(CultureInfo.InvariantCulture),
            Assert.Single(failed.EventTags)["exception.message"] as string,
            StringComparison.Ordinal
        );
        MetricSnapshot[] http =
        [
            .. outcome.Metrics.Where(x => x.Meter == HttpMeter),
        ];
        Assert.Contains(
            Assert
                .Single(http, x => x.Name == "http.client.request.duration")
                .Points,
            x => x.TagKeys.Contains("server.address")
        );
        Assert.Contains(
            Assert
                .Single(http, x => x.Name == "http.client.open_connections")
                .Points,
            x => x.TagKeys.Contains("network.peer.address")
        );
        Assert.Contains(outcome.Metrics, x =>
            x.Meter == NameResolutionMeter && x.Name == "dns.lookup.duration"
        );
    }

    [Fact]
    public async Task RedactionKeepsTheHistogramBuckets()
    {
        Outcome plain = await CallAsync(redact: false);
        Outcome redacted = await CallAsync(redact: true);
        foreach (
            string name in (string[])
                [
                    "http.client.request.duration",
                    "http.client.connection.duration",
                ]
        )
        {
            Assert.Equal(Bounds(plain, name), Bounds(redacted, name));
        }
    }

    [Fact]
    public void RedactionLeavesOtherClientSpansAlone()
    {
        using var driver = new ActivitySource("Test.Outbound.Driver");
        using var other = new ActivitySource("Test.Outbound.Other");
        using var probe = new TelemetryProbe(
            options =>
            {
                options.RedactOutboundHttpDestinations = true;
                options.AdditionalDatabaseSources.Add("Test.Outbound.Driver");
            },
            "Test.Outbound.Other"
        );
        foreach (ActivitySource source in (ActivitySource[])[driver, other])
        {
            Activity.Current = null;
            using Activity span = source.StartActivity(
                "call",
                ActivityKind.Client
            ) ?? throw new InvalidOperationException("No listener.");
            span.SetTag("db.system.name", "postgresql");
            span.SetTag("server.address", "db.internal");
            span.SetTag("server.port", 5432);
        }
        probe.Flush();
        Assert.Equal(2, probe.Spans.Count);
        Assert.All(probe.Spans, span =>
        {
            Assert.Equal("db.internal", span.Tags["server.address"]);
            Assert.Equal(5432, span.Tags["server.port"]);
        });
    }

    [Fact]
    public void ARedactingHostWhoseTracerProviderIsNotBuiltLeavesTheExceptionText()
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.AddTasselliObservability(options =>
        {
            options.ServiceName = "outbound-fixture";
            options.EnableConsoleSink = false;
            options.RedactOutboundHttpDestinations = true;
        });
        using IHost host = builder.Build();
        using var log = new SpanLog(HttpSourceName);
        using var http = new ActivitySource(HttpSourceName);
        Activity.Current = null;
        using Activity span = http.StartActivity("GET", ActivityKind.Client)
            ?? throw new InvalidOperationException("No listener.");
        span.AddException(new HttpRequestException("localhost:1 refused"));
        Assert.Equal(
            "localhost:1 refused",
            Assert
                .Single(span.Events)
                .Tags.Single(x => x.Key == "exception.message")
                .Value
        );
    }

    [Fact]
    public void AnOutboundSpanWhoseExceptionEventKeptItsTextIsNotExported()
    {
        using var probe = new TelemetryProbe(
            options => options.RedactOutboundHttpDestinations = true,
            CallerSourceName,
            HttpSourceName
        );
        using var caller = new ActivitySource(CallerSourceName);
        using var http = new ActivitySource(HttpSourceName);
        Activity.Current = null;
        using Activity parent = caller.StartActivity("caller")
            ?? throw new InvalidOperationException("No listener.");
        Activity plain = http.StartActivity("GET", ActivityKind.Client)
            ?? throw new InvalidOperationException("No listener.");
        plain.Dispose();
        Activity leaking = http.StartActivity("GET", ActivityKind.Client)
            ?? throw new InvalidOperationException("No listener.");
        // Added without AddException, so the listener never sees it.
        leaking.AddEvent(
            new ActivityEvent(
                "exception",
                tags: new ActivityTagsCollection
                {
                    ["exception.type"] = "System.Net.Http.HttpRequestException",
                    ["exception.message"] = "localhost:1 refused",
                }
            )
        );
        leaking.Dispose();
        parent.Stop();
        probe.Flush();
        string traceId = parent.TraceId.ToString();
        SpanSnapshot[] spans =
        [
            .. probe.Spans.Where(x => x.TraceId == traceId),
        ];
        Assert.Contains(spans, x => x.Source == CallerSourceName);
        SpanSnapshot exported = Assert.Single(ClientSpans(spans));
        Assert.Equal(plain.SpanId.ToString(), exported.SpanId);
    }

    [Fact]
    public async Task RedactionKeepsTheListedEnrichedMetricTags()
    {
        MetricSnapshot duration = await EnrichedCallAsync(
            redact: true,
            "test.kept"
        );
        Assert.Contains(duration.Points, x => x.TagKeys.Contains("test.kept"));
        Assert.DoesNotContain(duration.Points, x =>
            x.TagKeys.Contains("test.dropped")
        );
        Assert.All(duration.Points, x =>
            Assert.DoesNotContain("server.address", x.TagKeys)
        );
    }

    [Fact]
    public async Task WithoutRedactionTheKeptTagListChangesNothing()
    {
        MetricSnapshot duration = await EnrichedCallAsync(
            redact: false,
            "test.kept"
        );
        Assert.Contains(duration.Points, x =>
            x.TagKeys.Contains("test.kept")
            && x.TagKeys.Contains("test.dropped")
            && x.TagKeys.Contains("server.address")
        );
    }

    [Theory]
    [InlineData("server.address")]
    [InlineData("Network.Peer.Address")]
    [InlineData("url.full")]
    [InlineData("dns.question.name")]
    [InlineData("")]
    [InlineData(" ")]
    public void AKeptTagListWithADestinationOrBlankKeyIsRefused(string key)
    {
        Assert.Throws<ArgumentException>(() =>
            new TelemetryProbe(options =>
            {
                options.RedactOutboundHttpDestinations = true;
                options.KeepOutboundHttpMetricTags.Add(key);
            })
        );
    }

    [Fact]
    public void AKeptTagListedTwiceIsRefused()
    {
        Assert.Throws<ArgumentException>(() =>
            new TelemetryProbe(options =>
            {
                options.KeepOutboundHttpMetricTags.Add("test.kept");
                options.KeepOutboundHttpMetricTags.Add("test.kept");
            })
        );
    }

    [Fact]
    public async Task RedactedMetricsExportNoExemplarEvenWhenTheEnvironmentAsksForThem()
    {
        // An exemplar would carry server.address and server.port, which the
        // view drops, as filtered attributes.
        using var environment = new EnvironmentScope(
            ("OTEL_METRICS_EXEMPLAR_FILTER", "always_on")
        );
        AssertExemplarsOnlyOnTheMainProvider(await ExemplarCallAsync(null));
    }

    [Fact]
    public async Task AHostThatTurnsExemplarsOnGetsNoneOnTheRedactedMetrics()
    {
        using var environment = new EnvironmentScope(
            ("OTEL_METRICS_EXEMPLAR_FILTER", null)
        );
        AssertExemplarsOnlyOnTheMainProvider(
            await ExemplarCallAsync(meters =>
                meters.SetExemplarFilter(ExemplarFilterType.AlwaysOn)
            )
        );
    }

    [Fact]
    public async Task WithoutAnExemplarFilterTheSdkDefaultRecordsNone()
    {
        // OpenTelemetry .NET 1.21.0 defaults to AlwaysOff.
        using var environment = new EnvironmentScope(
            ("OTEL_METRICS_EXEMPLAR_FILTER", null)
        );
        ExemplarOutcome outcome = await ExemplarCallAsync(null);
        Assert.Contains(outcome.Main, x => x.Name == InsideMetric);
        Assert.All(outcome.Main, x => Assert.Empty(x.Exemplars));
        Assert.All(outcome.Redacted, x => Assert.Empty(x.Exemplars));
    }

    [Fact]
    public async Task UnredactedOutboundMetricsStayOnTheMainProvider()
    {
        using var environment = new EnvironmentScope(
            ("OTEL_METRICS_EXEMPLAR_FILTER", "always_on")
        );
        ExemplarOutcome outcome = await ExemplarCallAsync(null, redact: false);
        Assert.DoesNotContain(outcome.Redacted, x => x.Meter == HttpMeter);
        // No view drops a tag, so the exemplars carry nothing filtered.
        MetricSnapshot duration = Assert.Single(outcome.Main, x =>
            x.Meter == HttpMeter && x.Name == "http.client.request.duration"
        );
        Assert.Contains(outcome.TraceId, duration.ExemplarTraceIds);
        Assert.All(duration.Exemplars, Assert.Empty);
    }

    [Fact]
    public async Task AHostSubscriptionToARedactedMeterIsDroppedOnTheMainProvider()
    {
        using var environment = new EnvironmentScope(
            ("OTEL_METRICS_EXEMPLAR_FILTER", "always_on")
        );
        ExemplarOutcome outcome = await ExemplarCallAsync(meters =>
            meters.AddHttpClientInstrumentation()
        );
        // Exported once, from the provider without exemplars.
        Assert.DoesNotContain(outcome.Main, x =>
            x.Meter is HttpMeter or NameResolutionMeter
        );
        MetricSnapshot duration = Assert.Single(outcome.Redacted, x =>
            x.Meter == HttpMeter && x.Name == "http.client.request.duration"
        );
        Assert.Empty(duration.Exemplars);
    }

    [Fact]
    public async Task WithoutTheRedactedProviderAHostSubscriptionIsFilteredOnTheMainProvider()
    {
        using var environment = new EnvironmentScope(
            ("OTEL_METRICS_EXEMPLAR_FILTER", null)
        );
        ExemplarOutcome outcome = await ExemplarCallAsync(
            meters => meters.AddHttpClientInstrumentation(),
            redactedProvider: false
        );
        MetricSnapshot duration = Assert.Single(outcome.Main, x =>
            x.Meter == HttpMeter && x.Name == "http.client.request.duration"
        );
        Assert.All(duration.Points, x =>
            Assert.DoesNotContain("server.address", x.TagKeys)
        );
    }

    // The main provider keeps the exemplars of the Tasselli metric; the
    // outbound HTTP metrics are only on the redacted provider, without any.
    private static void AssertExemplarsOnlyOnTheMainProvider(
        ExemplarOutcome outcome
    )
    {
        Assert.Contains(
            outcome.TraceId,
            Assert
                .Single(outcome.Main, x => x.Name == InsideMetric)
                .ExemplarTraceIds
        );
        Assert.DoesNotContain(outcome.Main, x =>
            x.Meter is HttpMeter or NameResolutionMeter
        );
        Assert.Contains(outcome.Redacted, x =>
            x.Meter == HttpMeter && x.Name == "http.client.request.duration"
        );
        Assert.DoesNotContain(outcome.Redacted, x => x.Meter == InsideMeter);
        Assert.All(outcome.Redacted, x => Assert.Empty(x.Exemplars));
        Assert.DoesNotContain(
            outcome.Main.Concat(outcome.Redacted).SelectMany(x => x.Exemplars),
            x => x.Contains("server.address")
        );
    }

    // One request inside an activity, with a Tasselli counter measured
    // inside it; meters is the host's own metrics configuration.
    private static async Task<ExemplarOutcome> ExemplarCallAsync(
        Action<MeterProviderBuilder>? meters,
        bool redact = true,
        bool redactedProvider = true
    )
    {
        WebApplicationBuilder server = WebApplication.CreateBuilder();
        server.WebHost.UseUrls("http://127.0.0.1:0");
        server.Logging.ClearProviders();
        await using WebApplication app = server.Build();
        app.MapGet("/probe", () => Results.Text("ok"));
        await app.StartAsync();
        using var probe = new TelemetryProbe(
            options => options.RedactOutboundHttpDestinations = redact,
            meters,
            redactedProvider
        );
        using var meter = new Meter(InsideMeter);
        string traceId;
        using (Activity activity = new("exemplar-probe"))
        {
            activity.Start();
            // Sampled, so a trace based default would keep an exemplar.
            activity.ActivityTraceFlags = ActivityTraceFlags.Recorded;
            traceId = activity.TraceId.ToHexString();
            meter.CreateCounter<long>(InsideMetric).Add(1);
            using var client = new HttpClient();
            using HttpResponseMessage response = await client.GetAsync(
                new Uri(app.Urls.Single() + "/probe")
            );
            response.EnsureSuccessStatusCode();
        }
        await app.StopAsync();
        probe.Flush();
        return new ExemplarOutcome(
            [.. probe.MainMetrics],
            [.. probe.RedactedMetrics],
            traceId
        );
    }

    // One request whose metrics a host enriches with test.kept and
    // test.dropped; returns its request duration metric.
    private static async Task<MetricSnapshot> EnrichedCallAsync(
        bool redact,
        params string[] keep
    )
    {
        WebApplicationBuilder server = WebApplication.CreateBuilder();
        server.WebHost.UseUrls("http://127.0.0.1:0");
        server.Logging.ClearProviders();
        await using WebApplication app = server.Build();
        app.MapGet("/probe", () => Results.Text("ok"));
        await app.StartAsync();
        using var probe = new TelemetryProbe(options =>
        {
            options.RedactOutboundHttpDestinations = redact;
            foreach (string key in keep)
            {
                options.KeepOutboundHttpMetricTags.Add(key);
            }
        });
        using (var client = new HttpClient())
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Get,
                new Uri(app.Urls.Single() + "/probe")
            );
            HttpMetricsEnrichmentContext.AddCallback(request, context =>
            {
                context.AddCustomTag("test.kept", "a");
                context.AddCustomTag("test.dropped", "b");
            });
            using HttpResponseMessage response = await client.SendAsync(
                request
            );
            response.EnsureSuccessStatusCode();
        }
        await app.StopAsync();
        probe.Flush();
        return Assert.Single(probe.Metrics, x =>
            x.Meter == HttpMeter && x.Name == "http.client.request.duration"
        );
    }

    private static async Task<Outcome> CallAsync(bool redact)
    {
        WebApplicationBuilder server = WebApplication.CreateBuilder();
        server.WebHost.UseUrls("http://127.0.0.1:0");
        server.Logging.ClearProviders();
        await using WebApplication app = server.Build();
        app.MapGet("/probe", () => Results.Text("ok"));
        await app.StartAsync();
        int port = new Uri(app.Urls.Single()).Port;
        int closedPort = ClosedPort();
        using var probe = new TelemetryProbe(
            options => options.RedactOutboundHttpDestinations = redact,
            CallerSourceName
        );
        using var caller = new ActivitySource(CallerSourceName);
        Activity.Current = null;
        // A parent span, so the spans of this test's calls can be told from
        // those of other tests in the process.
        using Activity parent = caller.StartActivity("caller")
            ?? throw new InvalidOperationException("No listener.");
        using (var client = new HttpClient())
        {
            using HttpResponseMessage response = await client.GetAsync(
                new Uri($"http://localhost:{port}/probe?q=query-canary")
            );
            response.EnsureSuccessStatusCode();
        }
        using (var client = new HttpClient())
        {
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.GetAsync(new Uri($"http://localhost:{closedPort}/probe"))
            );
        }
        parent.Stop();
        // Disposing the clients closed their connections, which records
        // http.client.connection.duration.
        await app.StopAsync();
        probe.Flush();
        string traceId = parent.TraceId.ToString();
        return new Outcome(
            [.. probe.Spans.Where(x => x.TraceId == traceId)],
            [.. probe.Metrics],
            port,
            closedPort
        );
    }

    private static int ClosedPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        try
        {
            listener.Start();
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }
        finally
        {
            listener.Dispose();
        }
    }

    private static SpanSnapshot[] ClientSpans(SpanSnapshot[] spans) =>
        [
            .. spans.Where(x =>
                x.Source == HttpSourceName
                && x.Kind == nameof(ActivityKind.Client)
            ),
        ];

    // The exported texts of a span, without the ids, whose hex digits could
    // contain a port number by chance.
    private static IEnumerable<string> Texts(SpanSnapshot span) =>
        new[] { span.Name, span.StatusDescription ?? "" }
            .Concat(span.Tags.Keys)
            .Concat(span.Tags.Values.Select(x => x?.ToString() ?? ""))
            .Concat(span.Events)
            .Concat(
                span.EventTags.SelectMany(x =>
                    x.Keys.Concat(
                        x.Values.Select(value => value?.ToString() ?? "")
                    )
                )
            );

    private static void AssertNoDestination(string text, Outcome outcome)
    {
        Assert.DoesNotContain("localhost", text, StringComparison.Ordinal);
        Assert.DoesNotContain("127.0.0.1", text, StringComparison.Ordinal);
        Assert.DoesNotContain("query-canary", text, StringComparison.Ordinal);
        Assert.DoesNotContain(
            outcome.Port.ToString(CultureInfo.InvariantCulture),
            text,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            outcome.ClosedPort.ToString(CultureInfo.InvariantCulture),
            text,
            StringComparison.Ordinal
        );
    }

    private static double[]? Bounds(Outcome outcome, string name) =>
        Assert
            .Single(outcome.Metrics, x =>
                x.Meter == HttpMeter && x.Name == name
            )
            .Points.First()
            .Bounds;

    private sealed record ExemplarOutcome(
        MetricSnapshot[] Main,
        MetricSnapshot[] Redacted,
        string TraceId
    );

    private sealed record Outcome(
        SpanSnapshot[] Spans,
        MetricSnapshot[] Metrics,
        int Port,
        int ClosedPort
    );
}
