using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry;
using OpenTelemetry.Context.Propagation;
using OpenTelemetry.Logs;
using OpenTelemetry.Trace;
using Serilog.Core;
using Serilog.Events;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using Tasselli.Observability;
using Tasselli.Observability.AspNetCore;

namespace Tasselli.Integrations.Tests;

[Collection("Process-wide Serilog")]
public sealed class RequestCorrelationTests
{
    private const string SpoofedTrace = "4bf92f3577b34da6a3ce929d0e0e4736";
    private const string SpoofedSpan = "00f067aa0ba902b7";
    private const string SpoofedParent =
        "00-" + SpoofedTrace + "-" + SpoofedSpan + "-01";
    private const string Secret = "synthetic-trace-secret-not-for-production";
    private const string ExceptionMiddlewareCategory =
        "Microsoft.AspNetCore.Diagnostics.ExceptionHandlerMiddleware";
    private const string TasselliExceptionCategory =
        "Tasselli.Kernel.AspNetCore.TasselliExceptionHandler";
    private static readonly IPAddress Proxy = IPAddress.Parse("10.0.4.5");
    private static readonly IPAddress Outsider = IPAddress.Parse("203.0.113.9");

    public static TheoryData<string> ErrorPaths =>
        [
            "/mapped",
            "/validation",
            "/throw",
            "/bad-request",
            "/restricted",
            "/challenge",
            "/forbid",
            "/foreign",
        ];

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SpoofedParentFromUntrustedNetworkStartsNewRoot(
        bool trustedModeConfigured
    )
    {
        await using WebApplication app = await StartAsync(
            trustedModeConfigured ? TrustProxyNetwork : null
        );
        HttpContext context = await SendAsync(
            app,
            "/trace",
            Outsider,
            ("traceparent", SpoofedParent),
            ("tracestate", "vendor=attacker"),
            ("baggage", "tenant=attacker")
        );
        TraceProbe probe = await ProbeAsync(context);
        Assert.NotEqual(SpoofedTrace, probe.TraceId);
        Assert.Matches("^[0-9a-f]{32}$", probe.TraceId);
        Assert.Equal(default(ActivitySpanId).ToHexString(), probe.ParentSpanId);
        Assert.Null(probe.TraceState);
        Assert.False(probe.SawTraceParent);
        Assert.Empty(probe.Baggage);
        Assert.Equal(probe.TraceId, Header(context));
    }

    [Fact]
    public async Task ForwardedAddressHeadersCannotImpersonateATrustedProxy()
    {
        await using WebApplication app = await StartAsync(
            TrustProxyNetwork,
            bffClientIp: true
        );
        HttpContext context = await SendAsync(
            app,
            "/trace",
            Outsider,
            ("traceparent", SpoofedParent),
            ("X-Forwarded-For", Proxy.ToString()),
            ("X-Bff-Client-IP", Proxy.ToString())
        );
        TraceProbe probe = await ProbeAsync(context);
        Assert.NotEqual(SpoofedTrace, probe.TraceId);
        Assert.Equal(Outsider.ToString(), probe.ClientIp);
        Assert.Equal(probe.TraceId, Header(context));
    }

    [Fact]
    public async Task TrustedProxyBehindBffForwardingContinuesItsTrace()
    {
        await using WebApplication app = await StartAsync(
            TrustProxyNetwork,
            bffClientIp: true
        );
        HttpContext context = await SendAsync(
            app,
            "/trace",
            Proxy,
            ("traceparent", SpoofedParent),
            ("tracestate", "lab=bff"),
            ("baggage", "release=canary"),
            ("X-Bff-Client-IP", "198.51.100.7"),
            ("X-Bff-Secret", Secret)
        );
        TraceProbe probe = await ProbeAsync(context);
        Assert.Equal(SpoofedTrace, probe.TraceId);
        Assert.Equal(SpoofedSpan, probe.ParentSpanId);
        Assert.Equal("lab=bff", probe.TraceState);
        Assert.Equal("198.51.100.7", probe.ClientIp);
        Assert.Contains("release=canary", probe.Baggage);
        Assert.Equal(SpoofedTrace, Header(context));
    }

    [Theory]
    [InlineData(Secret, true)]
    [InlineData("wrong-secret-of-sufficient-length-0000000", false)]
    [InlineData(null, false)]
    public async Task AuthenticatedClientSecretDecidesTrust(
        string? presented,
        bool honoured
    )
    {
        await using WebApplication app = await StartAsync(options =>
        {
            options.IncomingTraceContext = TraceContextTrust.Trusted;
            options.TrustedClientSecret = Secret;
            options.TrustedClientSecretHeaderName = "X-Trace-Secret";
        });
        List<(string, string)> headers = [("traceparent", SpoofedParent)];
        if (presented is not null)
        {
            headers.Add(("X-Trace-Secret", presented));
        }
        HttpContext context = await SendAsync(
            app,
            "/trace",
            Outsider,
            [.. headers]
        );
        TraceProbe probe = await ProbeAsync(context);
        Assert.Equal(honoured, probe.TraceId == SpoofedTrace);
        Assert.False(probe.SawSecret);
        Assert.Equal(probe.TraceId, Header(context));
    }

    [Theory]
    [InlineData("garbage")]
    [InlineData("00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01")]
    [InlineData("00-00000000000000000000000000000000-00f067aa0ba902b7-01")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")]
    [InlineData("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]
    [InlineData("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x")]
    [InlineData("|4bf92f3577b34da6.1.")]
    public async Task MalformedParentFromTrustedProxyStartsNewRoot(
        string traceParent
    )
    {
        await using WebApplication app = await StartAsync(TrustProxyNetwork);
        HttpContext context = await SendAsync(
            app,
            "/trace",
            Proxy,
            ("traceparent", traceParent),
            ("Request-Id", traceParent)
        );
        TraceProbe probe = await ProbeAsync(context);
        Assert.Matches("^[0-9a-f]{32}$", probe.TraceId);
        Assert.NotEqual(new string('0', 32), probe.TraceId);
        Assert.NotEqual(SpoofedTrace, probe.TraceId);
        Assert.Equal(probe.TraceId, Header(context));
    }

    [Fact]
    public async Task RepeatedTraceParentHeadersAreRejected()
    {
        await using WebApplication app = await StartAsync(TrustProxyNetwork);
        HttpContext context = await app.GetTestServer()
            .SendAsync(http =>
            {
                http.Request.Path = "/trace";
                http.Connection.RemoteIpAddress = Proxy;
                http.Request.Headers.TraceParent = new([
                    SpoofedParent,
                    SpoofedParent,
                ]);
            });
        TraceProbe probe = await ProbeAsync(context);
        Assert.NotEqual(SpoofedTrace, probe.TraceId);
    }

    [Fact]
    public async Task OverlongTraceStateIsDroppedButTheTrustedParentIsKept()
    {
        await using WebApplication app = await StartAsync(TrustProxyNetwork);
        HttpContext context = await SendAsync(
            app,
            "/trace",
            Proxy,
            ("traceparent", SpoofedParent),
            ("tracestate", "lab=" + new string('a', 600))
        );
        TraceProbe probe = await ProbeAsync(context);
        Assert.Equal(SpoofedTrace, probe.TraceId);
        Assert.Null(probe.TraceState);
    }

    [Fact]
    public async Task Ipv4MappedPeerMatchesItsIpv4Network()
    {
        await using WebApplication app = await StartAsync(TrustProxyNetwork);
        HttpContext context = await SendAsync(
            app,
            "/trace",
            Proxy.MapToIPv6(),
            ("traceparent", SpoofedParent)
        );
        Assert.Equal(SpoofedTrace, (await ProbeAsync(context)).TraceId);
    }

    [Fact]
    public async Task HeadersReadByTheOpenTelemetryPropagatorAreAlsoDropped()
    {
        TextMapPropagator previous = Propagators.DefaultTextMapPropagator;
        Sdk.SetDefaultTextMapPropagator(
            new CompositeTextMapPropagator([
                new TraceContextPropagator(),
                new BaggagePropagator(),
                new FixturePropagator(),
            ])
        );
        try
        {
            await using WebApplication app = await StartAsync(null);
            HttpContext context = await SendAsync(
                app,
                "/trace",
                Outsider,
                (FixturePropagator.Header, SpoofedTrace + SpoofedSpan)
            );
            TraceProbe probe = await ProbeAsync(context);
            Assert.NotEqual(SpoofedTrace, probe.TraceId);
            Assert.Equal(probe.TraceId, Header(context));
        }
        finally
        {
            Sdk.SetDefaultTextMapPropagator(previous);
        }
    }

    [Fact]
    public async Task AnyModeKeepsTheFrameworkBehaviour()
    {
        await using WebApplication app = await StartAsync(options =>
            options.IncomingTraceContext = TraceContextTrust.Any
        );
        HttpContext context = await SendAsync(
            app,
            "/trace",
            Outsider,
            ("traceparent", SpoofedParent)
        );
        Assert.Equal(SpoofedTrace, (await ProbeAsync(context)).TraceId);
    }

    [Fact]
    public async Task DroppedParentIsRecordedAsALinkOnlyWhenEnabled()
    {
        using var spans = new CaptureSpans();
        await using WebApplication app = await StartAsync(
            options => options.RecordUntrustedParent = true,
            spans: spans
        );
        HttpContext context = await SendAsync(
            app,
            "/trace",
            Outsider,
            ("traceparent", SpoofedParent)
        );
        string traceId = Header(context);
        await app.StopAsync();
        // The host can return the response before its request activity
        // ends, so wait for the server span instead of reading it at once.
        bool IsServer(Activity span) =>
            span.Kind == ActivityKind.Server
            && span.TraceId.ToHexString() == traceId;
        await spans.WaitForAsync(IsServer);
        Activity server = Assert.Single(spans.Spans, IsServer);
        ActivityLink link = Assert.Single(server.Links);
        Assert.Equal(SpoofedTrace, link.Context.TraceId.ToHexString());
        Assert.Equal(
            true,
            server.GetTagItem(RequestCorrelation.UntrustedParentTag)
        );
        Assert.Equal(default, server.ParentSpanId);
    }

    [Theory]
    [MemberData(nameof(ErrorPaths))]
    public async Task EveryErrorBodyCarriesTheTraceIdOfTheResponseHeader(
        string path
    )
    {
        await using WebApplication app = await StartAsync(null);
        HttpContext context = await SendAsync(
            app,
            path,
            Outsider,
            ("traceparent", SpoofedParent),
            ("X-Api-Key", path == "/forbid" ? "fixture-key-0123456789" : "")
        );
        Assert.True(context.Response.StatusCode >= 400);
        using JsonDocument body = await JsonDocument.ParseAsync(
            context.Response.Body
        );
        string traceId = body
            .RootElement.GetProperty(TasselliTraceId.FieldName)
            .GetString()!;
        Assert.Matches("^[0-9a-f]{32}$", traceId);
        Assert.NotEqual(SpoofedTrace, traceId);
        Assert.Equal(traceId, Header(context));
        Assert.False(body.RootElement.GetProperty("isSuccess").GetBoolean());
        Assert.DoesNotContain(
            "secret-exception-detail",
            body.RootElement.GetRawText()
        );
    }

    [Theory]
    [InlineData("/restricted", 403, "Authentication.SessionRestricted")]
    [InlineData("/step-up", 401, "Authentication.StepUpRequired")]
    [InlineData("/invalid-policy", 500, TasselliExceptionHandler.ErrorCode)]
    [InlineData("/throw", 500, TasselliExceptionHandler.ErrorCode)]
    public async Task SessionGuardExceptionsMapToTheirClientStatus(
        string path,
        int status,
        string code
    )
    {
        await using WebApplication app = await StartAsync(null);
        HttpContext context = await SendAsync(app, path, Outsider);
        Assert.Equal(status, context.Response.StatusCode);
        using JsonDocument body = await JsonDocument.ParseAsync(
            context.Response.Body
        );
        Assert.Equal(
            code,
            body.RootElement.GetProperty("error")
                .GetProperty("code")
                .GetString()
        );
        Assert.Equal(
            Header(context),
            body.RootElement.GetProperty(TasselliTraceId.FieldName).GetString()
        );
    }

    [Fact]
    public async Task ExceptionLoggingModesWriteTheSameResponse()
    {
        var bodies = new List<string>();
        foreach (
            TasselliExceptionLogging? logging in new TasselliExceptionLogging?[]
            {
                null,
                TasselliExceptionLogging.Full,
                TasselliExceptionLogging.Redacted,
                TasselliExceptionLogging.None,
            }
        )
        {
            await using WebApplication app = await StartAsync(
                null,
                exceptionLogging: logging
            );
            HttpContext context = await SendAsync(
                app,
                "/throw-inner",
                Outsider
            );
            Assert.Equal(500, context.Response.StatusCode);
            string body = await BodyAsync(context);
            Assert.Contains(Header(context), body);
            Assert.DoesNotContain("secret-", body);
            bodies.Add(
                context.Response.Headers.CacheControl
                    + " "
                    + body.Replace(
                        Header(context),
                        "",
                        StringComparison.Ordinal
                    )
            );
        }
        Assert.Single(bodies.Distinct(StringComparer.Ordinal));
    }

    [Fact]
    public async Task DefaultExceptionLoggingKeepsTheFullException()
    {
        var sink = new CaptureSink();
        await using WebApplication app = await StartAsync(null, sink: sink);
        await BodyAsync(await SendAsync(app, "/throw-inner", Outsider));
        LogEvent logged = Assert.Single(sink.Events, item =>
            Category(item) == ExceptionMiddlewareCategory
        );
        Assert.Equal(LogEventLevel.Error, logged.Level);
        Assert.Contains(
            "secret-exception-detail",
            logged.Exception!.ToString()
        );
        Assert.Contains("secret-inner-detail", logged.Exception.ToString());
        Assert.DoesNotContain(sink.Events, item =>
            Category(item) == TasselliExceptionCategory
        );
    }

    [Fact]
    public async Task RedactedExceptionLoggingOmitsEveryMessage()
    {
        var sink = new CaptureSink();
        await using WebApplication app = await StartAsync(
            null,
            sink: sink,
            exceptionLogging: TasselliExceptionLogging.Redacted
        );
        HttpContext context = await SendAsync(app, "/throw-inner", Outsider);
        await BodyAsync(context);
        Assert.DoesNotContain(sink.Events, item =>
            Category(item) == ExceptionMiddlewareCategory
        );
        Assert.DoesNotContain(sink.Events, CarriesExceptionDetail);
        LogEvent logged = Assert.Single(sink.Events, item =>
            Category(item) == TasselliExceptionCategory
        );
        Assert.Equal(LogEventLevel.Error, logged.Level);
        string text = logged.RenderMessage(CultureInfo.InvariantCulture);
        Assert.Contains(
            "System.InvalidOperationException, System.FormatException",
            text
        );
        Assert.Contains(Header(context), text);
        Assert.Contains(" at ", text);
    }

    [Fact]
    public async Task RedactedExceptionLoggingWalksAggregateInnerExceptions()
    {
        var sink = new CaptureSink();
        await using WebApplication app = await StartAsync(
            null,
            sink: sink,
            exceptionLogging: TasselliExceptionLogging.Redacted
        );
        await BodyAsync(await SendAsync(app, "/throw-aggregate", Outsider));
        Assert.DoesNotContain(sink.Events, CarriesExceptionDetail);
        LogEvent logged = Assert.Single(sink.Events, item =>
            Category(item) == TasselliExceptionCategory
        );
        Assert.Contains(
            "System.AggregateException, System.FormatException, System.TimeoutException",
            logged.RenderMessage(CultureInfo.InvariantCulture)
        );
    }

    [Fact]
    public async Task NotFoundClientErrorIsAnsweredWithItsEnvelope()
    {
        await using WebApplication app = await StartAsync(null);
        HttpContext context = await SendAsync(app, "/not-found", Outsider);
        Assert.Equal(404, context.Response.StatusCode);
        using JsonDocument body = await JsonDocument.ParseAsync(
            context.Response.Body
        );
        Assert.Equal(
            "Fixture.Missing",
            body.RootElement.GetProperty("error")
                .GetProperty("code")
                .GetString()
        );
        Assert.Equal(
            Header(context),
            body.RootElement.GetProperty(TasselliTraceId.FieldName).GetString()
        );
    }

    [Fact]
    public async Task BufferedNotFoundClientErrorIsNotRethrown()
    {
        await using WebApplication app = await StartAsync(
            null,
            bufferBody: true
        );
        HttpContext context = await SendAsync(app, "/not-found", Outsider);
        Assert.Equal(404, context.Response.StatusCode);
        Assert.Contains("Fixture.Missing", await BodyAsync(context));
    }

    [Fact]
    public async Task RedactedExceptionLoggingCoversNotFoundClientErrors()
    {
        var sink = new CaptureSink();
        await using WebApplication app = await StartAsync(
            null,
            sink: sink,
            exceptionLogging: TasselliExceptionLogging.Redacted,
            bufferBody: true
        );
        HttpContext context = await SendAsync(app, "/not-found", Outsider);
        string body = await BodyAsync(context);
        Assert.Equal(404, context.Response.StatusCode);
        Assert.Contains("Fixture.Missing", body);
        Assert.DoesNotContain(sink.Events, item =>
            Category(item) == ExceptionMiddlewareCategory
        );
        Assert.DoesNotContain(sink.Events, CarriesExceptionDetail);
        Assert.Single(sink.Events, item =>
            Category(item) == TasselliExceptionCategory
        );
    }

    [Fact]
    public async Task NoExceptionLoggingLogsNothingForTheException()
    {
        var sink = new CaptureSink();
        await using WebApplication app = await StartAsync(
            null,
            sink: sink,
            exceptionLogging: TasselliExceptionLogging.None
        );
        await BodyAsync(await SendAsync(app, "/throw-inner", Outsider));
        Assert.DoesNotContain(sink.Events, item =>
            Category(item)
                is ExceptionMiddlewareCategory
                    or TasselliExceptionCategory
        );
        Assert.DoesNotContain(sink.Events, CarriesExceptionDetail);
    }

    [Fact]
    public async Task UnknownExceptionLoggingModeFailsAtRegistration()
    {
        await using WebApplication app = WebApplication.CreateBuilder().Build();
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            app.UseTasselliExceptionHandler(
                new TasselliExceptionHandlerOptions
                {
                    Logging = (TasselliExceptionLogging)3,
                }
            )
        );
    }

    [Fact]
    public async Task ExistingTraceHeaderIsPresentOnSuccessAndUnmatchedResponses()
    {
        await using WebApplication app = await StartAsync(null);
        app.GetTestServer();
        using HttpClient client = app.GetTestClient();
        foreach (string path in new[] { "/trace", "/missing" })
        {
            using HttpResponseMessage response = await client.GetAsync(path);
            string header = response
                .Headers.GetValues(TasselliTraceId.HeaderName)
                .Single();
            Assert.Matches("^[0-9a-f]{32}$", header);
            Assert.False(response.Headers.Contains("Server-Timing"));
        }
    }

    [Fact]
    public async Task EveryRequestLogCarriesTheResponseTraceId()
    {
        var sink = new CaptureSink();
        using var records = new CaptureLogs();
        await using WebApplication app = await StartAsync(
            null,
            sink: sink,
            logs: records
        );
        HttpContext context = await SendAsync(app, "/trace", Outsider);
        string traceId = Header(context);
        LogEvent endpoint = Assert.Single(sink.Events, item =>
            item.MessageTemplate.Text == "Probe {Kind}"
        );
        Assert.Equal(
            traceId,
            ((ScalarValue)endpoint.Properties["TraceId"]).Value
        );
        bool IsRequestLog(LogEvent item) =>
            item.Properties.TryGetValue(
                "SourceContext",
                out LogEventPropertyValue? category
            )
            && category.ToString() == "\"Tasselli.Http\""
            && ((ScalarValue)item.Properties["TraceId"]).Value as string
                == traceId;
        // The server writes the request log after the client has its answer.
        var guard = Stopwatch.StartNew();
        while (
            !sink.Events.Any(IsRequestLog)
            && guard.Elapsed < TimeSpan.FromSeconds(30)
        )
        {
            await Task.Delay(20);
        }
        Assert.Contains(sink.Events, IsRequestLog);
        Assert.Contains(records.TraceIds, id => id == traceId);
    }

    [Fact]
    public async Task LogScopeCarriesTheTraceIdWithoutSerilog()
    {
        using var scopes = new CaptureScopes();
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions
            {
                EnvironmentName = Environments.Production,
            }
        );
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders().AddProvider(scopes);
        builder.Services.AddTasselliRequestCorrelation();
        await using WebApplication app = builder.Build();
        app.MapGet("/log", (ILogger<RequestCorrelationTests> logger) =>
        {
            logger.LogWarning("Probe");
            return "ok";
        });
        await app.StartAsync();
        HttpContext context = await SendAsync(app, "/log", Outsider);
        Assert.Contains(Header(context), scopes.TraceIds);
    }

    [Fact]
    public void TraceIdentifierIsTheFallbackWithoutAW3CTrace()
    {
        Activity? previous = Activity.Current;
        Activity.Current = null;
        try
        {
            var context = new DefaultHttpContext
            {
                TraceIdentifier = "0HN7:00000001",
            };
            Assert.Equal("0HN7:00000001", TasselliTraceId.Get(context));
        }
        finally
        {
            Activity.Current = previous;
        }
    }

    [Theory]
    [InlineData(TraceContextTrust.Trusted, new string[0], null)]
    [InlineData(TraceContextTrust.Trusted, new[] { "0.0.0.0/0" }, null)]
    [InlineData(TraceContextTrust.Trusted, new[] { "10.0.4.5" }, null)]
    [InlineData(TraceContextTrust.Trusted, new string[0], "too-short")]
    [InlineData(TraceContextTrust.None, new[] { "10.0.4.0/24" }, null)]
    [InlineData(TraceContextTrust.Any, new string[0], Secret)]
    public async Task InvalidTrustConfigurationFailsAtStartup(
        TraceContextTrust mode,
        string[] networks,
        string? secret
    )
    {
        await Assert.ThrowsAsync<ArgumentException>(async () =>
        {
            await using WebApplication app = await StartAsync(options =>
            {
                options.IncomingTraceContext = mode;
                options.TrustedNetworks = networks;
                options.TrustedClientSecret = secret;
            });
        });
    }

    [Fact]
    public async Task TraceSecretCannotShareTheBffIpSecretHeader()
    {
        await Assert.ThrowsAsync<ArgumentException>(async () =>
        {
            await using WebApplication app = await StartAsync(options =>
            {
                options.IncomingTraceContext = TraceContextTrust.Trusted;
                options.TrustedClientSecret = Secret;
                options.TrustedClientSecretHeaderName = "x-bff-secret";
            });
        });
    }

    [Fact]
    public void FirstPinnedTraceIdWins()
    {
        var context = new DefaultHttpContext { TraceIdentifier = "first" };
        Activity? previous = Activity.Current;
        Activity.Current = null;
        try
        {
            Assert.Equal("first", TasselliTraceId.Pin(context));
            context.TraceIdentifier = "second";
            Assert.Equal("first", TasselliTraceId.Pin(context));
            Assert.Equal("first", TasselliTraceId.Get(context));
        }
        finally
        {
            Activity.Current = previous;
        }
    }

    private static void TrustProxyNetwork(RequestCorrelationOptions options)
    {
        options.IncomingTraceContext = TraceContextTrust.Trusted;
        options.TrustedNetworks = ["10.0.4.0/24"];
    }

    private static async Task<WebApplication> StartAsync(
        Action<RequestCorrelationOptions>? configure,
        bool bffClientIp = false,
        CaptureSink? sink = null,
        CaptureSpans? spans = null,
        CaptureLogs? logs = null,
        TasselliExceptionLogging? exceptionLogging = null,
        bool bufferBody = false
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions
            {
                EnvironmentName = Environments.Production,
            }
        );
        builder.WebHost.UseTestServer();
        builder.AddTasselliObservability(
            options =>
            {
                options.ServiceName = "correlation-fixture";
                options.EnableConsoleSink = false;
                if (logs is not null)
                {
                    options.OtlpEndpoint = new Uri("http://127.0.0.1:9");
                }
            },
            logger =>
            {
                if (sink is not null)
                {
                    logger.WriteTo.Sink(sink);
                }
            }
        );
        builder.Services.AddTasselliHttpDiagnostics();
        if (configure is not null)
        {
            builder.Services.AddTasselliRequestCorrelation(configure);
        }
        if (spans is not null)
        {
            builder
                .Services.AddOpenTelemetry()
                .WithTracing(tracing => tracing.AddProcessor(spans));
        }
        if (logs is not null)
        {
            builder.Logging.AddOpenTelemetry(options =>
                options.AddProcessor(logs)
            );
        }
        builder
            .Services.AddAuthentication(ApiKeyDefaults.AuthenticationScheme)
            .AddApiKey(options => options.Keys = ["fixture-key-0123456789"]);
        builder
            .Services.AddAuthorizationBuilder()
            .AddPolicy("unreachable", policy =>
                policy.RequireClaim("fixture-unreachable")
            );
        WebApplication app = builder.Build();
        if (bufferBody)
        {
            app.Use(BufferBodyAsync);
        }
        if (exceptionLogging is { } logging)
        {
            app.UseTasselliExceptionHandler(
                new TasselliExceptionHandlerOptions { Logging = logging }
            );
        }
        else
        {
            app.UseTasselliExceptionHandler();
        }
        if (bffClientIp)
        {
            app.UseBffClientIp(
                new BffClientIpOptions
                {
                    TrustBffClientIpHeader = true,
                    BffClientIpSecret = Secret,
                }
            );
        }
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseTasselliRequestDiagnosticsWithPolicy();
        app.MapGet(
            "/trace",
            (HttpContext http, ILogger<RequestCorrelationTests> logger) =>
            {
                if (logger.IsEnabled(LogLevel.Information))
                {
                    logger.LogInformation("Probe {Kind}", "trace");
                }
                Activity activity = Activity.Current!;
                return Results.Json(
                    new TraceProbe(
                        activity.TraceId.ToHexString(),
                        activity.ParentSpanId.ToHexString(),
                        activity.TraceStateString,
                        http.Request.Headers.ContainsKey("traceparent"),
                        http.Request.Headers.ContainsKey("X-Trace-Secret"),
                        http.GetClientIp(),
                        [
                            .. activity.Baggage.Select(item =>
                                item.Key + "=" + item.Value
                            ),
                            .. Baggage
                                .Current.GetBaggage()
                                .Select(item => item.Key + "=" + item.Value),
                        ]
                    )
                );
            }
        );
        app.MapGet("/mapped", () =>
            Result
                .Failure(Error.NotFound("Fixture.Missing", "Missing."))
                .ToApiResult()
        );
        app.MapGet("/validation", () =>
            Result
                .Failure(
                    new ValidationError([
                        Error.Validation("Fixture.Name", "Required."),
                    ])
                )
                .ToApiResult()
        );
        app.MapGet("/throw", string () =>
            throw new InvalidOperationException("secret-exception-detail")
        );
        app.MapGet("/throw-inner", string () =>
            throw new InvalidOperationException(
                "secret-exception-detail",
                new FormatException("secret-inner-detail")
            )
        );
        app.MapGet("/throw-aggregate", string () =>
            throw new AggregateException(
                "secret-exception-detail",
                new FormatException("secret-inner-detail"),
                new TimeoutException("secret-inner-detail")
            )
        );
        app.MapGet("/not-found", string () =>
            throw new FixtureNotFoundException()
        );
        app.MapGet("/bad-request", string () =>
            throw new BadHttpRequestException("secret-exception-detail")
        );
        app.MapGet("/restricted", string () =>
            throw new StrongAuthenticationException(
                "Authentication.SessionRestricted"
            )
        );
        app.MapGet("/step-up", string () =>
            throw new StrongAuthenticationException(
                "Authentication.StepUpRequired"
            )
        );
        app.MapGet("/invalid-policy", string () =>
            throw new StrongAuthenticationException(
                "Authentication.InvalidPolicy"
            )
        );
        app.MapGet("/foreign", () =>
        {
            Activity.Current = null;
            new Activity("fixture-foreign-root").Start();
            return Result
                .Failure(Error.Conflict("Fixture.Foreign", "Foreign."))
                .ToApiResult();
        });
        app.MapGet("/challenge", () => "never").RequireAuthorization();
        app.MapGet("/forbid", () => "never")
            .RequireAuthorization("unreachable");
        await app.StartAsync();
        return app;
    }

    private static async Task<HttpContext> SendAsync(
        WebApplication app,
        string path,
        IPAddress peer,
        params (string Name, string Value)[] headers
    ) =>
        await app.GetTestServer()
            .SendAsync(context =>
            {
                context.Request.Method = HttpMethods.Get;
                context.Request.Path = path;
                context.Connection.RemoteIpAddress = peer;
                foreach ((string name, string value) in headers)
                {
                    if (value.Length > 0)
                    {
                        context.Request.Headers[name] = value;
                    }
                }
            });

    private static async Task<TraceProbe> ProbeAsync(HttpContext context)
    {
        Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);
        return (
            await JsonSerializer.DeserializeAsync<TraceProbe>(
                context.Response.Body,
                JsonSerializerOptions.Web
            )
        )!;
    }

    private static string? Category(LogEvent item) =>
        item.Properties.TryGetValue(
            "SourceContext",
            out LogEventPropertyValue? value
        )
            ? ((ScalarValue)value).Value as string
            : null;

    private static bool CarriesExceptionDetail(LogEvent item) =>
        item.Exception is not null
        || item.RenderMessage(CultureInfo.InvariantCulture)
            .Contains("secret-", StringComparison.Ordinal)
        || item.Properties.Values.Any(value =>
            value.ToString().Contains("secret-", StringComparison.Ordinal)
        );

    // A buffered body leaves the response unstarted when the exception
    // handler returns, which is when ASP.NET Core rejects a 404 by default.
    private static async Task BufferBodyAsync(
        HttpContext context,
        RequestDelegate next
    )
    {
        IHttpResponseBodyFeature original =
            context.Features.Get<IHttpResponseBodyFeature>()!;
        using var buffer = new MemoryStream();
        context.Features.Set<IHttpResponseBodyFeature>(
            new StreamResponseBodyFeature(buffer)
        );
        await next(context);
        context.Features.Set(original);
        buffer.Position = 0;
        await buffer.CopyToAsync(context.Response.Body);
    }

    // Reading to the end waits for the pipeline, so the exception handler
    // middleware has finished logging.
    private static async Task<string> BodyAsync(HttpContext context)
    {
        using var reader = new StreamReader(context.Response.Body);
        return await reader.ReadToEndAsync();
    }

    private static string Header(HttpContext context) =>
        context.Response.Headers[TasselliTraceId.HeaderName].Single()!;

    private sealed record TraceProbe(
        string TraceId,
        string ParentSpanId,
        string? TraceState,
        bool SawTraceParent,
        bool SawSecret,
        string? ClientIp,
        string[] Baggage
    );

    private sealed class FixturePropagator : TextMapPropagator
    {
        public const string Header = "x-fixture-trace";

        public override ISet<string> Fields { get; } =
            new HashSet<string> { Header };

        public override PropagationContext Extract<T>(
            PropagationContext context,
            T carrier,
            Func<T, string, IEnumerable<string>?> getter
        )
        {
            string? value = getter(carrier, Header)?.FirstOrDefault();
            return value is { Length: 48 }
                ? new PropagationContext(
                    new ActivityContext(
                        ActivityTraceId.CreateFromString(value.AsSpan(0, 32)),
                        ActivitySpanId.CreateFromString(value.AsSpan(32)),
                        ActivityTraceFlags.Recorded,
                        isRemote: true
                    ),
                    default
                )
                : context;
        }

        public override void Inject<T>(
            PropagationContext context,
            T carrier,
            Action<T, string, string> setter
        ) { }
    }

    private sealed class FixtureNotFoundException()
        : Exception("secret-exception-detail"),
            IClientErrorException
    {
        public Error? ClientError { get; } =
            Error.NotFound("Fixture.Missing", "Missing.");
    }

    private sealed class CaptureSink : ILogEventSink
    {
        public ConcurrentQueue<LogEvent> Events { get; } = new();

        public void Emit(LogEvent logEvent) => Events.Enqueue(logEvent);
    }

    private sealed class CaptureSpans : BaseProcessor<Activity>
    {
        public ConcurrentQueue<Activity> Spans { get; } = new();

        public override void OnEnd(Activity data) => Spans.Enqueue(data);

        public async Task WaitForAsync(Predicate<Activity> match)
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(10)
            );
            while (!Spans.Any(span => match(span)))
            {
                await Task.Delay(10, timeout.Token);
            }
        }
    }

    private sealed class CaptureLogs : BaseProcessor<LogRecord>
    {
        public ConcurrentQueue<string> TraceIds { get; } = new();

        public override void OnEnd(LogRecord data) =>
            TraceIds.Enqueue(data.TraceId.ToHexString());
    }

    private sealed class CaptureScopes : ILoggerProvider, ISupportExternalScope
    {
        private IExternalScopeProvider _scopes =
            new LoggerExternalScopeProvider();

        public ConcurrentQueue<string> TraceIds { get; } = new();

        public ILogger CreateLogger(string categoryName) => new Logger(this);

        public void SetScopeProvider(IExternalScopeProvider scopeProvider) =>
            _scopes = scopeProvider;

        public void Dispose() { }

        private sealed class Logger(CaptureScopes owner) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => owner._scopes.Push(state);

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter
            ) =>
                owner._scopes.ForEachScope(
                    (scope, queue) =>
                    {
                        if (
                            scope
                            is IEnumerable<KeyValuePair<string, object?>> pairs
                        )
                        {
                            foreach (
                                KeyValuePair<string, object?> pair in pairs
                            )
                            {
                                if (
                                    pair.Key == "TraceId"
                                    && pair.Value is string id
                                )
                                {
                                    queue.Enqueue(id);
                                }
                            }
                        }
                    },
                    owner.TraceIds
                );
        }
    }
}
