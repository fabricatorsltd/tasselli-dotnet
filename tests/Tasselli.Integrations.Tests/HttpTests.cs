using System.Globalization;
using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.Channels;
using Fabricators.Application.Notifications;
using Fabricators.Mcp;
using Fabricators.Mcp.AspNetCore;
using Fabricators.Mcp.Contracts;
using Fabricators.Observability;
using Fabricators.Observability.AspNetCore;
using Fabricators.Observability.EntityFrameworkCore;
using Fabricators.OpenApi;
using Fabricators.Realtime.SignalR;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.OpenApi;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using OpenTelemetry.Trace;
using Swashbuckle.AspNetCore.SwaggerGen;

namespace Fabricators.Integrations.Tests;

[Collection("Process-wide Serilog")]
public sealed class HttpTests
{
    [Fact]
    public async Task HttpServerAndClientSpansExcludeRawPathsAndQueryValues()
    {
        using var spans = new CaptureSpans();
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.AddFoundationObservability(options =>
            options.ServiceName = "span-fixture"
        );
        builder.Services.AddFabricatorsHttpDiagnostics();
        builder
            .Services.AddOpenTelemetry()
            .WithTracing(tracing => tracing.AddProcessor(spans));
        await using WebApplication app = builder.Build();
        app.MapGet("/probe/{id}", (string id) => "ok");
        await app.StartAsync();
        using var client = new HttpClient();
        using HttpResponseMessage response = await client.GetAsync(
            app.Urls.Single() + "/probe/path-canary?secret=query-canary"
        );
        response.EnsureSuccessStatusCode();
        await app.StopAsync();
        Assert.Contains(spans.Spans, span =>
            span.Kind == System.Diagnostics.ActivityKind.Server
        );
        Assert.Contains(spans.Spans, span =>
            span.Kind == System.Diagnostics.ActivityKind.Client
        );
        Assert.All(spans.Spans, span =>
        {
            Assert.DoesNotContain("path-canary", span.Tags);
            Assert.DoesNotContain("query-canary", span.Tags);
        });
    }

    [Fact]
    public async Task StructuredRequestLogsUseRoutesAndExcludeRawFrameworkData()
    {
        var sink = new CaptureSink();
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.AddFoundationObservability(
            options => options.ServiceName = "logging-fixture",
            logger => logger.WriteTo.Sink(sink)
        );
        await using WebApplication app = builder.Build();
        app.UseRouting();
        app.UseFoundationRequestDiagnosticsWithPolicy();
        app.MapGet("/probe/{id}", (string id, ILoggerFactory factory) =>
        {
            ILogger database = factory.CreateLogger(
                "Microsoft.EntityFrameworkCore.Database.Command"
            );
            if (database.IsEnabled(LogLevel.Information))
            {
                database.LogInformation(
                    "SQL {Command}",
                    "sensitive-sql-canary"
                );
            }
            return "ok";
        });
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage response = await client.GetAsync(
            "/probe/private-canary?secret=query-canary"
        );
        response.EnsureSuccessStatusCode();
        string output = string.Join(
            '\n',
            sink.Events.Select(x =>
                x.RenderMessage(
                    System.Globalization.CultureInfo.InvariantCulture
                )
            )
        );
        Assert.Contains("/probe/{id}", output);
        Assert.DoesNotContain("private-canary", output);
        Assert.DoesNotContain("query-canary", output);
        Assert.DoesNotContain("sensitive-sql-canary", output);
        Serilog.Events.LogEvent request = sink.Events.Single(x =>
            x.Properties.TryGetValue(
                "SourceContext",
                out Serilog.Events.LogEventPropertyValue? category
            )
            && category.ToString() == "\"Fabricators.Http\""
        );
        Assert.True(request.Properties.ContainsKey("TraceId"));
        Assert.True(request.Properties.ContainsKey("SpanId"));
    }

    [Fact]
    public async Task HttpTimingIncludesRealDatabaseMeasurementsAndNoSqlText()
    {
        WebApplicationBuilder builder = Builder(Environments.Development);
        await using WebApplication app = builder.Build();
        app.UseRouting();
        app.UseFoundationRequestDiagnosticsWithPolicy(options =>
            options.ExposeInDevelopment = true
        );
        app.MapGet("/probe/{id}", async (string id) =>
        {
            await using var connection = new SqliteConnection(
                "DataSource=:memory:"
            );
            await connection.OpenAsync();
            DbContextOptions<DbContext> options =
                new DbContextOptionsBuilder<DbContext>()
                    .UseSqlite(connection)
                    .AddInterceptors(new RequestTimingDbInterceptor())
                    .Options;
            await using var db = new DbContext(options);
            await db.Database.ExecuteSqlRawAsync("SELECT 1");
            using (RequestMeasurements.Current!.Measure(TimingComponent.Cache))
            {
                await Task.Yield();
            }
            return Results.Ok();
        });
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage response = await client.GetAsync(
            "/probe/private-id?secret=not-for-telemetry"
        );
        response.EnsureSuccessStatusCode();
        string timing = string.Join(
            ",",
            response.Headers.GetValues("Server-Timing")
        );
        Assert.Contains("backend;dur=", timing);
        Assert.Contains("db;dur=", timing);
        Assert.Contains("cache;dur=", timing);
        Assert.DoesNotContain("SELECT", timing);
        Assert.DoesNotContain("private-id", timing);
        Assert.DoesNotContain("secret", timing);
        Assert.False(response.Headers.Contains("Timing-Allow-Origin"));
        Assert.Null(RequestMeasurements.Current);
    }

    [Fact]
    public async Task ProductionTimingAndOpenApiRequireExplicitDisclosure()
    {
        WebApplicationBuilder builder = Builder(Environments.Production);
        builder.Services.AddFoundationOpenApi("fixture");
        await using WebApplication app = builder.Build();
        app.UseFoundationRequestDiagnosticsWithPolicy();
        app.MapGet("/probe", () => Results.Ok());
        app.MapFoundationOpenApi();
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage response = await client.GetAsync("/probe");
        Assert.False(response.Headers.Contains("Server-Timing"));
        Assert.Equal(
            HttpStatusCode.NotFound,
            (await client.GetAsync("/openapi/v1.json")).StatusCode
        );
        Assert.Equal(
            HttpStatusCode.NotFound,
            (await client.GetAsync("/scalar/v1")).StatusCode
        );
    }

    [Fact]
    public async Task DevelopmentOpenApiUsesSwashbuckleAndScalar()
    {
        WebApplicationBuilder builder = Builder(Environments.Development);
        builder.Services.AddFoundationOpenApi("foundation-test");
        await using WebApplication app = builder.Build();
        app.MapGet("/probe", () => "ok").WithName("probe");
        app.MapFoundationOpenApi();
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        string json = await client.GetStringAsync("/openapi/v1.json");
        Assert.Contains("foundation-test", json);
        Assert.Contains("/probe", json);
        Assert.Equal(
            HttpStatusCode.OK,
            (await client.GetAsync("/scalar/v1")).StatusCode
        );
    }

    [Fact]
    public async Task SignalRRequiresAuthenticationAndTargetsScopedGroups()
    {
        WebApplicationBuilder builder = Builder(Environments.Production);
        Authenticate(builder);
        builder.Services.AddFabricatorsRealtime<ProbeHub>();
        await using WebApplication app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapFabricatorsRealtime<ProbeHub>("/events", "trusted");
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (
                await client.PostAsync(
                    "/events/negotiate?negotiateVersion=1",
                    null
                )
            ).StatusCode
        );
        await using HubConnection a = Hub(app, "a");
        await using HubConnection b = Hub(app, "b");
        var messagesA = Channel.CreateUnbounded<RealtimeNotice>();
        var messagesB = Channel.CreateUnbounded<RealtimeNotice>();
        var readyA = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var readyB = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        a.On("ready", () => readyA.TrySetResult());
        b.On("ready", () => readyB.TrySetResult());
        a.On<RealtimeNotice>("changed", x => messagesA.Writer.TryWrite(x));
        b.On<RealtimeNotice>("changed", x => messagesB.Writer.TryWrite(x));
        await a.StartAsync();
        await b.StartAsync();
        await Task.WhenAll(readyA.Task, readyB.Task)
            .WaitAsync(TimeSpan.FromSeconds(5));
        IRealtimePublisher publisher =
            app.Services.GetRequiredService<IRealtimePublisher>();
        await publisher.PublishAsync(
            new("tenant", "a", "maker.app", "refresh"),
            new("event-a", "changed", 1)
        );
        await publisher.PublishAsync(
            new("tenant", "b", "maker.app", "refresh"),
            new("event-b", "changed", 1)
        );
        Assert.Equal(
            "event-a",
            (
                await messagesA
                    .Reader.ReadAsync()
                    .AsTask()
                    .WaitAsync(TimeSpan.FromSeconds(5))
            ).EventId
        );
        Assert.Equal(
            "event-b",
            (
                await messagesB
                    .Reader.ReadAsync()
                    .AsTask()
                    .WaitAsync(TimeSpan.FromSeconds(5))
            ).EventId
        );
    }

    [Theory]
    [InlineData(HttpTransportType.LongPolling)]
    [InlineData(HttpTransportType.WebSockets)]
    public async Task SignalRClosesConnectionsWhenTheAuthenticationTicketExpires(
        HttpTransportType transport
    )
    {
        WebApplicationBuilder builder = Builder(Environments.Production);
        // WebSockets run without a default scheme, so only the policy authenticates.
        Authenticate(
            builder,
            defaultScheme: transport == HttpTransportType.LongPolling
        );
        builder.Services.AddFabricatorsRealtime<ProbeHub>();
        await using WebApplication app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapFabricatorsRealtime<ProbeHub>("/events", "trusted");
        await app.StartAsync();
        await using HubConnection expiring = Hub(
            app,
            "a",
            DateTimeOffset.UtcNow.AddSeconds(5),
            transport
        );
        await using HubConnection open = Hub(app, "b", transport: transport);
        var closed = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        expiring.Closed += _ =>
        {
            closed.TrySetResult();
            return Task.CompletedTask;
        };
        await expiring.StartAsync();
        await open.StartAsync();
        Assert.Equal(HubConnectionState.Connected, expiring.State);
        await closed.Task.WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(HubConnectionState.Disconnected, expiring.State);
        await Task.Delay(TimeSpan.FromSeconds(1));
        Assert.Equal(HubConnectionState.Connected, open.State);
    }

    [Fact]
    public async Task HttpMcpExposesTwoToolsAndRechecksRevokedAuthority()
    {
        var authority = new McpAuthority();
        var tool = new TypedMcpTool<McpInput, string>(
            "maker.app.read",
            "maker.app",
            "1.0.0",
            "Read fixture",
            true,
            false,
            ["read"],
            (_, input, _, _) => Task.FromResult(input.Name)
        );
        WebApplicationBuilder builder = Builder(Environments.Production);
        Authenticate(builder);
        builder.Services.AddSingleton<IMcpCallerBinder>(authority);
        builder.Services.AddSingleton<IMcpToolAuthorization>(authority);
        builder.Services.AddFabricatorsMcpHttp(new([tool]));
        await using WebApplication app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapFabricatorsMcp("/mcp", "trusted");
        await app.StartAsync();
        using HttpClient http = app.GetTestClient();
        using var anonymousBody = new StringContent(
            "{}",
            System.Text.Encoding.UTF8,
            "application/json"
        );
        using HttpResponseMessage anonymous = await http.PostAsync(
            "/mcp",
            anonymousBody
        );
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        http.DefaultRequestHeaders.Add("X-Fixture-User", "a");
        await using var transport = new HttpClientTransport(
            new() { Endpoint = new Uri(http.BaseAddress!, "/mcp") },
            http,
            ownsHttpClient: false
        );
        await using McpClient client = await McpClient.CreateAsync(transport);
        IList<McpClientTool> tools = await client.ListToolsAsync();
        Assert.Equal(
            ["call_tool", "search_tools"],
            [.. tools.Select(x => x.Name).Order()]
        );
        CallToolResult search = await client.CallToolAsync("search_tools");
        Assert.Single(
            search
                .StructuredContent!.Value.GetProperty("tools")
                .EnumerateArray()
        );
        var arguments = new Dictionary<string, object?>
        {
            ["toolId"] = tool.Descriptor.Id,
            ["version"] = tool.Descriptor.Version,
            ["contractHash"] = tool.Descriptor.ContractHash,
            ["arguments"] = new { name = "safe" },
        };
        CallToolResult result = await client.CallToolAsync(
            "call_tool",
            arguments
        );
        Assert.Equal(
            "safe",
            result.StructuredContent!.Value.GetProperty("result").GetString()
        );
        authority.Deny = true;
        CallToolResult denied = await client.CallToolAsync(
            "call_tool",
            arguments
        );
        Assert.True(denied.IsError);
        Assert.Equal(
            "Mcp.ToolUnavailable",
            Assert.IsType<TextContentBlock>(Assert.Single(denied.Content)).Text
        );
        Assert.Empty(
            (await client.CallToolAsync("search_tools"))
                .StructuredContent!.Value.GetProperty("tools")
                .EnumerateArray()
        );
    }

    [Fact]
    public async Task ProductionTimingCanBeEnabledOnlyForTheAuthorizedPolicy()
    {
        WebApplicationBuilder builder = Builder(Environments.Production);
        Authenticate(builder);
        await using WebApplication app = builder.Build();
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseFoundationRequestDiagnosticsWithPolicy(options =>
            options.DisclosurePolicy = "trusted"
        );
        app.MapGet("/probe", () => "ok");
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage anonymous = await client.GetAsync("/probe");
        Assert.False(anonymous.Headers.Contains("Server-Timing"));
        client.DefaultRequestHeaders.Add("X-Fixture-User", "a");
        using HttpResponseMessage allowed = await client.GetAsync("/probe");
        Assert.True(allowed.Headers.Contains("Server-Timing"));
    }

    [Fact]
    public async Task CustomOpenApiRoutesAndFiltersKeepBothEndpointsProtected()
    {
        WebApplicationBuilder builder = Builder(Environments.Production);
        Authenticate(builder);
        builder.Services.AddFoundationOpenApi(
            "consumer-fixture",
            configure: options =>
                options.OperationFilter<ConsumerOperationFilter>()
        );
        await using WebApplication app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/probe", () => "ok");
        app.MapFoundationOpenApi(options =>
        {
            options.DocumentRoutePattern =
                "/swagger/{documentName}/swagger.json";
            options.UiRoutePrefix = "/reference";
            options.AuthorizationPolicy = "trusted";
        });
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await client.GetAsync("/swagger/v1/swagger.json")).StatusCode
        );
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await client.GetAsync("/reference/v1")).StatusCode
        );
        client.DefaultRequestHeaders.Add("X-Fixture-User", "a");
        string document = await client.GetStringAsync(
            "/swagger/v1/swagger.json"
        );
        Assert.Contains("consumer-filter", document);
        string ui = await client.GetStringAsync("/reference/v1");
        Assert.Contains("\"url\":\"swagger/v1/swagger.json\"", ui);
        Assert.Equal(
            HttpStatusCode.NotFound,
            (await client.GetAsync("/openapi/v1.json")).StatusCode
        );
    }

    [Fact]
    public async Task NamedTimingAndConsumerJsonUseTheSameDisclosurePolicy()
    {
        WebApplicationBuilder builder = Builder(Environments.Production);
        Authenticate(builder);
        await using WebApplication app = builder.Build();
        app.UseRouting();
        app.UseFoundationRequestDiagnosticsWithPolicy(options =>
        {
            options.DisclosurePolicy = "trusted";
            options.JsonHeaderName = "x-qa-timing";
            options.JsonPayloadFactory = report => new
            {
                totalMs = report.BackendMilliseconds,
                authMs = report
                    .Measurements.Phases.Single(phase => phase.Name == "auth")
                    .Milliseconds,
                scopeMs = report
                    .Measurements.Phases.Single(phase => phase.Name == "scope")
                    .Milliseconds,
                endpointMs = report.Measurements.EndpointMilliseconds,
                dbMs = report.Measurements.DatabaseMilliseconds,
                dbCount = report.Measurements.DatabaseCount,
                httpStatus = report.HttpStatus,
            };
        });
        app.UseAuthentication();
        app.UseAuthorization();
        app.StampFoundationTimingPhase("auth");
        app.StampFoundationTimingPhase("scope");
        app.MapGet("/timed/{id}", (string id) => "ok");
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage anonymous = await client.GetAsync(
            "/timed/private-canary"
        );
        Assert.False(anonymous.Headers.Contains("x-qa-timing"));
        Assert.False(anonymous.Headers.Contains("Server-Timing"));
        client.DefaultRequestHeaders.Add("X-Fixture-User", "a");
        using HttpResponseMessage authorized = await client.GetAsync(
            "/timed/private-canary"
        );
        string timing = string.Join(
            ",",
            authorized.Headers.GetValues("Server-Timing")
        );
        foreach (
            string metric in new[] { "total", "auth", "scope", "endpoint" }
        )
        {
            Assert.Contains(metric + ";dur=", timing);
        }
        string json = authorized.Headers.GetValues("x-qa-timing").Single();
        Assert.DoesNotContain("private-canary", json);
        using var payload = System.Text.Json.JsonDocument.Parse(json);
        Assert.Equal(
            200,
            payload.RootElement.GetProperty("httpStatus").GetInt32()
        );
        Assert.True(payload.RootElement.GetProperty("authMs").GetDouble() >= 0);
        Assert.True(
            payload.RootElement.GetProperty("scopeMs").GetDouble() >= 0
        );
    }

    [Theory]
    [InlineData("/swagger/{wrong}/swagger.json", "/docs")]
    [InlineData("/swagger/{documentName?}", "/docs")]
    [InlineData("https://external.test/{documentName}", "/docs")]
    [InlineData("/openapi/{documentName}.json", "/docs/{user}")]
    public async Task InvalidDocumentationPathsAreRejectedBeforeMapping(
        string document,
        string ui
    )
    {
        WebApplicationBuilder builder = Builder(Environments.Development);
        await using WebApplication app = builder.Build();
        Assert.Throws<ArgumentException>(() =>
            app.MapFoundationOpenApi(options =>
            {
                options.DocumentRoutePattern = document;
                options.UiRoutePrefix = ui;
            })
        );
    }

    [Fact]
    public async Task TimingJsonRejectsHeaderInjectionAndOmitsOversizedPayloads()
    {
        WebApplicationBuilder builder = Builder(Environments.Development);
        await using WebApplication app = builder.Build();
        Assert.Throws<ArgumentException>(() =>
            app.UseFoundationRequestDiagnosticsWithPolicy(options =>
                options.JsonHeaderName = "X-Timing\r\nInjected"
            )
        );
        app.UseFoundationRequestDiagnosticsWithPolicy(options =>
        {
            options.ExposeInDevelopment = true;
            options.JsonHeaderName = "X-Timing";
            options.JsonPayloadFactory = _ => new
            {
                value = new string('x', 8193),
            };
        });
        app.MapGet("/probe", () => "ok");
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage response = await client.GetAsync("/probe");
        response.EnsureSuccessStatusCode();
        Assert.True(response.Headers.Contains("Server-Timing"));
        Assert.False(response.Headers.Contains("X-Timing"));
    }

    [Fact]
    public async Task TimingFreezesBeforeSlowDisclosureAndUsesOneSnapshot()
    {
        WebApplicationBuilder builder = Builder(Environments.Production);
        Authenticate(builder);
        builder
            .Services.AddAuthorizationBuilder()
            .AddPolicy("slow-disclosure", policy => policy.RequireAssertion(
                    async _ =>
                    {
                        await Task.Delay(75);
                        RequestMeasurements.Current!.CompletePhase(
                            "disclosure"
                        );
                        return true;
                    }
                ));
        await using WebApplication app = builder.Build();
        app.UseRouting();
        app.UseFoundationRequestDiagnosticsWithPolicy(options =>
        {
            options.DisclosurePolicy = "slow-disclosure";
            options.JsonHeaderName = "X-Timing";
        });
        app.UseAuthentication();
        app.MapGet("/probe", () => "ok");
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage response = await client.GetAsync("/probe");
        response.EnsureSuccessStatusCode();
        string json = response.Headers.GetValues("X-Timing").Single();
        using var document = System.Text.Json.JsonDocument.Parse(json);
        System.Text.Json.JsonElement root = document.RootElement;
        double total = root.GetProperty("backendMilliseconds").GetDouble();
        System.Text.Json.JsonElement snapshot = root.GetProperty(
            "measurements"
        );
        Assert.Equal(
            total,
            snapshot.GetProperty("totalMilliseconds").GetDouble()
        );
        Assert.Equal(
            total,
            snapshot.GetProperty("endpointMilliseconds").GetDouble()
        );
        Assert.Empty(snapshot.GetProperty("phases").EnumerateArray());
        string header = response.Headers.GetValues("Server-Timing").Single();
        string expected = total.ToString(
            "F3",
            System.Globalization.CultureInfo.InvariantCulture
        );
        Assert.Contains("total;dur=" + expected, header);
        Assert.Contains("endpoint;dur=" + expected, header);
        Assert.DoesNotContain("disclosure", header);
    }

    private static WebApplicationBuilder Builder(string environment)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions { EnvironmentName = environment }
        );
        builder.WebHost.UseTestServer();
        builder.AddFoundationObservability(options =>
        {
            options.ServiceName = "foundation-fixture";
            options.ServiceVersion = "1.0.0";
        });
        builder.Services.AddFabricatorsHttpDiagnostics();
        builder.Services.AddAuthorization();
        return builder;
    }

    private static void Authenticate(
        WebApplicationBuilder builder,
        bool defaultScheme = true
    )
    {
        (
            defaultScheme
                ? builder.Services.AddAuthentication("fixture")
                : builder.Services.AddAuthentication()
        ).AddScheme<AuthenticationSchemeOptions, FixtureAuthentication>(
            "fixture",
            _ => { }
        );
        builder
            .Services.AddAuthorizationBuilder()
            .AddPolicy("trusted", policy =>
                policy
                    .AddAuthenticationSchemes("fixture")
                    .RequireAuthenticatedUser()
            );
    }

    private static HubConnection Hub(
        WebApplication app,
        string company,
        DateTimeOffset? expires = null,
        HttpTransportType transport = HttpTransportType.LongPolling
    ) =>
        new HubConnectionBuilder()
            .WithUrl("http://localhost/events", options =>
            {
                options.HttpMessageHandlerFactory = _ =>
                    app.GetTestServer().CreateHandler();
                options.Transports = transport;
                options.Headers["X-Fixture-User"] = company;
                if (expires is { } value)
                {
                    options.Headers["X-Fixture-Expires"] = value
                        .ToUnixTimeMilliseconds()
                        .ToString(CultureInfo.InvariantCulture);
                }
                if (transport == HttpTransportType.WebSockets)
                {
                    options.SkipNegotiation = true;
                    options.WebSocketFactory = (context, cancellationToken) =>
                    {
                        WebSocketClient client = app.GetTestServer()
                            .CreateWebSocketClient();
                        client.ConfigureRequest = request =>
                        {
                            foreach (
                                KeyValuePair<
                                    string,
                                    string
                                > header in options.Headers
                            )
                            {
                                request.Headers[header.Key] = header.Value;
                            }
                        };
                        return new(
                            client.ConnectAsync(context.Uri, cancellationToken)
                        );
                    };
                }
            })
            .Build();

    public sealed record McpInput(string Name);

    private sealed class ProbeHub : Hub
    {
        public override async Task OnConnectedAsync()
        {
            string company = Context.User!.FindFirstValue("company")!;
            await Groups.AddToGroupAsync(
                Context.ConnectionId,
                RealtimeRegistration.GroupName(
                    new("tenant", company, "maker.app", "refresh")
                )
            );
            await Clients.Caller.SendAsync("ready");
            await base.OnConnectedAsync();
        }
    }

    private sealed class FixtureAuthentication(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder
    )
        : AuthenticationHandler<AuthenticationSchemeOptions>(
            options,
            logger,
            encoder
        )
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            string company = Request.Headers["X-Fixture-User"].ToString();
            string expires = Request.Headers["X-Fixture-Expires"].ToString();
            return Task.FromResult(
                string.IsNullOrEmpty(company)
                    ? AuthenticateResult.NoResult()
                    : AuthenticateResult.Success(
                        new AuthenticationTicket(
                            new ClaimsPrincipal(
                                new ClaimsIdentity(
                                    [new Claim("company", company)],
                                    "fixture"
                                )
                            ),
                            new AuthenticationProperties
                            {
                                ExpiresUtc = string.IsNullOrEmpty(expires)
                                    ? null
                                    : DateTimeOffset.FromUnixTimeMilliseconds(
                                        long.Parse(
                                            expires,
                                            CultureInfo.InvariantCulture
                                        )
                                    ),
                            },
                            "fixture"
                        )
                    )
            );
        }
    }

    private sealed class McpAuthority : IMcpCallerBinder, IMcpToolAuthorization
    {
        public bool Deny { get; set; }

        public Task<McpCaller> BindAsync(
            ClaimsPrincipal principal,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new McpCaller(
                    new ClaimsPrincipal(principal),
                    "tenant/" + principal.FindFirstValue("company")
                )
            );

        public Task<bool> AllowsAsync(
            McpCaller caller,
            ToolDescriptor tool,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                !Deny && caller.User.Identity?.IsAuthenticated == true
            );
    }

    private sealed class ConsumerOperationFilter : IOperationFilter
    {
        public void Apply(
            OpenApiOperation operation,
            OperationFilterContext context
        ) => operation.Summary = "consumer-filter";
    }

    private sealed class CaptureSink : Serilog.Core.ILogEventSink
    {
        public System.Collections.Concurrent.ConcurrentQueue<Serilog.Events.LogEvent> Events { get; } =
            new();

        public void Emit(Serilog.Events.LogEvent logEvent) =>
            Events.Enqueue(logEvent);
    }

    private sealed class CaptureSpans
        : OpenTelemetry.BaseProcessor<System.Diagnostics.Activity>
    {
        public System.Collections.Concurrent.ConcurrentQueue<(
            System.Diagnostics.ActivityKind Kind,
            string Tags
        )> Spans { get; } = new();

        public override void OnEnd(System.Diagnostics.Activity data) =>
            Spans.Enqueue(
                (
                    data.Kind,
                    System.Text.Json.JsonSerializer.Serialize(data.TagObjects)
                )
            );
    }
}
