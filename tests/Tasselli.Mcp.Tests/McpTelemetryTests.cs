using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Mcp;
using Tasselli.Mcp.AspNetCore;
using Tasselli.Mcp.Contracts;

namespace Tasselli.Integrations.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class McpTelemetryCollection
{
    public const string Name = "Process-wide MCP telemetry";
}

// The "Tasselli.Mcp" source and meter are process wide, so these tests run
// alone. Every refusal leaves a span, a log and a count; no string chosen by
// a caller becomes a tag or a log argument.
[Collection(McpTelemetryCollection.Name)]
public sealed class McpTelemetryTests
{
    private const string Hostile = "Hostile.Tool.7f3a-do-not-export";
    private static readonly string[] HostileIdCodes =
    [
        "Mcp.ToolUnavailable",
        "Mcp.InvalidArguments",
    ];

    [Fact]
    public void CallerKindClaimsEqualTheAuthenticationConstants()
    {
        Assert.Equal(
            InteractiveSessionDefaults.SessionIdClaim,
            McpCallerKind.SessionIdClaim
        );
        Assert.Equal(
            CredentialHttpDefaults.IdClaim,
            McpCallerKind.CredentialIdClaim
        );
    }

    [Fact]
    public void CallerKindIsOneOfAClosedSet()
    {
        Assert.Equal("anonymous", McpCallerKind.Of(null));
        Assert.Equal("anonymous", McpCallerKind.Of(new()));
        Assert.Equal(
            "anonymous",
            McpCallerKind.Of(
                Principal(authenticated: false, "tasselli:session_id")
            )
        );
        Assert.Equal("other", McpCallerKind.Of(Principal(true)));
        Assert.Equal(
            "session",
            McpCallerKind.Of(Principal(true, McpCallerKind.SessionIdClaim))
        );
        Assert.Equal(
            "credential",
            McpCallerKind.Of(Principal(true, McpCallerKind.CredentialIdClaim))
        );
        Assert.Equal(
            "session",
            McpCallerKind.Of(
                Principal(
                    true,
                    McpCallerKind.CredentialIdClaim,
                    McpCallerKind.SessionIdClaim
                )
            )
        );
    }

    [Theory]
    [InlineData("Mcp.InvalidArguments")]
    [InlineData("Mcp.ToolUnavailable")]
    [InlineData("Mcp.ContractChanged")]
    [InlineData("Mcp.OperationKeyRequired")]
    [InlineData("Mcp.ResultTooLarge")]
    public async Task EveryCallRefusalLeavesASpanALogAndACount(string code)
    {
        using var probe = new Probe();
        var f = Fixture.Create(
            probe.Logger,
            code == "Mcp.ResultTooLarge"
                ? (_, _, _, _) => Task.FromResult(new string('a', 300000))
                : null
        );
        ToolDescriptor tool = f.Tool.Descriptor;
        // Each case breaks exactly one rule.
        string id = tool.Id,
            version = tool.Version,
            hash = tool.ContractHash;
        string? key = "operation-1";
        JsonElement arguments = Json(new { name = "x" });
        switch (code)
        {
            case "Mcp.InvalidArguments":
                hash = "short";
                break;
            case "Mcp.ToolUnavailable":
                f.Policy.Deny = true;
                break;
            case "Mcp.ContractChanged":
                version = "stale";
                break;
            case "Mcp.OperationKeyRequired":
                key = null;
                break;
        }

        McpDispatchException error =
            await Assert.ThrowsAsync<McpDispatchException>(() =>
                f.Dispatcher.CallAsync(
                    Principal(true, McpCallerKind.SessionIdClaim),
                    id,
                    version,
                    hash,
                    arguments,
                    key
                )
            );

        Assert.Equal(code, error.Code);
        Activity span = Assert.Single(probe.Spans);
        Assert.Equal("execute_tool " + tool.Id, span.OperationName);
        Assert.Equal("execute_tool", span.GetTagItem("gen_ai.operation.name"));
        Assert.Equal(tool.Id, span.GetTagItem("gen_ai.tool.name"));
        Assert.Equal("session", span.GetTagItem("tasselli.mcp.caller.kind"));
        Assert.Equal(code, span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Null(span.StatusDescription);
        (LogLevel level, string message) = Assert.Single(probe.Logs);
        Assert.Equal(LogLevel.Warning, level);
        Assert.Contains(code, message);
        Assert.Contains(tool.Id, message);
        Measurement refusal = Assert.Single(probe.Measurements, x =>
            x.Instrument == "tasselli.mcp.refusals"
        );
        Assert.Equal(code, refusal.Tags["tasselli.mcp.refusal.reason"]);
        Assert.Equal("call", refusal.Tags["tasselli.mcp.operation"]);
        Assert.Equal(tool.Id, refusal.Tags["gen_ai.tool.name"]);
        Measurement call = Assert.Single(probe.Measurements, x =>
            x.Instrument == "tasselli.mcp.tool.calls"
        );
        Assert.Equal("refused", call.Tags["tasselli.mcp.call.outcome"]);
        Assert.Equal(code, call.Tags["error.type"]);
        Assert.Single(probe.Measurements, x =>
            x.Instrument == "tasselli.mcp.tool.call.duration"
        );
    }

    [Fact]
    public async Task AnUnknownOrOverlongToolIdNeverReachesATagOrALog()
    {
        using var probe = new Probe();
        var f = Fixture.Create(probe.Logger);
        string longId = Hostile + new string('z', 5000);
        foreach (string id in new[] { Hostile, longId, "", "a b\nc" })
        {
            await Assert.ThrowsAsync<McpDispatchException>(() =>
                f.Dispatcher.CallAsync(
                    new(),
                    id,
                    "1.0.0",
                    new string('a', 64),
                    Json(new { name = "x" })
                )
            );
        }

        Assert.Equal(4, probe.Spans.Count);
        foreach (Activity span in probe.Spans)
        {
            Assert.Equal("execute_tool unknown", span.OperationName);
            Assert.Equal("unknown", span.GetTagItem("gen_ai.tool.name"));
            Assert.Equal(
                "anonymous",
                span.GetTagItem("tasselli.mcp.caller.kind")
            );
            Assert.Contains(
                (string?)span.GetTagItem("error.type"),
                HostileIdCodes
            );
        }
        Assert.Equal(4, probe.Logs.Count);
        foreach ((_, string message) in probe.Logs)
        {
            Assert.Contains("unknown", message);
        }
        Assert.DoesNotContain(probe.Everything(), text =>
            text.Contains("Hostile", StringComparison.Ordinal)
        );
        Assert.All(
            probe.Measurements.Where(m =>
                m.Tags.ContainsKey("gen_ai.tool.name")
            ),
            m => Assert.Equal("unknown", m.Tags["gen_ai.tool.name"])
        );
    }

    [Fact]
    public async Task ASuccessfulCallIsCountedTimedAndSized()
    {
        using var probe = new Probe();
        var f = Fixture.Create(probe.Logger);
        ToolDescriptor tool = f.Tool.Descriptor;
        await f.Dispatcher.CallAsync(
            Principal(true, McpCallerKind.CredentialIdClaim),
            tool.Id,
            tool.Version,
            tool.ContractHash,
            Json(new { name = "x" }),
            "operation-1"
        );

        Activity span = Assert.Single(probe.Spans);
        Assert.Equal(ActivityStatusCode.Unset, span.Status);
        Assert.Null(span.GetTagItem("error.type"));
        Assert.Equal("credential", span.GetTagItem("tasselli.mcp.caller.kind"));
        Measurement call = Assert.Single(probe.Measurements, x =>
            x.Instrument == "tasselli.mcp.tool.calls"
        );
        Assert.Equal("success", call.Tags["tasselli.mcp.call.outcome"]);
        Assert.False(call.Tags.ContainsKey("error.type"));
        Measurement size = Assert.Single(probe.Measurements, x =>
            x.Instrument == "tasselli.mcp.tool.result.size"
        );
        Assert.Equal(3, size.Value);
        Assert.DoesNotContain(probe.Measurements, x =>
            x.Instrument == "tasselli.mcp.refusals"
        );
        Assert.Equal(
            ("s", "By"),
            (
                probe.Unit("tasselli.mcp.tool.call.duration"),
                probe.Unit("tasselli.mcp.tool.result.size")
            )
        );
        // Results up to the limit fall in a bucket, not in +Inf.
        Assert.Equal(
            262144,
            McpTelemetry.ResultSize.Advice!.HistogramBucketBoundaries![^1]
        );
    }

    [Fact]
    public async Task AToolFailureIsAnErrorWithTheExceptionType()
    {
        using var probe = new Probe();
        var f = Fixture.Create(probe.Logger, (_, _, _, _) =>
            throw new InvalidOperationException("private-database-details")
        );
        ToolDescriptor tool = f.Tool.Descriptor;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Dispatcher.CallAsync(
                new(),
                tool.Id,
                tool.Version,
                tool.ContractHash,
                Json(new { name = "x" }),
                "operation-1"
            )
        );

        Activity span = Assert.Single(probe.Spans);
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Null(span.StatusDescription);
        Assert.Equal(
            typeof(InvalidOperationException).Name,
            span.GetTagItem("error.type")
        );
        Assert.Single(probe.Logs, x => x.Level == LogLevel.Warning);
        Assert.Equal(
            "failed",
            Assert
                .Single(probe.Measurements, x =>
                    x.Instrument == "tasselli.mcp.tool.calls"
                )
                .Tags["tasselli.mcp.call.outcome"]
        );
        Assert.DoesNotContain(probe.Everything(), text =>
            text.Contains("private-database-details")
        );
        Assert.DoesNotContain(probe.Measurements, x =>
            x.Instrument == "tasselli.mcp.refusals"
        );
    }

    [Fact]
    public async Task ADispatchCodeThatAToolDefinesIsAFailureNotAReason()
    {
        using var probe = new Probe();
        var f = Fixture.Create(probe.Logger, (_, _, _, _) =>
            throw new McpDispatchException(Hostile)
        );
        ToolDescriptor tool = f.Tool.Descriptor;
        await Assert.ThrowsAsync<McpDispatchException>(() =>
            f.Dispatcher.CallAsync(
                new(),
                tool.Id,
                tool.Version,
                tool.ContractHash,
                Json(new { name = "x" }),
                "operation-1"
            )
        );

        Assert.Equal(
            typeof(McpDispatchException).Name,
            Assert.Single(probe.Spans).GetTagItem("error.type")
        );
        Assert.DoesNotContain(probe.Everything(), text =>
            text.Contains("Hostile", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task ACancelledCallIsCountedWithoutAWarning()
    {
        using var probe = new Probe();
        using var cts = new CancellationTokenSource();
        var f = Fixture.Create(probe.Logger, async (_, _, _, token) =>
        {
            await cts.CancelAsync();
            token.ThrowIfCancellationRequested();
            return "x";
        });
        ToolDescriptor tool = f.Tool.Descriptor;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            f.Dispatcher.CallAsync(
                new(),
                tool.Id,
                tool.Version,
                tool.ContractHash,
                Json(new { name = "x" }),
                "operation-1",
                cts.Token
            )
        );

        Assert.Equal(
            ActivityStatusCode.Error,
            Assert.Single(probe.Spans).Status
        );
        Assert.Empty(probe.Logs);
        Assert.Equal(
            "cancelled",
            Assert
                .Single(probe.Measurements, x =>
                    x.Instrument == "tasselli.mcp.tool.calls"
                )
                .Tags["tasselli.mcp.call.outcome"]
        );
    }

    [Fact]
    public async Task ASearchHasItsOwnSpanAndNoQueryText()
    {
        using var probe = new Probe();
        var f = Fixture.Create(probe.Logger);
        ToolSearchResult page = await f.Dispatcher.SearchAsync(
            Principal(true),
            query: "maker",
            owner: "maker.app"
        );

        Assert.Single(page.Tools);
        Activity span = Assert.Single(probe.Spans);
        Assert.Equal("tasselli.mcp.catalog.search", span.OperationName);
        Assert.Equal(1, span.GetTagItem("tasselli.mcp.search.result_count"));
        Assert.Equal("other", span.GetTagItem("tasselli.mcp.caller.kind"));
        Assert.Equal(ActivityStatusCode.Unset, span.Status);
        Assert.DoesNotContain(probe.Everything(), text =>
            text.Contains("maker", StringComparison.Ordinal)
        );
        Assert.Empty(probe.Logs);
        Assert.Equal(
            "success",
            Assert
                .Single(probe.Measurements, x =>
                    x.Instrument == "tasselli.mcp.catalog.searches"
                )
                .Tags["tasselli.mcp.call.outcome"]
        );
    }

    [Theory]
    [InlineData("Mcp.InvalidSearch")]
    [InlineData("Mcp.CatalogChanged")]
    public async Task ASearchRefusalLeavesASpanALogAndACount(string code)
    {
        using var probe = new Probe();
        var f = Fixture.Create(probe.Logger);
        string secret = "secret-query-text";

        McpDispatchException error =
            await Assert.ThrowsAsync<McpDispatchException>(() =>
                code == "Mcp.InvalidSearch"
                    ? f.Dispatcher.SearchAsync(
                        new(),
                        query: new string('q', 201) + secret
                    )
                    : f.Dispatcher.SearchAsync(
                        new(),
                        query: secret,
                        catalogRevision: "stale"
                    )
            );

        Assert.Equal(code, error.Code);
        Activity span = Assert.Single(probe.Spans);
        Assert.Equal("tasselli.mcp.catalog.search", span.OperationName);
        Assert.Equal(code, span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Null(span.StatusDescription);
        (LogLevel level, string message) = Assert.Single(probe.Logs);
        Assert.Equal(LogLevel.Warning, level);
        Assert.Contains(code, message);
        Measurement refusal = Assert.Single(probe.Measurements, x =>
            x.Instrument == "tasselli.mcp.refusals"
        );
        Assert.Equal("search", refusal.Tags["tasselli.mcp.operation"]);
        Assert.Equal(code, refusal.Tags["tasselli.mcp.refusal.reason"]);
        Assert.DoesNotContain(probe.Everything(), text =>
            text.Contains(secret, StringComparison.Ordinal)
        );
    }

    [Theory]
    [InlineData(null, 401, "unauthenticated", "anonymous", true)]
    [InlineData("forbid", 403, "forbidden", "session", true)]
    [InlineData("session", 200, "allowed", "session", false)]
    [InlineData("credential", 200, "allowed", "credential", false)]
    [InlineData("other", 200, "allowed", "other", false)]
    public async Task TheTransportSpanRecordsTheDecision(
        string? principal,
        int status,
        string outcome,
        string kind,
        bool refused
    )
    {
        using var probe = new Probe();
        await using TransportHost host = await TransportHost.StartAsync(
            logs: probe.Provider
        );

        using HttpResponseMessage response = await host.PostAsync(
            principal,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}"
        );

        if (status == 200)
        {
            // The SDK answers; what it answers is not the adapter's concern.
            Assert.NotEqual(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.NotEqual(HttpStatusCode.Forbidden, response.StatusCode);
            Assert.NotEqual(
                HttpStatusCode.RequestEntityTooLarge,
                response.StatusCode
            );
        }
        else
        {
            Assert.Equal(status, (int)response.StatusCode);
        }
        await probe.WaitForAsync("tasselli.mcp.transport");
        Activity span = Assert.Single(probe.Spans, x =>
            x.OperationName == "tasselli.mcp.transport"
        );
        Assert.Equal(
            outcome,
            span.GetTagItem("tasselli.mcp.transport.outcome")
        );
        Assert.Equal(kind, span.GetTagItem("tasselli.mcp.caller.kind"));
        Assert.Equal(
            refused ? ActivityStatusCode.Error : ActivityStatusCode.Unset,
            span.Status
        );
        Assert.Equal(
            refused ? outcome : null,
            (string?)span.GetTagItem("error.type")
        );
        Assert.Null(span.StatusDescription);
        Measurement request = Assert.Single(probe.Measurements, x =>
            x.Instrument == "tasselli.mcp.transport.requests"
        );
        Assert.Equal(outcome, request.Tags["tasselli.mcp.transport.outcome"]);
        Assert.Equal(
            refused ? 1 : 0,
            probe.Measurements.Count(x =>
                x.Instrument == "tasselli.mcp.refusals"
            )
        );
        if (refused)
        {
            Measurement refusal = Assert.Single(probe.Measurements, x =>
                x.Instrument == "tasselli.mcp.refusals"
            );
            Assert.Equal("transport", refusal.Tags["tasselli.mcp.operation"]);
            Assert.Equal(outcome, refusal.Tags["tasselli.mcp.refusal.reason"]);
            AssertRefusalLogged(probe, outcome);
        }
        else
        {
            Assert.Empty(probe.Logs);
        }
    }

    [Fact]
    public async Task AClientAbortIsCancelledNotFailed()
    {
        using var probe = new Probe();
        await using TransportHost host = await TransportHost.StartAsync(
            logs: probe.Provider,
            before: services =>
                services.AddSingleton<IAuthorizationMiddlewareResultHandler>(
                    new AbortingHandler()
                )
        );

        try
        {
            using HttpResponseMessage response = await host.PostAsync(
                "session",
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}"
            );
        }
        catch (Exception ex)
            when (ex
                    is HttpRequestException
                        or IOException
                        or OperationCanceledException
            )
        {
            // The test server reports the abort to the client.
        }

        await probe.WaitForAsync("tasselli.mcp.transport");
        Activity span = Assert.Single(probe.Spans, x =>
            x.OperationName == "tasselli.mcp.transport"
        );
        Assert.Equal(
            "cancelled",
            span.GetTagItem("tasselli.mcp.transport.outcome")
        );
        Assert.Equal(ActivityStatusCode.Unset, span.Status);
        Assert.Null(span.GetTagItem("error.type"));
        Assert.Equal(
            "cancelled",
            Assert
                .Single(probe.Measurements, x =>
                    x.Instrument == "tasselli.mcp.transport.requests"
                )
                .Tags["tasselli.mcp.transport.outcome"]
        );
        Assert.DoesNotContain(probe.Measurements, x =>
            x.Instrument == "tasselli.mcp.refusals"
        );
        Assert.Empty(probe.Logs);
    }

    [Theory]
    [InlineData(null, 401, "unauthenticated", "anonymous")]
    [InlineData("forbid", 403, "forbidden", "session")]
    public async Task AMiddlewareDenialOfTheMcpEndpointIsRecordedOnce(
        string? principal,
        int status,
        string outcome,
        string kind
    )
    {
        using var probe = new Probe();
        await using TransportHost host = await TransportHost.StartAsync(
            strict: true,
            logs: probe.Provider
        );

        using HttpResponseMessage response = await host.PostAsync(
            principal,
            "{}"
        );

        Assert.Equal(status, (int)response.StatusCode);
        AssertRecordedOnce(probe, outcome, kind);
        AssertRefusalLogged(probe, outcome);
    }

    [Fact]
    public async Task ADenialOfAnotherEndpointIsNotRecorded()
    {
        using var probe = new Probe();
        await using TransportHost host = await TransportHost.StartAsync(
            strict: true
        );

        using HttpResponseMessage response = await host.PostAsync(
            null,
            "{}",
            "/other"
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(probe.Spans);
        Assert.Empty(probe.Measurements);
    }

    [Fact]
    public async Task AHostHandlerRegisteredBeforeStillAnswersAndTheDenialIsRecorded()
    {
        using var probe = new Probe();
        var custom = new TeapotHandler();
        await using TransportHost host = await TransportHost.StartAsync(
            strict: true,
            before: services =>
                services.AddSingleton<IAuthorizationMiddlewareResultHandler>(
                    custom
                )
        );

        using HttpResponseMessage response = await host.PostAsync(
            "forbid",
            "{}"
        );

        Assert.Equal((HttpStatusCode)418, response.StatusCode);
        Assert.Equal(1, custom.Calls);
        AssertRecordedOnce(probe, "forbidden", "session");
    }

    [Fact]
    public async Task AHostHandlerRegisteredAfterStillAnswersAndTheDenialIsRecorded()
    {
        using var probe = new Probe();
        var custom = new TeapotHandler();
        await using TransportHost host = await TransportHost.StartAsync(
            strict: true,
            after: services =>
                services.AddSingleton<IAuthorizationMiddlewareResultHandler>(
                    custom
                )
        );

        using HttpResponseMessage response = await host.PostAsync(
            "forbid",
            "{}"
        );

        Assert.Equal((HttpStatusCode)418, response.StatusCode);
        Assert.Equal(1, custom.Calls);
        AssertRecordedOnce(probe, "forbidden", "session");
    }

    [Fact]
    public async Task AHostPolicyEvaluatorRegisteredAfterKeepsItsAnswerButIsNotRecorded()
    {
        using var probe = new Probe();
        await using TransportHost host = await TransportHost.StartAsync(
            strict: true,
            logs: probe.Provider,
            after: services =>
                services.AddSingleton<IPolicyEvaluator, DenyingEvaluator>()
        );
        (LogLevel level, string warning) = Assert.Single(probe.Logs);
        Assert.Equal(LogLevel.Warning, level);
        Assert.Contains("AddTasselliMcpHttp", warning);

        using HttpResponseMessage response = await host.PostAsync(
            "session",
            "{}"
        );

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(probe.Spans);
        Assert.Empty(probe.Measurements);
    }

    // The test server has no request body size feature, so a chunked body
    // is stopped by the buffer that reads params._meta.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnOversizedBodyIsARefusedTransportRequest(bool chunked)
    {
        using var probe = new Probe();
        await using TransportHost host = await TransportHost.StartAsync(
            logs: probe.Provider
        );

        using HttpResponseMessage response = await host.PostAsync(
            "session",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\","
                + "\"params\":{\"_meta\":{\"x\":\""
                + new string('a', 300000)
                + "\"}}}",
            chunked: chunked
        );

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        await probe.WaitForAsync("tasselli.mcp.transport");
        Activity span = Assert.Single(probe.Spans, x =>
            x.OperationName == "tasselli.mcp.transport"
        );
        Assert.Equal(
            "body_too_large",
            span.GetTagItem("tasselli.mcp.transport.outcome")
        );
        Assert.Equal("body_too_large", span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Equal(
            "body_too_large",
            Assert
                .Single(probe.Measurements, x =>
                    x.Instrument == "tasselli.mcp.refusals"
                )
                .Tags["tasselli.mcp.refusal.reason"]
        );
        AssertRefusalLogged(probe, "body_too_large");
    }

    private static void AssertRefusalLogged(Probe probe, string outcome)
    {
        (LogLevel level, string message) = Assert.Single(probe.Logs);
        Assert.Equal(LogLevel.Warning, level);
        Assert.Equal("MCP transport request refused with " + outcome, message);
    }

    private static void AssertRecordedOnce(
        Probe probe,
        string outcome,
        string kind
    )
    {
        Activity span = Assert.Single(probe.Spans);
        Assert.Equal("tasselli.mcp.transport", span.OperationName);
        Assert.Equal(
            outcome,
            span.GetTagItem("tasselli.mcp.transport.outcome")
        );
        Assert.Equal(kind, span.GetTagItem("tasselli.mcp.caller.kind"));
        Assert.Equal(outcome, span.GetTagItem("error.type"));
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Null(span.StatusDescription);
        Assert.Equal(
            outcome,
            Assert
                .Single(probe.Measurements, x =>
                    x.Instrument == "tasselli.mcp.transport.requests"
                )
                .Tags["tasselli.mcp.transport.outcome"]
        );
        Measurement refusal = Assert.Single(probe.Measurements, x =>
            x.Instrument == "tasselli.mcp.refusals"
        );
        Assert.Equal("transport", refusal.Tags["tasselli.mcp.operation"]);
        Assert.Equal(outcome, refusal.Tags["tasselli.mcp.refusal.reason"]);
    }

    private static ClaimsPrincipal Principal(
        bool authenticated,
        params string[] claims
    ) =>
        new(
            new ClaimsIdentity(
                claims.Select(x => new Claim(x, "id")),
                authenticated ? "test" : null
            )
        );

    private static JsonElement Json<T>(T value) =>
        JsonSerializer.SerializeToElement(value);

    public sealed record Input(string Name);

    private sealed class Fixture
    {
        public required McpDispatcher Dispatcher { get; init; }
        public required IMcpTool Tool { get; init; }
        public required Authority Policy { get; init; }

        public static Fixture Create(
            ILogger<McpDispatcher> logger,
            Func<
                McpCaller,
                Input,
                IServiceProvider,
                CancellationToken,
                Task<string>
            >? invoke = null
        )
        {
            // A write, so the operation key rule is reachable.
            var tool = new TypedMcpTool<Input, string>(
                "maker.app.operation-1",
                "maker.app",
                "1.0.0",
                "operation",
                false,
                true,
                ["write"],
                invoke ?? ((_, input, _, _) => Task.FromResult(input.Name))
            );
            var policy = new Authority();
            return new()
            {
                Tool = new McpToolCatalog([tool]).Tools[0],
                Policy = policy,
                Dispatcher = new(
                    new([tool]),
                    policy,
                    policy,
                    new ServiceCollection().BuildServiceProvider(),
                    logger
                ),
            };
        }
    }

    private sealed class Authority : IMcpCallerBinder, IMcpToolAuthorization
    {
        public bool Deny { get; set; }

        public Task<McpCaller> BindAsync(
            ClaimsPrincipal principal,
            CancellationToken cancellationToken
        ) => Task.FromResult(new McpCaller(principal, "tenant/never-exported"));

        public Task<bool> AllowsAsync(
            McpCaller caller,
            ToolDescriptor tool,
            CancellationToken cancellationToken
        ) => Task.FromResult(!Deny);
    }

    public sealed record Measurement(
        string Instrument,
        double Value,
        Dictionary<string, object?> Tags
    );

    // Listens process wide to the Tasselli.Mcp source and meter.
    private sealed class Probe : IDisposable
    {
        private readonly ActivityListener _spans;
        private readonly MeterListener _meters = new();
        private readonly ConcurrentQueue<Activity> _stopped = new();
        private readonly ConcurrentQueue<Measurement> _measured = new();
        private readonly ConcurrentDictionary<string, string?> _units = new();
        private readonly ConcurrentQueue<(
            LogLevel Level,
            string Message
        )> _logs = new();

        public ILogger<McpDispatcher> Logger { get; }

        // The transport logs of a test host.
        public ILoggerProvider Provider { get; }
        public List<Activity> Spans => [.. _stopped];
        public List<Measurement> Measurements => [.. _measured];
        public List<(LogLevel Level, string Message)> Logs => [.. _logs];

        public Probe()
        {
            Logger = new CaptureLogger(_logs);
            Provider = new TransportLogs(_logs);
            _spans = new ActivityListener
            {
                ShouldListenTo = source => source.Name == "Tasselli.Mcp",
                Sample = (ref _) => ActivitySamplingResult.AllDataAndRecorded,
                ActivityStopped = _stopped.Enqueue,
            };
            ActivitySource.AddActivityListener(_spans);
            _meters.InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Meter.Name == "Tasselli.Mcp")
                {
                    _units[instrument.Name] = instrument.Unit;
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _meters.SetMeasurementEventCallback<long>(Record);
            _meters.SetMeasurementEventCallback<double>(Record);
            _meters.Start();
        }

        public string? Unit(string instrument) => _units[instrument];

        // The span of a request ends just after the client has its answer.
        public async Task WaitForAsync(string operation)
        {
            for (int i = 0; i < 100; i++)
            {
                if (Spans.Any(x => x.OperationName == operation))
                {
                    return;
                }
                await Task.Delay(50);
            }
        }

        // Every string a backend or a log reader would see.
        public IEnumerable<string> Everything() =>
            Spans
                .SelectMany(span =>
                    span.TagObjects.SelectMany(x =>
                            new[] { x.Key, x.Value?.ToString() }
                        )
                        .Append(span.OperationName)
                        .Append(span.StatusDescription)
                )
                .Concat(
                    Measurements.SelectMany(m =>
                        m.Tags.SelectMany(x =>
                                new[] { x.Key, x.Value?.ToString() }
                            )
                            .Append(m.Instrument)
                    )
                )
                .Concat(Logs.Select(x => x.Message))
                .OfType<string>();

        public void Dispose()
        {
            _spans.Dispose();
            _meters.Dispose();
        }

        private void Record<T>(
            Instrument instrument,
            T value,
            ReadOnlySpan<KeyValuePair<string, object?>> tags,
            object? state
        )
            where T : struct =>
            _measured.Enqueue(
                new(
                    instrument.Name,
                    Convert.ToDouble(
                        value,
                        System.Globalization.CultureInfo.InvariantCulture
                    ),
                    tags.ToArray().ToDictionary(x => x.Key, x => x.Value)
                )
            );
    }

    private sealed class CaptureLogger(
        ConcurrentQueue<(LogLevel Level, string Message)> logs
    ) : ILogger<McpDispatcher>
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => logs.Enqueue((logLevel, formatter(state, exception)));
    }

    private sealed class TransportLogs(
        ConcurrentQueue<(LogLevel Level, string Message)> logs
    ) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) =>
            categoryName == typeof(McpHttpRegistration).FullName
                ? new CaptureLogger(logs)
                : Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;

        public void Dispose() { }
    }

    // A real MapTasselliMcp endpoint over the test server. UseAuthorization
    // answers a denial itself before the adapter runs, as in a real host; the
    // policy here lets the middleware pass so the adapter's own decision shows. The scheme reads
    // the principal from a header, so the policy outcome is chosen per call.
    private sealed class TransportHost : IAsyncDisposable
    {
        private readonly IHost _host;
        private readonly HttpClient _client;

        private TransportHost(IHost host)
        {
            _host = host;
            _client = host.GetTestClient();
        }

        public static async Task<TransportHost> StartAsync(
            bool strict = false,
            Action<IServiceCollection>? before = null,
            Action<IServiceCollection>? after = null,
            ILoggerProvider? logs = null
        )
        {
            IHost host = await new HostBuilder()
                .ConfigureWebHost(web =>
                    web.UseTestServer()
                        .ConfigureServices(services =>
                        {
                            services.AddRouting();
                            if (logs is not null)
                            {
                                services.AddSingleton(logs);
                            }
                            services
                                .AddAuthentication("header")
                                .AddScheme<
                                    AuthenticationSchemeOptions,
                                    HeaderHandler
                                >("header", null);
                            services
                                .AddAuthorizationBuilder()
                                .AddPolicy("mcp", policy =>
                                {
                                    policy.AddAuthenticationSchemes("header");
                                    if (strict)
                                    {
                                        // The middleware itself denies.
                                        policy.RequireClaim("allowed");
                                        return;
                                    }
                                    // The middleware evaluates first and
                                    // passes; the adapter evaluates a second
                                    // time and decides.
                                    policy.RequireAssertion(context =>
                                        context.Resource is HttpContext http
                                        && (
                                            http.Items.TryAdd("seen", true)
                                            || context.User.HasClaim(x =>
                                                x.Type == "allowed"
                                            )
                                        )
                                    );
                                });
                            before?.Invoke(services);
                            var authority = new Authority();
                            services.AddSingleton<IMcpCallerBinder>(authority);
                            services.AddSingleton<IMcpToolAuthorization>(
                                authority
                            );
                            services.AddTasselliMcpHttp(
                                new([
                                    new TypedMcpTool<Input, string>(
                                        "maker.app.read",
                                        "maker.app",
                                        "1.0.0",
                                        "Read",
                                        true,
                                        false,
                                        ["read"],
                                        (_, input, _, _) =>
                                            Task.FromResult(input.Name)
                                    ),
                                ])
                            );
                            after?.Invoke(services);
                        })
                        .Configure(app =>
                        {
                            app.UseRouting();
                            app.UseAuthentication();
                            app.UseAuthorization();
                            app.UseEndpoints(endpoints =>
                            {
                                endpoints.MapTasselliMcp("/mcp", "mcp");
                                endpoints
                                    .MapPost("/other", () => Results.Ok())
                                    .RequireAuthorization("mcp");
                            });
                        })
                )
                .StartAsync();
            return new(host);
        }

        public async Task<HttpResponseMessage> PostAsync(
            string? principal,
            string body,
            string path = "/mcp",
            bool chunked = false
        )
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path)
            {
                Content = chunked
                    ? new ChunkedContent(body)
                    : new StringContent(
                        body,
                        Encoding.UTF8,
                        "application/json"
                    ),
            };
            request.Headers.Accept.ParseAdd("application/json");
            request.Headers.Accept.ParseAdd("text/event-stream");
            if (principal is not null)
            {
                request.Headers.Add("X-Principal", principal);
            }
            return await _client.SendAsync(request);
        }

        public async ValueTask DisposeAsync()
        {
            _client.Dispose();
            await _host.StopAsync();
            _host.Dispose();
        }
    }

    // No length, so the body arrives without a Content-Length.
    private sealed class ChunkedContent : HttpContent
    {
        private readonly byte[] body;

        public ChunkedContent(string body)
        {
            this.body = Encoding.UTF8.GetBytes(body);
            Headers.ContentType = new("application/json");
        }

        protected override Task SerializeToStreamAsync(
            Stream stream,
            TransportContext? context
        ) => stream.WriteAsync(body).AsTask();

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private sealed class DenyingEvaluator : IPolicyEvaluator
    {
        public Task<AuthenticateResult> AuthenticateAsync(
            AuthorizationPolicy policy,
            HttpContext context
        ) => Task.FromResult(AuthenticateResult.NoResult());

        public Task<PolicyAuthorizationResult> AuthorizeAsync(
            AuthorizationPolicy policy,
            AuthenticateResult authenticationResult,
            HttpContext context,
            object? resource
        ) => Task.FromResult(PolicyAuthorizationResult.Forbid());
    }

    private sealed class TeapotHandler : IAuthorizationMiddlewareResultHandler
    {
        public int Calls { get; private set; }

        public Task HandleAsync(
            RequestDelegate next,
            HttpContext context,
            AuthorizationPolicy policy,
            PolicyAuthorizationResult authorizeResult
        )
        {
            Calls++;
            if (authorizeResult.Succeeded)
            {
                return next(context);
            }
            context.Response.StatusCode = 418;
            return Task.CompletedTask;
        }
    }

    // Lets the middleware pass, then aborts the request inside the endpoint
    // wrapper, as a client that goes away while the SDK works.
    private sealed class AbortingHandler : IAuthorizationMiddlewareResultHandler
    {
        public Task HandleAsync(
            RequestDelegate next,
            HttpContext context,
            AuthorizationPolicy policy,
            PolicyAuthorizationResult authorizeResult
        )
        {
            if (!context.Items.ContainsKey("Tasselli.Mcp.TransportWrapper"))
            {
                return next(context);
            }
            context.Abort();
            throw new OperationCanceledException(context.RequestAborted);
        }
    }

    private sealed class HeaderHandler(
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
            if (
                !Request.Headers.TryGetValue(
                    "X-Principal",
                    out Microsoft.Extensions.Primitives.StringValues value
                )
            )
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }
            var claims = new List<Claim>();
            switch ((string?)value)
            {
                case "session":
                    claims.Add(new(McpCallerKind.SessionIdClaim, "s"));
                    claims.Add(new("allowed", "1"));
                    break;
                case "credential":
                    claims.Add(new(McpCallerKind.CredentialIdClaim, "c"));
                    claims.Add(new("allowed", "1"));
                    break;
                case "other":
                    claims.Add(new("allowed", "1"));
                    break;
                default:
                    // Authenticated, but without the claim the policy needs;
                    // it still carries a session id to show the kind.
                    claims.Add(new(McpCallerKind.SessionIdClaim, "s"));
                    break;
            }
            return Task.FromResult(
                AuthenticateResult.Success(
                    new AuthenticationTicket(
                        new ClaimsPrincipal(
                            new ClaimsIdentity(claims, "header")
                        ),
                        "header"
                    )
                )
            );
        }
    }
}
