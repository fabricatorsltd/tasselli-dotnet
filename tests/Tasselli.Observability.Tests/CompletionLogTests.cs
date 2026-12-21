using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Mcp;
using Tasselli.Mcp.Contracts;
using Tasselli.Observability.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The lines written for each request and tool call: dashboards and filters
// match their event id, template and property names.
public sealed class CompletionLogTests
{
    [Fact]
    public async Task ARequestWritesItsMethodRouteAndStatus()
    {
        using var logs = new Entries();
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders().AddProvider(logs);
        await using WebApplication app = builder.Build();
        app.UseRouting();
        app.UseTasselliRequestDiagnosticsWithPolicy();
        app.MapGet("/probe/{id}", (string id) => "ok");
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage response = await client.GetAsync(
            new Uri("/probe/1", UriKind.Relative)
        );
        response.EnsureSuccessStatusCode();
        await app.StopAsync();

        Entry entry = Assert.Single(logs.Of("Tasselli.Http"));
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal((0, null), (entry.Event.Id, entry.Event.Name));
        Assert.Equal("HTTP GET /probe/{id} completed with 200", entry.Message);
        Assert.Equal(
            [
                new("Method", "GET"),
                new("Route", "/probe/{id}"),
                new("Status", 200),
                new(
                    "{OriginalFormat}",
                    "HTTP {Method} {Route} completed with {Status}"
                ),
            ],
            entry.State
        );
    }

    [Fact]
    public async Task AToolCallWritesItsCatalogId()
    {
        using var logs = new Entries();
        using var factory = new LoggerFactory([logs]);
        var tool = new TypedMcpTool<Dictionary<string, string>, string>(
            "maker.app.read",
            "maker.app",
            "1.0.0",
            "Read",
            true,
            false,
            [],
            (_, _, _, _) => Task.FromResult("ok")
        );
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        var caller = new AnyCaller();
        await new McpDispatcher(
            new([tool]),
            caller,
            caller,
            services,
            factory.CreateLogger<McpDispatcher>()
        ).CallAsync(
            new(),
            "maker.app.read",
            "1.0.0",
            tool.Descriptor.ContractHash,
            JsonElement.Parse("{}")
        );

        Entry entry = Assert.Single(logs.Of("Tasselli.Mcp.McpDispatcher"));
        Assert.Equal(LogLevel.Information, entry.Level);
        Assert.Equal((0, null), (entry.Event.Id, entry.Event.Name));
        Assert.Equal("MCP tool maker.app.read completed", entry.Message);
        Assert.Equal(
            [
                new("ToolId", "maker.app.read"),
                new("{OriginalFormat}", "MCP tool {ToolId} completed"),
            ],
            entry.State
        );
    }

    private sealed record Entry(
        string Category,
        LogLevel Level,
        EventId Event,
        string Message,
        KeyValuePair<string, object?>[] State
    );

    private sealed class Entries : ILoggerProvider
    {
        private readonly List<Entry> _entries = [];

        public Entry[] Of(string category)
        {
            lock (_entries)
            {
                return [.. _entries.Where(x => x.Category == category)];
            }
        }

        public ILogger CreateLogger(string categoryName) =>
            new Writer(this, categoryName);

        public void Dispose() { }

        private sealed class Writer(Entries owner, string category) : ILogger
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
            )
            {
                lock (owner._entries)
                {
                    owner._entries.Add(
                        new(
                            category,
                            logLevel,
                            eventId,
                            formatter(state, exception),
                            [
                                .. state
                                    as IEnumerable<
                                        KeyValuePair<string, object?>
                                    >
                                    ?? [],
                            ]
                        )
                    );
                }
            }
        }
    }

    private sealed class AnyCaller : IMcpCallerBinder, IMcpToolAuthorization
    {
        public Task<McpCaller> BindAsync(
            ClaimsPrincipal principal,
            CancellationToken cancellationToken
        ) => Task.FromResult(new McpCaller(principal, "tenant"));

        public Task<bool> AllowsAsync(
            McpCaller caller,
            ToolDescriptor tool,
            CancellationToken cancellationToken
        ) => Task.FromResult(true);
    }
}
