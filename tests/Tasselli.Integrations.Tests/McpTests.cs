using System.Security.Claims;
using System.Text.Json;
using Fabricators.Mcp;
using Fabricators.Mcp.Contracts;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModelContextProtocol.Protocol;

namespace Fabricators.Integrations.Tests;

public sealed class McpTests
{
    [Fact]
    public async Task DiscoveryIsBoundedFilteredAndChecksCurrentPermission()
    {
        var policy = new Authority();
        McpToolCatalog catalog = Catalog(1000);
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        McpDispatcher dispatcher = Dispatcher(catalog, policy, services);
        ToolSearchResult page = await dispatcher.SearchAsync(new(), limit: 3);
        Assert.Equal(3, page.Tools.Length);
        Assert.Equal(3, page.NextOffset);
        Assert.Equal(
            3,
            (
                await dispatcher.SearchAsync(
                    new(),
                    offset: 3,
                    limit: 3,
                    catalogRevision: page.CatalogRevision
                )
            )
                .Tools
                .Length
        );
        Assert.True(JsonSerializer.Serialize(page).Length < 20000);
        Assert.Single(
            (await dispatcher.SearchAsync(new(), query: "operation-317")).Tools
        );
        Assert.Empty((await dispatcher.SearchAsync(new(), query: "[.*")).Tools);
        policy.Deny = true;
        Assert.Empty((await dispatcher.SearchAsync(new())).Tools);
        await Assert.ThrowsAsync<McpDispatchException>(() =>
            dispatcher.SearchAsync(
                new(),
                offset: 3,
                catalogRevision: page.CatalogRevision
            )
        );
        await Assert.ThrowsAsync<McpDispatchException>(() =>
            dispatcher.SearchAsync(new(), offset: 3, catalogRevision: "stale")
        );
    }

    [Fact]
    public async Task HiddenDirectCallsAndRevocationCannotBypassAuthorization()
    {
        var policy = new Authority();
        McpToolCatalog catalog = Catalog(1);
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        McpDispatcher dispatcher = Dispatcher(catalog, policy, services);
        ToolDescriptor tool = (
            await dispatcher.SearchAsync(new())
        ).Tools.Single();
        policy.Deny = true;
        McpDispatchException denied =
            await Assert.ThrowsAsync<McpDispatchException>(() =>
                dispatcher.CallAsync(
                    new(),
                    tool.Id,
                    tool.Version,
                    tool.ContractHash,
                    JsonSerializer.SerializeToElement(new Input("x"))
                )
            );
        McpDispatchException unknown =
            await Assert.ThrowsAsync<McpDispatchException>(() =>
                dispatcher.CallAsync(
                    new(),
                    "System.IO.File.Delete",
                    "1",
                    new string('a', 64),
                    JsonSerializer.SerializeToElement(new Input("x"))
                )
            );
        Assert.Equal("Mcp.ToolUnavailable", denied.Code);
        Assert.Equal(denied.Code, unknown.Code);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"name\":null}")]
    [InlineData("{\"name\":42}")]
    [InlineData("{\"name\":\"x\",\"unknown\":1}")]
    [InlineData("{\"name\":\"a\",\"name\":\"b\"}")]
    [InlineData("{\"Name\":\"a\"}")]
    public async Task TypedArgumentsRejectAmbiguousMissingUnknownAndInvalidFields(
        string json
    )
    {
        using var document = JsonDocument.Parse(json);
        McpToolCatalog catalog = Catalog(1);
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        ToolDescriptor tool = catalog.Tools[0].Descriptor;
        McpDispatchException error =
            await Assert.ThrowsAsync<McpDispatchException>(() =>
                Dispatcher(catalog, new(), services)
                    .CallAsync(
                        new(),
                        tool.Id,
                        tool.Version,
                        tool.ContractHash,
                        document.RootElement
                    )
            );
        Assert.Equal("Mcp.InvalidArguments", error.Code);
    }

    [Fact]
    public async Task WritesForwardAnOperationKeyAndRejectStaleContracts()
    {
        string? received = null;
        var tool = new TypedMcpTool<Input, string>(
            "maker.app.write",
            "maker.app",
            "1.0.0",
            "Write through the owning transaction",
            false,
            true,
            ["write"],
            (caller, input, _, _) =>
            {
                received = caller.OperationKey;
                return Task.FromResult(input.Name);
            }
        );
        var catalog = new McpToolCatalog([tool]);
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        McpDispatcher dispatcher = Dispatcher(catalog, new(), services);
        JsonElement arguments = JsonSerializer.SerializeToElement(
            new { name = "x" }
        );
        Assert.Equal(
            "Mcp.OperationKeyRequired",
            (
                await Assert.ThrowsAsync<McpDispatchException>(() =>
                    dispatcher.CallAsync(
                        new(),
                        tool.Descriptor.Id,
                        "1.0.0",
                        tool.Descriptor.ContractHash,
                        arguments
                    )
                )
            ).Code
        );
        Assert.Equal(
            "Mcp.ContractChanged",
            (
                await Assert.ThrowsAsync<McpDispatchException>(() =>
                    dispatcher.CallAsync(
                        new(),
                        tool.Descriptor.Id,
                        "stale",
                        tool.Descriptor.ContractHash,
                        arguments,
                        "operation-1"
                    )
                )
            ).Code
        );
        await dispatcher.CallAsync(
            new(),
            tool.Descriptor.Id,
            "1.0.0",
            tool.Descriptor.ContractHash,
            arguments,
            "operation-1"
        );
        Assert.Equal("operation-1", received);
        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddFabricatorsMcp(
                catalog,
                readOnlyCatalog: true
            )
        );
    }

    [Fact]
    public async Task GatewayRedactsInternalExceptionsAndCatalogRejectsDuplicates()
    {
        var tool = new TypedMcpTool<Input, string>(
            "maker.app.broken",
            "maker.app",
            "1.0.0",
            "Failure fixture",
            true,
            false,
            [],
            (_, _, _, _) =>
                throw new InvalidOperationException("private-database-details")
        );
        Assert.Throws<ArgumentException>(() =>
            new McpToolCatalog([tool, tool])
        );
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        var gateway = new ProgressiveMcpTools(
            Dispatcher(new([tool]), new(), services)
        );
        CallToolResult result = await gateway.CallTool(
            tool.Descriptor.Id,
            "1.0.0",
            tool.Descriptor.ContractHash,
            JsonSerializer.SerializeToElement(new { name = "x" }),
            default
        );
        Assert.True(result.IsError);
        Assert.Equal(
            "Mcp.ExecutionFailed",
            Assert.IsType<TextContentBlock>(Assert.Single(result.Content)).Text
        );
    }

    [Fact]
    public async Task MetadataTamperingAndOversizedResultsAreRejected()
    {
        var tool = new TypedMcpTool<Input, string>(
            "maker.app.large",
            "maker.app",
            "1.0.0",
            "Bounded result",
            true,
            false,
            [],
            (_, _, _, _) => Task.FromResult(new string('a', 300000))
        );
        Assert.Throws<ArgumentException>(() =>
            new McpToolCatalog([new Tampered(tool)])
        );
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        McpDispatchException error =
            await Assert.ThrowsAsync<McpDispatchException>(() =>
                Dispatcher(new([tool]), new(), services)
                    .CallAsync(
                        new(),
                        tool.Descriptor.Id,
                        tool.Descriptor.Version,
                        tool.Descriptor.ContractHash,
                        JsonSerializer.SerializeToElement(new { name = "x" })
                    )
            );
        Assert.Equal("Mcp.ResultTooLarge", error.Code);
    }

    private static McpToolCatalog Catalog(int count) =>
        new(
            Enumerable
                .Range(0, count)
                .Select(i => new TypedMcpTool<Input, string>(
                    "maker.app.tool_" + i,
                    "maker.app",
                    "1.0.0",
                    "operation-" + i,
                    true,
                    false,
                    ["read"],
                    (_, input, _, _) => Task.FromResult(input.Name)
                ))
        );

    private static McpDispatcher Dispatcher(
        McpToolCatalog catalog,
        Authority policy,
        IServiceProvider services
    ) =>
        new(
            catalog,
            policy,
            policy,
            services,
            NullLogger<McpDispatcher>.Instance
        );

    public sealed record Input(string Name);

    private sealed class Tampered(IMcpTool tool) : IMcpTool
    {
        public ToolDescriptor Descriptor =>
            tool.Descriptor with
            {
                Summary = "Changed",
            };

        public Task<JsonElement> InvokeAsync(
            McpCaller caller,
            JsonElement arguments,
            IServiceProvider services,
            CancellationToken cancellationToken
        ) => tool.InvokeAsync(caller, arguments, services, cancellationToken);
    }

    private sealed class Authority : IMcpCallerBinder, IMcpToolAuthorization
    {
        public bool Deny { get; set; }

        public Task<McpCaller> BindAsync(
            ClaimsPrincipal principal,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new McpCaller(new ClaimsPrincipal(principal), "tenant/company")
            );

        public Task<bool> AllowsAsync(
            McpCaller caller,
            ToolDescriptor tool,
            CancellationToken cancellationToken
        ) => Task.FromResult(!Deny);
    }
}
