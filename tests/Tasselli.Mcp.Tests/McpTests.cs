using System.Collections.Immutable;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModelContextProtocol.Protocol;
using Tasselli.Mcp;
using Tasselli.Mcp.Contracts;

namespace Tasselli.Integrations.Tests;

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

    [Theory]
    [InlineData(null, true)]
    [InlineData("", false)]
    [InlineData("invoices:read", false)]
    [InlineData("INVOICES:DELETE", false)]
    [InlineData("invoices:read invoices:delete", true)]
    public async Task GrantedScopesLimitTheToolsWhenTheBinderSetsThem(
        string? granted,
        bool available
    )
    {
        var policy = new Authority
        {
            Scopes = granted is null
                ? null
                :
                [
                    .. granted.Split(
                        ' ',
                        StringSplitOptions.RemoveEmptyEntries
                    ),
                ],
        };
        McpToolCatalog catalog = Catalog(1, "invoices:delete");
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        McpDispatcher dispatcher = Dispatcher(catalog, policy, services);
        ToolDescriptor tool = catalog.Tools[0].Descriptor;

        Assert.Equal(
            available ? 1 : 0,
            (await dispatcher.SearchAsync(new())).Tools.Length
        );
        Task<JsonElement> call = dispatcher.CallAsync(
            new(),
            tool.Id,
            tool.Version,
            tool.ContractHash,
            JsonSerializer.SerializeToElement(new { name = "x" })
        );
        if (available)
        {
            await call;
            return;
        }
        Assert.Equal(
            "Mcp.ToolUnavailable",
            (await Assert.ThrowsAsync<McpDispatchException>(() => call)).Code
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
            new ServiceCollection().AddTasselliMcp(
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

    // The limits count characters, not bytes: U+00E9 is two bytes in UTF-8.
    [Theory]
    [InlineData('a')]
    [InlineData('\u00e9')]
    [InlineData('\u6f22')]
    public async Task TheSizeLimitsCountCharactersOfTheRawText(char letter)
    {
        // Quotes and, for the arguments, {"name":""} around the letters.
        const int Result = 262144 - 2;
        const int Arguments = 65536 - 11;
        int length = Result;
        var typed = new TypedMcpTool<Input, JsonElement>(
            "maker.app.large",
            "maker.app",
            "1.0.0",
            "Bounded result",
            true,
            false,
            [],
            (_, _, _, _) => Task.FromResult(Raw(length))
        );
        var custom = new Forwarding(typed.Descriptor, () => Raw(length));
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();

        foreach (IMcpTool tool in new IMcpTool[] { typed, custom })
        {
            McpDispatcher dispatcher = Dispatcher(new([tool]), new(), services);
            // A typed tool writes other letters as escapes of six characters.
            if (letter == 'a' || tool == custom)
            {
                length = Result;
                JsonElement answer = await CallAsync(dispatcher, tool, "x");
                Assert.Equal(262144, answer.GetRawText().Length);
                length = Result + 1;
                Assert.Equal(
                    "Mcp.ResultTooLarge",
                    await CodeAsync(() => CallAsync(dispatcher, tool, "x"))
                );
            }

            length = 1;
            await CallAsync(dispatcher, tool, new(letter, Arguments));
            Assert.Equal(
                "Mcp.InvalidArguments",
                await CodeAsync(() =>
                    CallAsync(dispatcher, tool, new(letter, Arguments + 1))
                )
            );
        }
        // The same limit without the dispatcher in front.
        Assert.Equal(
            "Mcp.InvalidArguments",
            await CodeAsync(() =>
                typed.InvokeAsync(
                    new(new(), "tenant/company"),
                    Named(new(letter, Arguments + 1)),
                    services,
                    default
                )
            )
        );

        JsonElement Raw(int count) =>
            JsonElement.Parse("\"" + new string(letter, count) + "\"");

        static JsonElement Named(string name) =>
            JsonElement.Parse("{\"name\":\"" + name + "\"}");

        static Task<JsonElement> CallAsync(
            McpDispatcher dispatcher,
            IMcpTool tool,
            string name
        ) =>
            dispatcher.CallAsync(
                new(),
                tool.Descriptor.Id,
                tool.Descriptor.Version,
                tool.Descriptor.ContractHash,
                Named(name)
            );

        static async Task<string> CodeAsync(Func<Task> action) =>
            (await Assert.ThrowsAsync<McpDispatchException>(action)).Code;
    }

    // A search asks for each tool on every call, whatever the catalog keeps.
    [Fact]
    public async Task ASearchAuthorizesEachMatchOnEveryCall()
    {
        var policy = new Authority();
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        McpDispatcher dispatcher = Dispatcher(Catalog(20), policy, services);
        foreach (int calls in new[] { 11, 22 })
        {
            // tool_1 and tool_10 to tool_19.
            Assert.Equal(
                11,
                (
                    await dispatcher.SearchAsync(
                        new(),
                        query: "TOOL_1 operation",
                        limit: 20
                    )
                )
                    .Tools
                    .Length
            );
            Assert.Equal(calls, policy.Asked);
        }
        await dispatcher.SearchAsync(new(), owner: "other");
        Assert.Equal(22, policy.Asked);
    }

    // A page ends before its descriptors pass 250,000 characters, counted as
    // they are serialized.
    [Fact]
    public async Task ASearchPageEndsAtTheSizeLimit()
    {
        IMcpTool[] tools =
        [
            .. Enumerable
                .Range(0, 8)
                .Select(i => new Forwarding(Large("maker.app.tool_" + i), () =>
                    default
                )),
        ];
        using ServiceProvider services =
            new ServiceCollection().BuildServiceProvider();
        var catalog = new McpToolCatalog(tools);
        ToolSearchResult page = await Dispatcher(catalog, new(), services)
            .SearchAsync(new());

        int[] lengths =
        [
            .. catalog.Tools.Select(tool =>
                JsonSerializer.Serialize(tool.Descriptor).Length
            ),
        ];
        int expected = lengths
            .Select((_, i) => lengths.Take(i + 1).Sum())
            .Count(sum => sum <= 250000);
        Assert.InRange(expected, 1, 7);
        Assert.Equal(expected, page.Tools.Length);
        Assert.Equal(expected, page.NextOffset);

        // The escaped form counts: U+00E9 is six characters there.
        static ToolDescriptor Large(string id)
        {
            var descriptor = new ToolDescriptor(
                id,
                "maker.app",
                "1.0.0",
                "Large schema",
                true,
                false,
                [],
                "",
                JsonElement.Parse(
                    "{\"title\":\"" + new string('\u00e9', 10000) + "\"}"
                ),
                JsonElement.Parse("{}")
            );
            return descriptor with
            {
                ContractHash = McpContract.Hash(descriptor),
            };
        }
    }

    private static McpToolCatalog Catalog(int count, string scope = "read") =>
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
                    [scope],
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

    private sealed class Forwarding(
        ToolDescriptor descriptor,
        Func<JsonElement> answer
    ) : IMcpTool
    {
        public ToolDescriptor Descriptor => descriptor;

        public Task<JsonElement> InvokeAsync(
            McpCaller caller,
            JsonElement arguments,
            IServiceProvider services,
            CancellationToken cancellationToken
        ) => Task.FromResult(answer());
    }

    private sealed class Authority : IMcpCallerBinder, IMcpToolAuthorization
    {
        public bool Deny { get; set; }

        public ImmutableArray<string>? Scopes { get; init; }

        public int Asked { get; private set; }

        public Task<McpCaller> BindAsync(
            ClaimsPrincipal principal,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new McpCaller(new ClaimsPrincipal(principal), "tenant/company")
                {
                    GrantedScopes = Scopes,
                }
            );

        public Task<bool> AllowsAsync(
            McpCaller caller,
            ToolDescriptor tool,
            CancellationToken cancellationToken
        )
        {
            Asked++;
            return Task.FromResult(!Deny);
        }
    }
}
