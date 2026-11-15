using System.Text.Json;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace Fabricators.Integrations.Tests;

public sealed class DeveloperMcpTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("2025-11-25")]
    public async Task StdioDeveloperServerHasTwoReadonlyToolsAndBoundedEmbeddedDocs(
        string? protocolVersion
    )
    {
        string root = FindRoot();
        string server = Path.Combine(
            root,
            "samples",
            "Fabricators.DeveloperMcp",
            "bin",
            "Release",
            "net10.0",
            "Fabricators.DeveloperMcp.dll"
        );
        using var timeout = new CancellationTokenSource(
            TimeSpan.FromSeconds(20)
        );
        var diagnostics =
            new System.Collections.Concurrent.ConcurrentQueue<string>();
        var transport = new StdioClientTransport(
            new()
            {
                Name = "foundation-developer-fixture",
                Command =
                    Environment.GetEnvironmentVariable("DOTNET_HOST_PATH")
                    ?? "dotnet",
                Arguments = [server],
                StandardErrorLines = diagnostics.Enqueue,
            }
        );
        await using McpClient client = await McpClient.CreateAsync(
            transport,
            new McpClientOptions
            {
                ProtocolVersion = protocolVersion,
                // Bound cold startup with the outer timeout.
                DiscoverProbeTimeout = Timeout.InfiniteTimeSpan,
            },
            cancellationToken: timeout.Token
        );
        IList<McpClientTool> tools = await client.ListToolsAsync(
            cancellationToken: timeout.Token
        );
        Assert.Equal(2, tools.Count);
        Assert.All(
            tools,
            tool => Assert.True(tool.ProtocolTool.Annotations!.ReadOnlyHint)
        );
        CallToolResult search = await client.CallToolAsync(
            "search_tools",
            new Dictionary<string, object?> { ["query"] = "documentation" },
            cancellationToken: timeout.Token
        );
        Assert.True(
            search.StructuredContent.HasValue,
            System.Text.Json.JsonSerializer.Serialize(search)
                + "\n"
                + string.Join("\n", diagnostics)
        );
        JsonElement tool = search
            .StructuredContent!.Value.GetProperty("tools")
            .EnumerateArray()
            .Single(x =>
                x.GetProperty("id")
                    .GetString()!
                    .EndsWith("docs.search", StringComparison.Ordinal)
            );
        CallToolResult result = await client.CallToolAsync(
            "call_tool",
            new Dictionary<string, object?>
            {
                ["toolId"] = tool.GetProperty("id").GetString(),
                ["version"] = tool.GetProperty("version").GetString(),
                ["contractHash"] = tool.GetProperty("contractHash").GetString(),
                ["arguments"] = new { query = "MCP", limit = 1 },
            },
            cancellationToken: timeout.Token
        );
        Assert.True(result.IsError is not true);
        Assert.True(result.StructuredContent!.Value.GetRawText().Length < 2000);
        Assert.DoesNotContain("call_tool", tool.GetProperty("id").GetString());
    }

    private static string FindRoot()
    {
        for (
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            directory is not null;
            directory = directory.Parent
        )
        {
            if (
                File.Exists(
                    Path.Combine(
                        directory.FullName,
                        "Fabricators.Foundation.slnx"
                    )
                )
            )
            {
                return directory.FullName;
            }
        }
        throw new InvalidOperationException("Foundation checkout required.");
    }
}
