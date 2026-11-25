using System.ComponentModel;
using System.Security.Claims;
using System.Text.Json;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace Fabricators.Mcp;

[McpServerToolType]
public sealed class ReadOnlyProgressiveMcpTools(ProgressiveMcpTools tools)
{
    [McpServerTool(
        Name = "search_tools",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false
    )]
    [Description(
        "Discover readonly documentation capabilities and their JSON "
            + "schemas. Filter by query or owner; results are bounded and paged."
    )]
    public Task<CallToolResult> SearchTools(
        CancellationToken cancellationToken,
        string? query = null,
        string? owner = null,
        int offset = 0,
        int limit = 10,
        string? catalogRevision = null,
        ClaimsPrincipal? user = null
    ) =>
        tools.SearchTools(
            cancellationToken,
            query,
            owner,
            offset,
            limit,
            catalogRevision,
            user
        );

    [McpServerTool(
        Name = "call_tool",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false
    )]
    [Description(
        "Call a discovered readonly documentation capability by exact "
            + "toolId, version and contractHash with its JSON arguments."
    )]
    public Task<CallToolResult> CallTool(
        string toolId,
        string version,
        string contractHash,
        JsonElement arguments,
        CancellationToken cancellationToken,
        ClaimsPrincipal? user = null
    ) =>
        tools.CallTool(
            toolId,
            version,
            contractHash,
            arguments,
            cancellationToken,
            user: user
        );
}
