using System.Collections.Immutable;
using System.Security.Claims;
using System.Text.Json;

namespace Fabricators.Mcp.Contracts;

public sealed record McpCaller(
    ClaimsPrincipal User,
    string ScopeKey,
    string? OperationKey = null
);

public sealed record ToolDescriptor(
    string Id,
    string Owner,
    string Version,
    string Summary,
    bool ReadOnly,
    bool Destructive,
    ImmutableArray<string> RequiredScopes,
    string ContractHash,
    JsonElement InputSchema,
    JsonElement OutputSchema
);

public sealed record ToolSearchResult(
    ImmutableArray<ToolDescriptor> Tools,
    string CatalogRevision,
    int? NextOffset
);

public interface IMcpTool
{
    ToolDescriptor Descriptor { get; }

    Task<JsonElement> InvokeAsync(
        McpCaller caller,
        JsonElement arguments,
        IServiceProvider services,
        CancellationToken cancellationToken
    );
}

public interface IMcpToolContribution
{
    IEnumerable<IMcpTool> GetTools();
}

public interface IMcpCallerBinder
{
    Task<McpCaller> BindAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken
    );
}

public interface IMcpToolAuthorization
{
    Task<bool> AllowsAsync(
        McpCaller caller,
        ToolDescriptor tool,
        CancellationToken cancellationToken
    );
}

public sealed class McpDispatchException(string code) : Exception(code)
{
    public string Code { get; } = code;
}
