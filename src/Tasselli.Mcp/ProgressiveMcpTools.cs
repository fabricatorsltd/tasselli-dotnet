using System.ComponentModel;
using System.Security.Claims;
using System.Text.Json;
using Fabricators.Mcp.Contracts;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace Fabricators.Mcp;

[McpServerToolType]
public sealed class ProgressiveMcpTools(McpDispatcher dispatcher)
{
    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    );

    [McpServerTool(
        Name = "search_tools",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false
    )]
    [Description(
        "Discover permitted capabilities and JSON schemas. Filter by "
            + "query or owner. Results are paged; use catalogRevision on later pages."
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
        SafeAsync(
            async () =>
                JsonSerializer.SerializeToElement(
                    await dispatcher.SearchAsync(
                        user ?? new ClaimsPrincipal(),
                        query,
                        owner,
                        offset,
                        limit,
                        catalogRevision,
                        cancellationToken
                    ),
                    Json
                ),
            cancellationToken
        );

    [McpServerTool(
        Name = "call_tool",
        ReadOnly = false,
        Destructive = true,
        Idempotent = false,
        OpenWorld = true
    )]
    [Description(
        "Call one discovered capability by exact toolId, version and "
            + "contractHash with its JSON arguments. Writes require operationKey. "
            + "Permissions are checked again; discovery does not grant access."
    )]
    public Task<CallToolResult> CallTool(
        string toolId,
        string version,
        string contractHash,
        JsonElement arguments,
        CancellationToken cancellationToken,
        string? operationKey = null,
        ClaimsPrincipal? user = null
    ) =>
        SafeAsync(
            async () =>
                JsonSerializer.SerializeToElement(
                    new
                    {
                        result = await dispatcher.CallAsync(
                            user ?? new ClaimsPrincipal(),
                            toolId,
                            version,
                            contractHash,
                            arguments,
                            operationKey,
                            cancellationToken
                        ),
                    },
                    Json
                ),
            cancellationToken
        );

    private static async Task<CallToolResult> SafeAsync(
        Func<Task<JsonElement>> action,
        CancellationToken token
    )
    {
        try
        {
            JsonElement result = await action();
            return new CallToolResult
            {
                StructuredContent = result,
                Content = [new TextContentBlock { Text = result.GetRawText() }],
            };
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            string code = ex is McpDispatchException known
                ? known.Code
                : "Mcp.ExecutionFailed";
            return new CallToolResult
            {
                IsError = true,
                Content = [new TextContentBlock { Text = code }],
            };
        }
    }
}

public static class McpRegistration
{
    public static IMcpServerBuilder AddFabricatorsMcp(
        this IServiceCollection services,
        McpToolCatalog catalog,
        bool readOnlyCatalog = false
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(catalog);
        services.AddSingleton(catalog);
        services.AddScoped<McpDispatcher>();
        // Binder and authorization are mandatory product registrations.
        if (readOnlyCatalog)
        {
            if (catalog.Tools.Any(x => !x.Descriptor.ReadOnly))
            {
                throw new ArgumentException(
                    "A readonly MCP cannot expose writes."
                );
            }
            services.AddScoped<ProgressiveMcpTools>();
            return services
                .AddMcpServer()
                .WithTools<ReadOnlyProgressiveMcpTools>();
        }
        return services.AddMcpServer().WithTools<ProgressiveMcpTools>();
    }
}
