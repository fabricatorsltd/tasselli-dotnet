using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Tasselli.Mcp.Contracts;

namespace Tasselli.Mcp;

public sealed class McpDispatcher(
    McpToolCatalog catalog,
    IMcpCallerBinder binder,
    IMcpToolAuthorization authorization,
    IServiceProvider services,
    ILogger<McpDispatcher> logger
)
{
    private static readonly Action<ILogger, string, Exception?> ToolCompleted =
        LoggerMessage.Define<string>(
            LogLevel.Information,
            default,
            "MCP tool {ToolId} completed"
        );

    public async Task<ToolSearchResult> SearchAsync(
        ClaimsPrincipal user,
        string? query = null,
        string? owner = null,
        int offset = 0,
        int limit = 10,
        string? catalogRevision = null,
        CancellationToken cancellationToken = default
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        string kind = McpCallerKind.Of(user);
        using Activity? activity = McpTelemetry.Activities.StartActivity(
            "tasselli.mcp.catalog.search"
        );
        activity?.SetTag(McpTelemetry.CallerKindTag, kind);
        string outcome = McpTelemetry.Failed;
        string? errorType = null;
        try
        {
            if (
                query?.Length > 200
                || owner?.Length > 128
                || offset is < 0 or > 10000
                || limit is < 1 or > 20
            )
            {
                throw new McpDispatchException("Mcp.InvalidSearch");
            }
            McpCaller caller = await binder.BindAsync(user, cancellationToken);
            string[] terms = (query ?? "").Split(
                ' ',
                StringSplitOptions.RemoveEmptyEntries
                    | StringSplitOptions.TrimEntries
            );
            var visible = new List<McpSearchEntry>();
            foreach (McpSearchEntry entry in catalog.SearchEntries)
            {
                ToolDescriptor descriptor = entry.Descriptor;
                if (
                    (owner is null || descriptor.Owner == owner)
                    && Matches(entry.Searchable, terms)
                    && HoldsScopes(caller, descriptor)
                    && await authorization.AllowsAsync(
                        caller,
                        descriptor,
                        cancellationToken
                    )
                )
                {
                    visible.Add(entry);
                }
            }
            string revision = Convert.ToHexStringLower(
                SHA256.HashData(
                    Encoding.UTF8.GetBytes(
                        catalog.Revision
                            + "\0"
                            + caller.ScopeKey
                            + "\0"
                            + query
                            + "\0"
                            + owner
                            + "\0"
                            + string.Join(
                                ':',
                                visible.Select(x => x.Descriptor.ContractHash)
                            )
                    )
                )
            );
            if (
                (offset > 0 || catalogRevision is not null)
                && catalogRevision != revision
            )
            {
                throw new McpDispatchException("Mcp.CatalogChanged");
            }
            var page = new List<ToolDescriptor>();
            int position = offset,
                length = 0;
            for (; position < visible.Count && page.Count < limit; position++)
            {
                int itemLength = visible[position].SerializedLength;
                if (length + itemLength > 250000)
                {
                    break;
                }
                page.Add(visible[position].Descriptor);
                length += itemLength;
            }
            var result = new ToolSearchResult(
                [.. page],
                revision,
                position < visible.Count ? position : null
            );
            activity?.SetTag(McpTelemetry.ResultCountTag, page.Count);
            outcome = McpTelemetry.Success;
            return result;
        }
        catch (McpDispatchException ex) when (McpTelemetry.IsRefusal(ex.Code))
        {
            outcome = McpTelemetry.Refused;
            errorType = ex.Code;
            if (logger.IsEnabled(LogLevel.Warning))
            {
                logger.LogWarning(
                    "MCP catalog search refused with {Reason}",
                    ex.Code
                );
            }
            throw;
        }
        catch (OperationCanceledException ex)
            when (cancellationToken.IsCancellationRequested)
        {
            outcome = McpTelemetry.Cancelled;
            errorType = McpTelemetry.ErrorType(ex);
            throw;
        }
        catch (Exception ex)
        {
            errorType = McpTelemetry.ErrorType(ex);
            if (logger.IsEnabled(LogLevel.Warning))
            {
                logger.LogWarning(
                    "MCP catalog search failed with {ErrorType}",
                    errorType
                );
            }
            throw;
        }
        finally
        {
            if (outcome != McpTelemetry.Success)
            {
                activity?.SetStatus(ActivityStatusCode.Error);
                activity?.SetTag(McpTelemetry.ErrorTag, errorType);
            }
            McpTelemetry.RecordSearch(kind, outcome, errorType);
        }
    }

    public async Task<JsonElement> CallAsync(
        ClaimsPrincipal user,
        string toolId,
        string version,
        string contractHash,
        JsonElement arguments,
        string? operationKey = null,
        CancellationToken cancellationToken = default
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        // The tool name of a span, a metric and a log is the catalog id or
        // "unknown": toolId is chosen by the caller and has no bound.
        IMcpTool? tool = catalog.Tools.FirstOrDefault(x =>
            x.Descriptor.Id == toolId
        );
        string name = tool?.Descriptor.Id ?? McpTelemetry.UnknownTool;
        string kind = McpCallerKind.Of(user);
        long started = Stopwatch.GetTimestamp();
        using Activity? activity = McpTelemetry.Activities.StartActivity(
            "execute_tool " + name
        );
        activity?.SetTag(McpTelemetry.OperationTag, "execute_tool");
        activity?.SetTag(McpTelemetry.ToolTag, name);
        activity?.SetTag(McpTelemetry.CallerKindTag, kind);
        string outcome = McpTelemetry.Failed;
        string? errorType = null;
        try
        {
            if (
                toolId.Length > 128
                || version.Length > 80
                || contractHash.Length != 64
                || operationKey is not null
                    && (
                        operationKey.Length > 200
                        || operationKey.Any(char.IsControl)
                    )
                || arguments.ValueKind != JsonValueKind.Object
                || McpContract.RawTextLength(arguments) > 65536
            )
            {
                throw new McpDispatchException("Mcp.InvalidArguments");
            }
            McpCaller caller = await binder.BindAsync(user, cancellationToken);
            if (
                tool is null
                || !HoldsScopes(caller, tool.Descriptor)
                || !await authorization.AllowsAsync(
                    caller,
                    tool.Descriptor,
                    cancellationToken
                )
            )
            {
                throw new McpDispatchException("Mcp.ToolUnavailable");
            }
            if (
                version != tool.Descriptor.Version
                || contractHash != tool.Descriptor.ContractHash
            )
            {
                throw new McpDispatchException("Mcp.ContractChanged");
            }
            if (
                !tool.Descriptor.ReadOnly
                && (
                    string.IsNullOrWhiteSpace(operationKey)
                    || operationKey.Length > 200
                    || operationKey.Any(char.IsControl)
                )
            )
            {
                throw new McpDispatchException("Mcp.OperationKeyRequired");
            }
            JsonElement result = await tool.InvokeAsync(
                caller with
                {
                    OperationKey = operationKey,
                },
                arguments,
                services,
                cancellationToken
            );
            int length = McpContract.RawTextLength(result);
            if (McpTelemetry.ResultSize.Enabled)
            {
                McpTelemetry.ResultSize.Record(
                    JsonMarshal.GetRawUtf8Value(result).Length,
                    new KeyValuePair<string, object?>(
                        McpTelemetry.ToolTag,
                        name
                    ),
                    new KeyValuePair<string, object?>(
                        McpTelemetry.CallerKindTag,
                        kind
                    )
                );
            }
            if (length > 262144)
            {
                throw new McpDispatchException("Mcp.ResultTooLarge");
            }
            outcome = McpTelemetry.Success;
            if (logger.IsEnabled(LogLevel.Information))
            {
                ToolCompleted(logger, name, null);
            }
            return result;
        }
        catch (McpDispatchException ex) when (McpTelemetry.IsRefusal(ex.Code))
        {
            outcome = McpTelemetry.Refused;
            errorType = ex.Code;
            if (logger.IsEnabled(LogLevel.Warning))
            {
                logger.LogWarning(
                    "MCP tool {ToolId} refused with {Reason}",
                    name,
                    ex.Code
                );
            }
            throw;
        }
        catch (OperationCanceledException ex)
            when (cancellationToken.IsCancellationRequested)
        {
            outcome = McpTelemetry.Cancelled;
            errorType = McpTelemetry.ErrorType(ex);
            throw;
        }
        catch (Exception ex)
        {
            errorType = McpTelemetry.ErrorType(ex);
            if (logger.IsEnabled(LogLevel.Warning))
            {
                logger.LogWarning(
                    "MCP tool {ToolId} failed with {ErrorType}",
                    name,
                    errorType
                );
            }
            throw;
        }
        finally
        {
            if (outcome != McpTelemetry.Success)
            {
                activity?.SetStatus(ActivityStatusCode.Error);
                activity?.SetTag(McpTelemetry.ErrorTag, errorType);
            }
            McpTelemetry.RecordCall(
                name,
                kind,
                outcome,
                errorType,
                Stopwatch.GetElapsedTime(started).TotalSeconds
            );
        }
    }

    private static bool HoldsScopes(McpCaller caller, ToolDescriptor tool) =>
        caller.GrantedScopes is not { } granted
        || !granted.IsDefault
            && tool.RequiredScopes.All(scope =>
                granted.Contains(scope, StringComparer.Ordinal)
            );

    private static bool Matches(string searchable, string[] terms)
    {
        foreach (string term in terms)
        {
            if (!searchable.Contains(term, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        return true;
    }
}
