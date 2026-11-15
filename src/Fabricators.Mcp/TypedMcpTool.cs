using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Schema;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Fabricators.Mcp.Contracts;

namespace Fabricators.Mcp;

public sealed class TypedMcpTool<TInput, TOutput> : IMcpTool
{
    private static readonly JsonSerializerOptions Json = CreateJson();
    private readonly Func<
        McpCaller,
        TInput,
        IServiceProvider,
        CancellationToken,
        Task<TOutput>
    > _handler;

    public ToolDescriptor Descriptor { get; }

    public TypedMcpTool(
        string id,
        string owner,
        string version,
        string summary,
        bool readOnly,
        bool destructive,
        IEnumerable<string> requiredScopes,
        Func<
            McpCaller,
            TInput,
            IServiceProvider,
            CancellationToken,
            Task<TOutput>
        > handler
    )
    {
        ArgumentNullException.ThrowIfNull(requiredScopes);
        ArgumentNullException.ThrowIfNull(handler);
        ValidateName(id);
        ValidateName(owner);
        if (
            !id.StartsWith(owner + ".", StringComparison.Ordinal)
            || string.IsNullOrWhiteSpace(version)
            || version.Length > 80
            || string.IsNullOrWhiteSpace(summary)
            || summary.Length > 500
            || summary.Any(char.IsControl)
            || readOnly && destructive
        )
        {
            throw new ArgumentException("Invalid MCP tool descriptor.");
        }
        ImmutableArray<string> scopes = [.. requiredScopes];
        if (
            scopes.Length > 20
            || scopes.Any(x =>
                string.IsNullOrWhiteSpace(x)
                || x.Length > 160
                || x.Any(char.IsControl)
            )
        )
        {
            throw new ArgumentException("Invalid MCP tool scopes.");
        }
        using var input = JsonDocument.Parse(
            Json.GetJsonSchemaAsNode(typeof(TInput)).ToJsonString()
        );
        using var output = JsonDocument.Parse(
            Json.GetJsonSchemaAsNode(typeof(TOutput)).ToJsonString()
        );
        var descriptor = new ToolDescriptor(
            id,
            owner,
            version,
            summary,
            readOnly,
            destructive,
            scopes,
            "",
            input.RootElement.Clone(),
            output.RootElement.Clone()
        );
        Descriptor = McpContract.Snapshot(
            descriptor with
            {
                ContractHash = McpContract.Hash(descriptor),
            }
        );
        _handler = handler;
    }

    public async Task<JsonElement> InvokeAsync(
        McpCaller caller,
        JsonElement arguments,
        IServiceProvider services,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(services);
        if (
            arguments.ValueKind != JsonValueKind.Object
            || arguments.GetRawText().Length > 65536
        )
        {
            throw new McpDispatchException("Mcp.InvalidArguments");
        }
        TInput request;
        try
        {
            request =
                arguments.Deserialize<TInput>(Json)
                ?? throw new JsonException();
        }
        catch (JsonException)
        {
            throw new McpDispatchException("Mcp.InvalidArguments");
        }
        TOutput result = await _handler(
            caller,
            request,
            services,
            cancellationToken
        );
        JsonElement serialized = JsonSerializer.SerializeToElement(
            result,
            Json
        );
        if (serialized.GetRawText().Length > 262144)
        {
            throw new McpDispatchException("Mcp.ResultTooLarge");
        }
        return serialized;
    }

    private static JsonSerializerOptions CreateJson()
    {
        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            PropertyNameCaseInsensitive = false,
            AllowDuplicateProperties = false,
            RespectNullableAnnotations = true,
            RespectRequiredConstructorParameters = true,
            MaxDepth = 32,
        };
        json.MakeReadOnly();
        return json;
    }

    private static void ValidateName(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        if (
            value.Length > 128
            || value.Any(x =>
                !char.IsAsciiLetterOrDigit(x) && x is not ('.' or '_' or '-')
            )
        )
        {
            throw new ArgumentException("Invalid MCP tool identity.");
        }
    }
}
