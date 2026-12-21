using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tasselli.Mcp.Contracts;

namespace Tasselli.Mcp;

public sealed class McpToolCatalog
{
    public ImmutableArray<IMcpTool> Tools { get; }
    public string Revision { get; }

    // What a search needs of each tool, in the order of Tools: descriptors
    // never change, so it is computed once.
    internal ImmutableArray<McpSearchEntry> SearchEntries { get; }

    public McpToolCatalog(IEnumerable<IMcpTool> tools)
    {
        ArgumentNullException.ThrowIfNull(tools);
        Tools =
        [
            .. tools
                .Select(x => (IMcpTool)new RegisteredTool(x))
                .OrderBy(x => x.Descriptor.Id, StringComparer.Ordinal),
        ];
        if (
            Tools.Length > 10000
            || Tools
                .Select(x => x.Descriptor.Id)
                .Distinct(StringComparer.Ordinal)
                .Count() != Tools.Length
        )
        {
            throw new ArgumentException("Duplicate or excessive MCP tools.");
        }
        SearchEntries =
        [
            .. Tools.Select(x => new McpSearchEntry(
                x.Descriptor,
                x.Descriptor.Id + " " + x.Descriptor.Summary,
                JsonSerializer.Serialize(x.Descriptor).Length
            )),
        ];
        Revision = Convert.ToHexStringLower(
            SHA256.HashData(
                Encoding.UTF8.GetBytes(
                    string.Join(
                        ':',
                        Tools.Select(x => x.Descriptor.ContractHash)
                    )
                )
            )
        );
    }

    private sealed class RegisteredTool : IMcpTool
    {
        private readonly IMcpTool _implementation;
        public ToolDescriptor Descriptor { get; }

        public RegisteredTool(IMcpTool implementation)
        {
            ArgumentNullException.ThrowIfNull(implementation);
            _implementation = implementation;
            Descriptor = McpContract.Snapshot(implementation.Descriptor);
        }

        public Task<JsonElement> InvokeAsync(
            McpCaller caller,
            JsonElement arguments,
            IServiceProvider services,
            CancellationToken cancellationToken
        ) =>
            _implementation.InvokeAsync(
                caller,
                arguments,
                services,
                cancellationToken
            );
    }
}

// SerializedLength is the length in characters of the descriptor's JSON.
internal sealed record McpSearchEntry(
    ToolDescriptor Descriptor,
    string Searchable,
    int SerializedLength
);
