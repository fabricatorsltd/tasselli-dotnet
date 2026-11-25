using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using Fabricators.Mcp.Contracts;

namespace Fabricators.Mcp;

public sealed class McpToolCatalog
{
    public ImmutableArray<IMcpTool> Tools { get; }
    public string Revision { get; }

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

        public Task<System.Text.Json.JsonElement> InvokeAsync(
            McpCaller caller,
            System.Text.Json.JsonElement arguments,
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
