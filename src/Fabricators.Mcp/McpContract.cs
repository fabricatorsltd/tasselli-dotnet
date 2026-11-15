using System.Security.Cryptography;
using System.Text.Json;
using Fabricators.Mcp.Contracts;

namespace Fabricators.Mcp;

public static class McpContract
{
    public static string Hash(ToolDescriptor descriptor)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        return Convert.ToHexStringLower(
            SHA256.HashData(
                JsonSerializer.SerializeToUtf8Bytes(
                    new
                    {
                        descriptor.Id,
                        descriptor.Owner,
                        descriptor.Version,
                        descriptor.Summary,
                        descriptor.ReadOnly,
                        descriptor.Destructive,
                        descriptor.RequiredScopes,
                        descriptor.InputSchema,
                        descriptor.OutputSchema,
                    }
                )
            )
        );
    }

    internal static ToolDescriptor Snapshot(ToolDescriptor descriptor)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        Name(descriptor.Id);
        Name(descriptor.Owner);
        if (
            !descriptor.Id.StartsWith(
                descriptor.Owner + ".",
                StringComparison.Ordinal
            )
            || string.IsNullOrWhiteSpace(descriptor.Version)
            || descriptor.Version.Length > 80
            || descriptor.Version.Any(char.IsControl)
            || string.IsNullOrWhiteSpace(descriptor.Summary)
            || descriptor.Summary.Length > 500
            || descriptor.Summary.Any(char.IsControl)
            || descriptor.ReadOnly && descriptor.Destructive
            || descriptor.RequiredScopes.IsDefault
            || descriptor.RequiredScopes.Length > 20
            || descriptor.RequiredScopes.Any(x =>
                string.IsNullOrWhiteSpace(x)
                || x.Length > 160
                || x.Any(char.IsControl)
            )
            || descriptor.InputSchema.ValueKind != JsonValueKind.Object
            || descriptor.OutputSchema.ValueKind
                is not (
                    JsonValueKind.Object
                    or JsonValueKind.True
                    or JsonValueKind.False
                )
            || JsonSerializer.Serialize(descriptor.InputSchema).Length > 65536
            || JsonSerializer.Serialize(descriptor.OutputSchema).Length > 65536
            || descriptor.ContractHash != Hash(descriptor)
        )
        {
            throw new ArgumentException("Invalid or unbounded MCP contract.");
        }
        return descriptor with
        {
            InputSchema = descriptor.InputSchema.Clone(),
            OutputSchema = descriptor.OutputSchema.Clone(),
        };
    }

    private static void Name(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        if (
            value.Length > 128
            || value.Any(x =>
                !char.IsAsciiLetterOrDigit(x) && x is not ('.' or '_' or '-')
            )
        )
        {
            throw new ArgumentException("Invalid qualified MCP identity.");
        }
    }
}
