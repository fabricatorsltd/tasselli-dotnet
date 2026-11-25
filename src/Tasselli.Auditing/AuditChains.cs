using Fabricators.Application.Auditing;

namespace Fabricators.Auditing;

/// <summary>
/// Partition keys and chain ids. Keys are restricted to [a-z0-9._-], 1 to
/// 128 characters, so no provider collation (case or trailing-space
/// insensitive on SQL Server) changes how they compare.
/// </summary>
public static class AuditChains
{
    public const string DefaultPartition = "default";
    public const int MaximumPartitionLength = 128;

    /// <summary>"Records:" or "Access:" plus at most 128 characters.</summary>
    public const int MaximumChainIdLength = 160;

    public static bool IsValidPartition(string? partition) =>
        partition is { Length: >= 1 and <= MaximumPartitionLength }
        && partition.All(item =>
            item is >= 'a' and <= 'z' or >= '0' and <= '9' or '.' or '_' or '-'
        );

    public static string RequirePartition(string? partition) =>
        IsValidPartition(partition)
            ? partition!
            : throw new AuditException(AuditErrorCodes.InvalidPartition);

    public static string ChainId(AuditStream stream, string partition) =>
        Name(stream) + ":" + RequirePartition(partition);

    public static bool TryParse(
        string? chainId,
        out AuditStream stream,
        out string partition
    )
    {
        stream = default;
        partition = "";
        int colon = chainId?.IndexOf(':', StringComparison.Ordinal) ?? -1;
        if (colon < 0)
        {
            return false;
        }
        string name = chainId![..colon];
        string key = chainId[(colon + 1)..];
        AuditStream? parsed = name switch
        {
            "Records" => AuditStream.Records,
            "Access" => AuditStream.Access,
            _ => null,
        };
        if (parsed is null || !IsValidPartition(key))
        {
            return false;
        }
        stream = parsed.Value;
        partition = key;
        return true;
    }

    public static string Name(AuditStream stream) =>
        stream switch
        {
            AuditStream.Records => "Records",
            AuditStream.Access => "Access",
            _ => throw new ArgumentOutOfRangeException(nameof(stream)),
        };
}
