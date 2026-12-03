using System.Globalization;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

/// <summary>A partition of a multi-database host, parsed from s{Index}.c-{CompanyKey}[.{RetentionClass}].</summary>
public sealed record AuditCompanyPartition(
    short Index,
    string CompanyKey,
    string? RetentionClass
);

/// <summary>
/// Partitions of hosts with a database per tenant:
/// s{Index}.c-{companyKey} or s{Index}.c-{companyKey}.{retentionClass}. The
/// index names the tenant database; companyKey is [a-z0-9_-]{1,64} with no
/// '.', retentionClass is [a-z][a-z0-9_-]{0,15}; no other segment is allowed.
/// The index has no sign and no leading zero, so one database has one prefix.
/// </summary>
public static class AuditPartitions
{
    public const int MaximumCompanyKeyLength = 64;
    public const int MaximumRetentionClassLength = 16;

    /// <summary>The company partition; throws Audit.InvalidPartition when a part breaks the grammar.</summary>
    public static string Company(
        short index,
        string companyKey,
        string? retentionClass = null
    )
    {
        string partition =
            "s"
            + index.ToString(CultureInfo.InvariantCulture)
            + ".c-"
            + companyKey
            + (retentionClass is null ? "" : "." + retentionClass);
        return
            index >= 0
            && IsCompanyKey(companyKey)
            && (retentionClass is null || IsRetentionClass(retentionClass))
            && AuditChains.IsValidPartition(partition)
            ? partition
            : throw new AuditException(AuditErrorCodes.InvalidPartition);
    }

    /// <summary>True when partition follows the company grammar exactly.</summary>
    public static bool TryParse(
        string? partition,
        out AuditCompanyPartition company
    )
    {
        company = null!;
        if (
            !AuditChains.IsValidPartition(partition)
            || !TryPrefix(partition, out short index, out int rest)
            || string.CompareOrdinal(partition, rest, "c-", 0, 2) != 0
        )
        {
            return false;
        }
        string[] segments = partition![(rest + 2)..].Split('.');
        if (
            segments.Length > 2
            || !IsCompanyKey(segments[0])
            || segments.Length == 2 && !IsRetentionClass(segments[1])
        )
        {
            return false;
        }
        company = new AuditCompanyPartition(
            index,
            segments[0],
            segments.Length == 2 ? segments[1] : null
        );
        return true;
    }

    /// <summary>
    /// True when partition starts with s, digits and a dot: it names a
    /// database, so it must parse with TryParse to be written anywhere.
    /// </summary>
    public static bool IsPrefixed(string? partition)
    {
        if (partition is not { Length: > 2 } || partition[0] != 's')
        {
            return false;
        }
        int digits = 1;
        while (
            digits < partition.Length && char.IsAsciiDigit(partition[digits])
        )
        {
            digits++;
        }
        return digits > 1
            && digits < partition.Length
            && partition[digits] == '.';
    }

    private static bool TryPrefix(
        string? partition,
        out short index,
        out int rest
    )
    {
        index = 0;
        rest = 0;
        if (!IsPrefixed(partition))
        {
            return false;
        }
        int dot = partition!.IndexOf('.', StringComparison.Ordinal);
        string digits = partition[1..dot];
        if (
            digits.Length > 1 && digits[0] == '0'
            || !short.TryParse(
                digits,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out index
            )
        )
        {
            return false;
        }
        rest = dot + 1;
        return true;
    }

    private static bool IsCompanyKey(string? value) =>
        value is { Length: >= 1 and <= MaximumCompanyKeyLength }
        && value.All(item =>
            item is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-'
        );

    private static bool IsRetentionClass(string? value) =>
        value is { Length: >= 1 and <= MaximumRetentionClassLength }
        && value[0] is >= 'a' and <= 'z'
        && value.All(item =>
            item is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-'
        );
}
