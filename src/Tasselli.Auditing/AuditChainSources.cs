using System.Globalization;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

/// <summary>
/// Finds the chain source that holds a chain, for export and verification.
/// A host with a database per tenant resolves Records chains by the
/// s{Index}. prefix of their partition; an unprefixed legacy chain names no
/// database and is reached only through ForDatabaseAsync.
/// </summary>
public interface IAuditChainSources
{
    /// <summary>The source that holds the chain; null when no source or database holds it.</summary>
    ValueTask<IAuditChainSource?> ForChainAsync(
        string chainId,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// The source of an unprefixed legacy Records chain in the database with
    /// this index; null when the database is unknown. Throws
    /// Audit.InvalidPartition for an Access chain or a prefixed partition,
    /// which name their own source.
    /// </summary>
    ValueTask<IAuditChainSource?> ForDatabaseAsync(
        string chainId,
        short databaseIndex,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// The first registered source of each stream: a host with one database,
/// whose only database index is 0.
/// </summary>
public sealed class AuditChainSources(IEnumerable<IAuditChainSource> sources)
    : IAuditChainSources
{
    private readonly IAuditChainSource[] _sources = [.. sources];

    public ValueTask<IAuditChainSource?> ForChainAsync(
        string chainId,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult(
            AuditChains.TryParse(chainId, out AuditStream stream, out _)
                ? Stream(stream)
                : null
        );

    public ValueTask<IAuditChainSource?> ForDatabaseAsync(
        string chainId,
        short databaseIndex,
        CancellationToken cancellationToken
    )
    {
        RequireLegacy(chainId);
        return ValueTask.FromResult(
            databaseIndex == 0 ? Stream(AuditStream.Records) : null
        );
    }

    /// <summary>
    /// Throws Audit.InvalidPartition unless chainId is a Records chain whose
    /// partition names no database (no s{Index}. prefix).
    /// </summary>
    internal static void RequireLegacy(string? chainId)
    {
        if (
            !AuditChains.TryParse(
                chainId,
                out AuditStream stream,
                out string partition
            )
            || stream != AuditStream.Records
            || NamesDatabase(partition)
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidPartition);
        }
    }

    /// <summary>True when partition starts with s, digits and a dot.</summary>
    internal static bool NamesDatabase(string partition)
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

    /// <summary>
    /// The database index a prefixed partition names: no sign, no leading
    /// zero, within a short. False for an unprefixed or malformed prefix.
    /// </summary>
    internal static bool TryDatabaseIndex(string partition, out short index)
    {
        index = 0;
        if (!NamesDatabase(partition))
        {
            return false;
        }
        string digits = partition[
            1..partition.IndexOf('.', StringComparison.Ordinal)
        ];
        return !(digits.Length > 1 && digits[0] == '0')
            && short.TryParse(
                digits,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out index
            );
    }

    private IAuditChainSource? Stream(AuditStream stream) =>
        _sources.FirstOrDefault(item => item.Stream == stream);
}
