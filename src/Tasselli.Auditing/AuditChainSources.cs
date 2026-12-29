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
/// whose only database index is 0; the registered sources use the index given
/// to AddTasselliSingleTenantDatabase. A Records chain whose company partition
/// names another index has no source here.
/// </summary>
public sealed class AuditChainSources(IEnumerable<IAuditChainSource> sources)
    : IAuditChainSources
{
    private readonly IAuditChainSource[] _sources = [.. sources];
    private readonly short _databaseIndex;

    internal AuditChainSources(
        IEnumerable<IAuditChainSource> sources,
        short databaseIndex
    )
        : this(sources)
    {
        _databaseIndex = databaseIndex;
    }

    public ValueTask<IAuditChainSource?> ForChainAsync(
        string chainId,
        CancellationToken cancellationToken
    )
    {
        if (
            !AuditChains.TryParse(
                chainId,
                out AuditStream stream,
                out string partition
            )
        )
        {
            return ValueTask.FromResult<IAuditChainSource?>(null);
        }
        // Reached only with no router or the built-in one without the opt-in:
        // a company partition of another index must not be read from the one
        // registered source.
        return ValueTask.FromResult(
            stream == AuditStream.Records
            && AuditPartitions.TryParse(
                partition,
                out AuditCompanyPartition company
            )
            && company.Index != _databaseIndex
                ? null
                : Stream(stream)
        );
    }

    public ValueTask<IAuditChainSource?> ForDatabaseAsync(
        string chainId,
        short databaseIndex,
        CancellationToken cancellationToken
    )
    {
        RequireLegacy(chainId);
        return ValueTask.FromResult(
            databaseIndex == _databaseIndex ? Stream(AuditStream.Records) : null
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
            || AuditPartitions.IsPrefixed(partition)
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidPartition);
        }
    }

    private IAuditChainSource? Stream(AuditStream stream) =>
        _sources.FirstOrDefault(item => item.Stream == stream);
}
