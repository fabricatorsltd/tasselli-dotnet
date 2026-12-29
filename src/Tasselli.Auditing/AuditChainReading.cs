using System.Buffers.Binary;
using System.Buffers.Text;
using System.Collections.Immutable;
using System.Text;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

/// <summary>
/// A page request over the audit chains of one stream in one database. Cursor
/// is the NextCursor of the previous page of the same stream and database.
/// </summary>
public sealed record AuditChainQuery(AuditStream Stream)
{
    public const int DefaultLimit = 50;
    public const int MaximumLimit = 100;

    private const int MaximumCursorLength = 1024;

    /// <summary>The database that holds the Records chains: with one database 0, or the index given to AddTasselliSingleTenantDatabase. The Access stream takes 0 only.</summary>
    public short DatabaseIndex { get; init; }

    /// <summary>1 to 100 chains; 50 by default.</summary>
    public int Limit { get; init; } = DefaultLimit;
    public string? Cursor { get; init; }

    public bool IsValid() =>
        Enum.IsDefined(Stream)
        && DatabaseIndex >= 0
        && (Stream != AuditStream.Access || DatabaseIndex == 0)
        && Limit is >= 1 and <= MaximumLimit
        && Cursor is null or { Length: > 0 and <= MaximumCursorLength };

    public override string ToString() => "[audit chain query]";
}

/// <summary>NextCursor is null on the last page.</summary>
public sealed record AuditChainPage(
    ImmutableArray<AuditChainView> Items,
    string? NextCursor
)
{
    public override string ToString() => "[audit chain page]";
}

/// <summary>How far one chain is sealed and covered by a checkpoint, as stored; no hash and no signature is checked.</summary>
/// <param name="ChainId">The stream and the partition, such as Records:default.</param>
/// <param name="SealedSequence">The last sealed sequence; 0 before the first seal, null without a head: no sealer has taken the chain yet, or its head was lost.</param>
/// <param name="Waiting">The entries that wait for their seal. In a closed chain this number never goes down.</param>
/// <param name="CheckpointSequence">The sequence of the last checkpoint; null without one.</param>
/// <param name="CheckpointAt">When the last checkpoint was signed; null without one.</param>
/// <param name="UncoveredSince">When the first entry after the last checkpoint was sealed; null when the checkpoint covers every seal.</param>
public sealed record AuditChainView(
    string ChainId,
    long? SealedSequence,
    long Waiting,
    long? CheckpointSequence,
    DateTimeOffset? CheckpointAt,
    DateTimeOffset? UncoveredSince
)
{
    /// <summary>The id of the key that signed the last checkpoint, as stored; null without one.</summary>
    public string? CheckpointKeyId { get; init; }

    public override string ToString() => "[audit chain view]";
}

/// <summary>The state of every chain of one stream in one database, over the chains that ListAsync lists; no hash and no signature is checked.</summary>
/// <param name="Waiting">The entries that wait for their seal, those of closed chains included.</param>
/// <param name="WaitingSince">When the oldest of them was recorded; null when nothing waits. An entry of a closed chain stays the oldest for ever.</param>
/// <param name="UncoveredSince">The earliest UncoveredSince of the chains; null when the checkpoints cover every seal.</param>
public sealed record AuditChainTotals(
    long Waiting,
    DateTimeOffset? WaitingSince,
    DateTimeOffset? UncoveredSince
)
{
    public override string ToString() => "[audit chain totals]";
}

/// <summary>
/// Lists the audit chains of a stream with their state, in the order of their
/// ids: every chain with a head or an entry that waits for its seal. The ids
/// name the partitions of every tenant and nothing here decides who may see
/// them: show the list behind a permission for operators.
/// </summary>
public interface IAuditChainReader
{
    /// <summary>
    /// Null when the database is unknown or holds no audit tables, or when no
    /// registered source lists the Access stream. Throws Audit.InvalidValue
    /// for an invalid query or a cursor of another stream or database.
    /// </summary>
    Task<AuditChainPage?> ListAsync(
        AuditChainQuery query,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// The totals of a stream in one database, without its pages. Null in the
    /// cases of ListAsync. Throws Audit.InvalidValue for an unknown stream, a
    /// negative index, or an index other than 0 with the Access stream.
    /// </summary>
    Task<AuditChainTotals?> TotalAsync(
        AuditStream stream,
        short databaseIndex,
        CancellationToken cancellationToken
    );
}

// One chain as its source reads it; the ticks are stored numbers.
internal sealed record AuditChainState(
    string ChainId,
    long? SealedSequence,
    long Waiting,
    long? CheckpointSequence,
    long? CheckpointUtcTicks,
    long? UncoveredUtcTicks,
    string? CheckpointKeyId
);

// The totals of a chain source; the ticks are stored numbers.
internal readonly record struct AuditChainSums(
    long Waiting,
    long? WaitingUtcTicks,
    long? UncoveredUtcTicks
);

// A chain source that lists its chains with their state, in the order of the
// database, by chain id after the given one; null when its database holds no
// audit tables.
internal interface IAuditChainListSource
{
    Task<IReadOnlyList<AuditChainState>?> ListChainsAsync(
        string? after,
        int limit,
        CancellationToken cancellationToken
    );

    // Null when its database holds no audit tables. The queue is read first:
    // an entry sealed in between is counted twice, never missed.
    Task<AuditChainSums?> SumChainsAsync(CancellationToken cancellationToken);
}

internal static class AuditChainList
{
    public static async Task<AuditChainPage?> ReadAsync(
        IAuditChainListSource source,
        AuditChainQuery query,
        string? after,
        CancellationToken cancellationToken
    )
    {
        IReadOnlyList<AuditChainState>? chains = await source.ListChainsAsync(
            after,
            query.Limit + 1,
            cancellationToken
        );
        return chains is null
            ? null
            : new AuditChainPage(
                [.. chains.Take(query.Limit).Select(View)],
                chains.Count > query.Limit
                    ? AuditChainCursor.Write(
                        query,
                        chains[query.Limit - 1].ChainId
                    )
                    : null
            );
    }

    public static async Task<AuditChainTotals?> TotalAsync(
        IAuditChainListSource source,
        CancellationToken cancellationToken
    ) =>
        await source.SumChainsAsync(cancellationToken) is { } sums
            ? new AuditChainTotals(
                sums.Waiting,
                Instant(sums.WaitingUtcTicks),
                Instant(sums.UncoveredUtcTicks)
            )
            : null;

    private static AuditChainView View(AuditChainState chain) =>
        new(
            chain.ChainId,
            chain.SealedSequence,
            chain.Waiting,
            chain.CheckpointSequence,
            Instant(chain.CheckpointUtcTicks),
            Instant(chain.UncoveredUtcTicks)
        )
        {
            CheckpointKeyId = chain.CheckpointKeyId,
        };

    // A row may hold any number; a date may not.
    private static DateTimeOffset? Instant(long? ticks) =>
        ticks is { } value
            ? new DateTimeOffset(
                Math.Clamp(value, 0, DateTimeOffset.MaxValue.UtcTicks),
                TimeSpan.Zero
            )
            : null;
}

/// <summary>Opaque keyset cursor: stream, database index and the last chain id.</summary>
internal static class AuditChainCursor
{
    private const byte Version = 1;
    private const int Header = 1 + 1 + 2;

    public static string Write(AuditChainQuery query, string chainId)
    {
        byte[] bytes = new byte[Header + Encoding.UTF8.GetByteCount(chainId)];
        bytes[0] = Version;
        bytes[1] = (byte)query.Stream;
        BinaryPrimitives.WriteInt16BigEndian(
            bytes.AsSpan(2),
            query.DatabaseIndex
        );
        Encoding.UTF8.GetBytes(chainId, bytes.AsSpan(Header));
        return Base64Url.EncodeToString(bytes);
    }

    /// <summary>Throws Audit.InvalidValue unless the cursor was written for this stream and database.</summary>
    public static string Read(AuditChainQuery query)
    {
        byte[] bytes;
        try
        {
            bytes = Base64Url.DecodeFromChars(query.Cursor);
        }
        catch (FormatException)
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        if (
            bytes.Length <= Header
            || bytes[0] != Version
            || bytes[1] != (byte)query.Stream
            || BinaryPrimitives.ReadInt16BigEndian(bytes.AsSpan(2))
                != query.DatabaseIndex
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        // Not parsed as a chain id: the tables may hold one written by hand.
        string chainId = Encoding.UTF8.GetString(bytes.AsSpan(Header));
        return
            chainId.Length <= AuditChains.MaximumChainIdLength
            && AuditCanonicalWriter.IsValid(chainId)
            ? chainId
            : throw new AuditException(AuditErrorCodes.InvalidValue);
    }
}
