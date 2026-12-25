using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Claims;
using System.Security.Cryptography;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

/// <summary>Who reads a partition's Records chain, and whether they may reveal Protected values.</summary>
public sealed record AuditReader(string SubjectKey, bool MayReveal)
{
    public override string ToString() => "[audit reader]";
}

/// <summary>
/// Required by the read routes: decides per partition who reads, now. Null
/// answers 404, so a partition the principal may not read looks unknown.
/// </summary>
public interface IAuditReadAccess
{
    ValueTask<AuditReader?> ResolveReaderAsync(
        ClaimsPrincipal principal,
        string partition,
        CancellationToken cancellationToken
    );
}

public enum AuditEntryOrder
{
    /// <summary>Newest recorded first; RecordedUtc is taken before commit, so a late commit can land behind a returned cursor.</summary>
    Recorded = 0,

    /// <summary>Sealed entries only, highest sequence first: complete and stable, behind by the seal delay.</summary>
    Sequence = 1,
}

/// <summary>
/// A page request over one partition's Records chain. EntityType is exact,
/// or a prefix when it ends with '.'; EntityKey is the stored canonical JSON
/// array text and needs an exact EntityType. FromUtc is inclusive, ToUtc
/// exclusive. Cursor is the NextCursor of the previous page of the same
/// query.
/// </summary>
public sealed record AuditEntryQuery(string Partition)
{
    public const int DefaultLimit = 50;
    public const int MaximumLimit = 100;

    /// <summary>The largest page the reveal routes serve.</summary>
    public const int MaximumRevealLimit = 20;

    private const int MaximumTextLength = 256;
    private const int MaximumCursorLength = 128;

    public string? EntityType { get; init; }
    public string? EntityKey { get; init; }
    public AuditAction? Action { get; init; }

    /// <summary>
    /// The whole AuditReason.Code of the act, 1 to 100 characters, as the
    /// database compares it: under a case-insensitive collation another case
    /// matches too. A rare code reads the whole chain unless the context
    /// applies ApplyTasselliAuditReasonCodeIndex, which serves the Recorded
    /// order.
    /// </summary>
    public string? ReasonCode { get; init; }
    public DateTimeOffset? FromUtc { get; init; }
    public DateTimeOffset? ToUtc { get; init; }
    public AuditEntryOrder Order { get; init; }
    public int Limit { get; init; } = DefaultLimit;
    public string? Cursor { get; init; }

    internal bool IsPrefix => EntityType?.EndsWith('.') == true;

    public bool IsValid() =>
        AuditChains.IsValidPartition(Partition)
        && ValidText(EntityType)
        && ValidText(EntityKey)
        && (EntityKey is null || EntityType is not null && !IsPrefix)
        && (Action is null || Enum.IsDefined(Action.Value))
        && ReasonCode is not { Length: > AuditReason.MaximumCodeLength }
        && ValidText(ReasonCode)
        && (FromUtc is null || ToUtc is null || FromUtc <= ToUtc)
        && Enum.IsDefined(Order)
        && Limit is >= 1 and <= MaximumLimit
        && Cursor is null or { Length: > 0 and <= MaximumCursorLength };

    /// <summary>
    /// Lowercase hex SHA-256 of the canonical query (partition, filters,
    /// order, cursor, limit); reveals and views record it.
    /// </summary>
    public string Hash() =>
        Canonical("audit-entry-query").Text(Cursor).Number32(Limit).Sha256();

    public override string ToString() => "[audit entry query]";

    // Binds a cursor to the filters and the order; the limit may change
    // between pages.
    internal byte[] Binding() =>
        SHA256.HashData(Canonical("audit-entry-cursor").WrittenSpan)[..16];

    private static bool ValidText(string? value) =>
        value is null
        || value.Length is > 0 and <= MaximumTextLength
            && AuditCanonicalWriter.IsValid(value);

    private AuditCanonicalWriter Canonical(string structure)
    {
        AuditCanonicalWriter writer = new AuditCanonicalWriter(structure)
            .Text(Partition)
            .Text(EntityType)
            .Text(EntityKey)
            .NullableNumber32((int?)Action)
            .NullableNumber64(FromUtc?.UtcTicks)
            .NullableNumber64(ToUtc?.UtcTicks)
            .Number32((int)Order);
        // Only when set: a query without it keeps the hash and the cursors it
        // had before the filter existed.
        return ReasonCode is null ? writer : writer.Text(ReasonCode);
    }
}

/// <summary>One stored entry as read; Payload is the stored text, Protected values still encrypted.</summary>
public sealed record AuditEntryView(
    Guid Id,
    DateTimeOffset RecordedUtc,
    AuditAction Action,
    string EntityType,
    string EntityKey,
    AuditActor Actor,
    int PayloadVersion,
    string Payload
)
{
    public AuditReason? Reason { get; init; }
    public string? Authority { get; init; }
    public string? CorrelationId { get; init; }
    public Guid? TargetEntryId { get; init; }

    /// <summary>The seal sequence; null while the entry is not sealed.</summary>
    public long? Sequence { get; init; }

    public bool Sealed => Sequence is not null;

    public override string ToString() => "[audit entry view]";
}

/// <summary>NextCursor is null on the last page.</summary>
public sealed record AuditEntryPage(
    ImmutableArray<AuditEntryView> Items,
    string? NextCursor
)
{
    public override string ToString() => "[audit entry page]";
}

/// <summary>
/// Reads the entries of one partition's Records chain from the database the
/// partition names. Every read is scoped to Records:{partition}; an id of
/// another partition is not found.
/// </summary>
public interface IAuditEntryReader
{
    /// <summary>
    /// Null when no database holds the partition. Throws Audit.InvalidValue
    /// for an invalid query or a cursor of another query.
    /// </summary>
    Task<AuditEntryPage?> ListAsync(
        AuditEntryQuery query,
        CancellationToken cancellationToken
    );

    /// <summary>Null when the entry is not in that partition or no database holds it.</summary>
    Task<AuditEntryView?> GetAsync(
        string partition,
        Guid id,
        CancellationToken cancellationToken
    );
}

/// <summary>Opaque keyset cursor: order, key (ticks or sequence), entry id and the query binding.</summary>
internal static class AuditEntryCursor
{
    private const byte Version = 1;
    private const int Length = 1 + 1 + 8 + 16 + 16;

    public static string Write(AuditEntryQuery query, long key, Guid id)
    {
        Span<byte> bytes = stackalloc byte[Length];
        bytes[0] = Version;
        bytes[1] = (byte)query.Order;
        BinaryPrimitives.WriteInt64BigEndian(bytes[2..], key);
        id.TryWriteBytes(bytes[10..26], bigEndian: true, out _);
        query.Binding().CopyTo(bytes[26..]);
        return Convert
            .ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    /// <summary>Throws Audit.InvalidValue unless the cursor was written for this query.</summary>
    public static (long Key, Guid Id) Read(AuditEntryQuery query)
    {
        string text = query.Cursor!.Replace('-', '+').Replace('_', '/');
        Span<byte> bytes = stackalloc byte[Length + 2];
        if (
            text.Contains('=', StringComparison.Ordinal)
            || !Convert.TryFromBase64String(
                text + new string('=', (4 - text.Length % 4) % 4),
                bytes,
                out int written
            )
            || written != Length
            || bytes[0] != Version
            || bytes[1] != (byte)query.Order
            || !bytes[26..Length].SequenceEqual(query.Binding())
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        return (
            BinaryPrimitives.ReadInt64BigEndian(bytes[2..]),
            new Guid(bytes[10..26], bigEndian: true)
        );
    }
}
