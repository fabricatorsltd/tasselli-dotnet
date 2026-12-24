using System.Text.Json;

namespace Tasselli.Application.Auditing;

public enum AuditSealStatus
{
    Sealed = 1,

    /// <summary>The stored ContentHash differed from the recomputed one; the chain links the recomputed hash.</summary>
    ContentMismatch = 2,
}

/// <summary>Head of a chain; Version is the CAS token.</summary>
public sealed record AuditChainHead(
    string ChainId,
    long Sequence,
    string ChainHash,
    long Version
);

/// <summary>An unsealed entry whose pending row matched it (same id and chain).</summary>
public sealed record AuditChainCandidate(
    Guid EntryId,
    long RecordedUtcTicks,
    string StoredContentHash,
    string RecomputedContentHash
);

/// <summary>One sealed position. ContentHash is the hash the sealer recomputed.</summary>
public sealed record AuditSeal(
    Guid EntryId,
    string ChainId,
    long Sequence,
    string PreviousHash,
    string ContentHash,
    string ChainHash,
    AuditSealStatus Status,
    long SealedUtcTicks
);

/// <summary>Signature is base64url (no padding) over the canonical checkpoint encoding.</summary>
public sealed record AuditCheckpoint(
    Guid Id,
    string ChainId,
    long Sequence,
    string ChainHash,
    long CreatedUtcTicks,
    string KeyId,
    string Algorithm,
    string Signature
)
{
    /// <summary>Receipt of the external anchor, written once after commit.</summary>
    public string? ExternalReceipt { get; init; }
}

/// <summary>
/// The signed origin of a chain whose positions up to ThroughSequence were
/// retired through the checkpoint CheckpointId at that sequence.
/// RetiredUtcTicks is the access sealer's seal time of the Audit.Retired
/// event AccessEventId. Signature is base64url (no padding) over the
/// canonical retirement encoding, made with a retention key, never a
/// checkpoint key. EntriesRetired is signed: ThroughSequence minus the
/// previous origin's, so the retired range starts at ThroughSequence minus
/// EntriesRetired plus one.
/// </summary>
public sealed record AuditRetirement(
    Guid Id,
    string ChainId,
    long ThroughSequence,
    string ThroughChainHash,
    Guid CheckpointId,
    long CheckpointCreatedUtcTicks,
    long RetiredUtcTicks,
    Guid AccessEventId,
    long EntriesRetired,
    string KeyId,
    string Algorithm,
    string Signature
)
{
    /// <summary>Receipt of the external anchor, written once after the row.</summary>
    public string? ExternalReceipt { get; init; }

    public override string ToString() => "[audit retirement]";
}

/// <summary>
/// A sealed position with its entry. The entry fields are null when the entry
/// row is missing. Content carries the hashed columns, named as in the export,
/// so a bundle can be verified without the database.
/// </summary>
public sealed record AuditChainItem(AuditSeal Seal)
{
    public string? StoredContentHash { get; init; }

    public string? RecomputedContentHash { get; init; }

    public long? RecordedUtcTicks { get; init; }

    public JsonElement? Content { get; init; }

    public override string ToString() => "[audit chain item]";
}

/// <summary>
/// One chain stream (operation entries, access events) as the sealer,
/// verifier and exporter see it. Every write is conditional, so several
/// sealers can share the tables.
/// </summary>
public interface IAuditChainSource
{
    AuditStream Stream { get; }

    /// <summary>Chains that have pending rows ReadPendingAsync returns, at most limit.</summary>
    Task<IReadOnlyList<string>> ListPendingChainsAsync(
        int limit,
        CancellationToken cancellationToken
    );

    /// <summary>Chains whose head is past their last checkpoint, at most limit; interval checkpoints of idle chains.</summary>
    Task<IReadOnlyList<string>> ListUncheckpointedChainsAsync(
        int limit,
        CancellationToken cancellationToken
    );

    /// <summary>Takes or renews the chain lease; null when another owner holds it. Creates the head at genesis, but never for a chain that has seals or checkpoints: that throws.</summary>
    Task<AuditChainHead?> TryLeaseAsync(
        string chainId,
        string owner,
        long nowUtcTicks,
        long leaseUntilUtcTicks,
        CancellationToken cancellationToken
    );

    Task ReleaseAsync(
        string chainId,
        string owner,
        CancellationToken cancellationToken
    );

    /// <summary>Pending rows inner-joined to their entry with the same chain, not yet sealed, by (time, id).</summary>
    Task<IReadOnlyList<AuditChainCandidate>> ReadPendingAsync(
        string chainId,
        int batchSize,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// In one transaction: moves the head from lease to the last seal with the
    /// lease version as predicate, inserts the seals and deletes their pending
    /// rows. False when the CAS was lost; nothing is written then.
    /// </summary>
    Task<bool> CommitAsync(
        AuditChainHead lease,
        string owner,
        IReadOnlyList<AuditSeal> seals,
        CancellationToken cancellationToken
    );

    Task<AuditChainHead?> ReadHeadAsync(
        string chainId,
        CancellationToken cancellationToken
    );

    Task<AuditCheckpoint?> LastCheckpointAsync(
        string chainId,
        CancellationToken cancellationToken
    );

    /// <summary>False when a checkpoint at that sequence already exists.</summary>
    Task<bool> AddCheckpointAsync(
        AuditCheckpoint checkpoint,
        CancellationToken cancellationToken
    );

    Task SetCheckpointReceiptAsync(
        Guid checkpointId,
        string receipt,
        CancellationToken cancellationToken
    );

    /// <summary>Seals with their entries in sequence order, read in pages.</summary>
    IAsyncEnumerable<AuditChainItem> ReadSealedAsync(
        string chainId,
        long fromSequence,
        long toSequence,
        CancellationToken cancellationToken
    );

    IAsyncEnumerable<AuditCheckpoint> ReadCheckpointsAsync(
        string chainId,
        CancellationToken cancellationToken
    );

    /// <summary>Lowest and highest sequence of sealed entries recorded in [from, to); null when none.</summary>
    Task<(long From, long To)?> FindSequenceRangeAsync(
        string chainId,
        long fromUtcTicks,
        long toUtcTicks,
        CancellationToken cancellationToken
    );

    /// <summary>The latest retirement of the chain, its origin; null when none.</summary>
    Task<AuditRetirement?> ReadOriginAsync(
        string chainId,
        CancellationToken cancellationToken
    ) => Task.FromResult<AuditRetirement?>(null);

    /// <summary>The sealed position of one entry with its content; null when it is not sealed.</summary>
    Task<AuditChainItem?> FindSealAsync(
        Guid entryId,
        CancellationToken cancellationToken
    ) => Task.FromResult<AuditChainItem?>(null);

    /// <summary>Seals at or below toSequence; after a retirement, the rows an interrupted run left.</summary>
    Task<long> CountSealedAsync(
        string chainId,
        long toSequence,
        CancellationToken cancellationToken
    ) => Task.FromResult(0L);
}

/// <summary>
/// An inspection of a chain range: Audit.Exported, Audit.Verified,
/// Audit.Revealed, Audit.Viewed or Audit.Retired.
/// </summary>
public sealed record AuditInspection(
    string EventCode,
    string ChainId,
    long FromSequence,
    long ToSequence
)
{
    public const string Exported = "Audit.Exported";
    public const string Verified = "Audit.Verified";
    public const string Revealed = "Audit.Revealed";
    public const string Viewed = "Audit.Viewed";
    public const string Retired = "Audit.Retired";

    /// <summary>
    /// For AuditRetention only: the id the recorded Audit.Retired event
    /// gets, so retention finds its seal afterwards. Leave it null for every
    /// other inspection; the recorder then chooses the id.
    /// </summary>
    public Guid? EventId { get; init; }

    /// <summary>
    /// "JsonLines" or "Csv" for exports, "retire" for retirements, "reveal:"
    /// or "view:" plus the AuditEntryQuery hash for reveals and views.
    /// </summary>
    public string? Format { get; init; }

    public bool IncludesProtectedValues { get; init; }

    /// <summary>The human present (the staff member in an impersonation session).</summary>
    public string? SubjectKey { get; init; }

    /// <summary>Impersonation: the subject whose session was used; never the actor.</summary>
    public string? OnBehalfOfKey { get; init; }

    /// <summary>The tenant database index of a legacy chain read by naming it; null otherwise.</summary>
    public short? Database { get; init; }

    public override string ToString() => "[audit inspection]";
}

/// <summary>
/// Durably records audit inspections as access events. Called before the
/// export streams; a failure stops the export.
/// </summary>
public interface IAuditInspectionRecorder
{
    ValueTask RecordAsync(
        AuditInspection inspection,
        CancellationToken cancellationToken
    );
}
