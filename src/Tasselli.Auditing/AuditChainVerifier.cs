using System.Buffers.Text;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

public enum AuditVerificationIssueKind
{
    /// <summary>A sequence number is missing (deleted seal).</summary>
    SequenceGap = 1,

    /// <summary>A seal points to an entry that no longer exists.</summary>
    MissingEntry = 2,

    /// <summary>
    /// The entry recomputes to a hash other than the sealed one (edited after
    /// sealing), or an export holds something that neither a hash nor a
    /// signature covers.
    /// </summary>
    ContentAltered = 3,

    /// <summary>The sealer found the stored ContentHash wrong (edited before sealing, or a provider defect).</summary>
    ContentMismatch = 4,

    /// <summary>The seal does not link to its predecessor or its own chain hash is wrong.</summary>
    ChainBroken = 5,

    CheckpointSignatureInvalid = 6,

    /// <summary>A signed checkpoint disagrees with the chain recomputed from the entries (recomputed chain).</summary>
    CheckpointMismatch = 7,

    /// <summary>
    /// The entries end before what is known to exist: a checkpoint, an
    /// anchor or the head names a later sequence, or a bundle holds fewer
    /// entries than its manifest declares (tail removed).
    /// </summary>
    Truncated = 8,

    HeadMismatch = 9,

    /// <summary>
    /// No checkpoint signed by a trusted key covers the last sequence: an
    /// unsigned tail, no verified checkpoint, no entry at all, or (bundles)
    /// no trusted keys given. The range is consistent, but someone with database write
    /// access could have rewritten it and deleted the checkpoints that would
    /// show it; only checkpoints kept outside the database (anchors) bound
    /// that. Also reported while entries wait for their seal (Waiting), by a
    /// verification without ToSequence.
    /// </summary>
    Unauthenticated = 10,

    /// <summary>
    /// The retirement that is the chain's origin does not hold: its
    /// signature fails with the retention keys; the checkpoint at its
    /// sequence is missing, unsigned, untrusted or disagrees with
    /// ThroughChainHash; the times break CreatedUtcTicks(S) plus the class's
    /// minimum retention at or before RetiredUtcTicks at or before now; no
    /// minimum retention is known for its class; or the Audit.Retired event's
    /// seal or receipt contradicts it.
    /// </summary>
    RetirementInvalid = 11,

    /// <summary>
    /// The retirement is consistent but its time is unproven: no access
    /// chain to read the Audit.Retired seal from, or (bundles) no parsable
    /// time-stamped receipt. Not an integrity issue, like Unauthenticated.
    /// </summary>
    RetirementUnattested = 12,

    /// <summary>
    /// The requested range ends before the chain's origin: every position in
    /// it is retired, so nothing was checked. Not an integrity issue;
    /// RetiredThrough says how far the chain is retired.
    /// </summary>
    RangeRetired = 13,
}

public sealed record AuditVerificationIssue(
    AuditVerificationIssueKind Kind,
    long? Sequence,
    Guid? EntryId = null
);

public sealed record AuditVerificationReport(
    string ChainId,
    long FromSequence,
    long LastSequence,
    long EntriesChecked,
    int CheckpointsVerified,
    long UnsignedTail,
    ImmutableArray<AuditVerificationIssue> Issues
)
{
    public bool IsValid => Issues.IsEmpty;

    /// <summary>The first sequence whose recomputed chain diverges, or null.</summary>
    public long? FirstBreak { get; init; }

    /// <summary>The ThroughSequence of the chain's origin retirement, or null.</summary>
    public long? RetiredThrough { get; init; }

    /// <summary>Seals at or below the origin still present (an interrupted retirement); not an issue.</summary>
    public long RetirementPending { get; init; }

    /// <summary>Trusted anchors below the origin; their entries are gone, so they are not checked.</summary>
    public int AnchorsRetired { get; init; }

    /// <summary>
    /// Entries of the whole chain that wait for their seal; null when the
    /// source cannot tell, as with an exported file. Above 0, a verification
    /// without ToSequence is Unauthenticated.
    /// </summary>
    public long? Waiting { get; init; }

    /// <summary>When the oldest entry in Waiting was recorded; null when there is none.</summary>
    public DateTimeOffset? WaitingSince { get; init; }

    /// <summary>
    /// Decrypted values in an exported file, the old and the new one of a
    /// field counted apart. The chain covers their ciphertext only. Not an
    /// issue; 0 from a database.
    /// </summary>
    public long RevealedValues { get; init; }

    /// <summary>
    /// The number of issues of each kind, those cut from Issues included.
    /// Null, and absent from the JSON, unless AuditVerificationOptions.MaximumIssues
    /// is set.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ImmutableDictionary<
        AuditVerificationIssueKind,
        long
    >? IssueCounts { get; init; }
}

/// <summary>Optional inputs: a range, the head, and checkpoints known from outside the database.</summary>
public sealed record AuditVerificationOptions
{
    public long FromSequence { get; init; } = 1;

    public long? ToSequence { get; init; }

    public AuditChainHead? Head { get; init; }

    /// <summary>
    /// Anchored checkpoints (receipts, earlier exports); they bound tail
    /// truncation. One beyond the range is checked against the head, or
    /// against the last entry when no head is given (bundles).
    /// </summary>
    public ImmutableArray<AuditCheckpoint> TrustedCheckpoints { get; init; } =
    [];

    /// <summary>
    /// The retirement the chain starts after; VerifySourceAsync reads it
    /// from the source when null. The effective start is the larger of
    /// FromSequence and its ThroughSequence plus one.
    /// </summary>
    public AuditRetirement? Origin { get; init; }

    /// <summary>Keys that verify retirements; never the checkpoint keys.</summary>
    public ImmutableArray<AuditPublicKey> RetentionKeys { get; init; } = [];

    /// <summary>Minimum retention per retention class ("" for partitions without one).</summary>
    public ImmutableDictionary<
        string,
        TimeSpan
    > MinimumRetention { get; init; } = [];

    /// <summary>
    /// The access chain source; from the database the seal of the origin's
    /// Audit.Retired event attests RetiredUtcTicks. Without it the origin is
    /// RetirementUnattested.
    /// </summary>
    public IAuditChainSource? AccessSource { get; init; }

    /// <summary>Bundles: parses the time of the origin's anchor receipt; without it the origin is RetirementUnattested.</summary>
    public IAuditReceiptTime? ReceiptTime { get; init; }

    /// <summary>
    /// How many issues the report keeps, at least 1, the first ones found;
    /// IssueCounts then counts all of them. Unset keeps every issue.
    /// </summary>
    public int? MaximumIssues { get; init; }

    // Set by a caller that may drop the report: it is told of a failure
    // instead of the metric, and raises the metric when it keeps the report.
    internal Action? Failure { get; init; }
}

/// <summary>
/// Recomputes content hashes, chain hashes and sequence density, checks every
/// checkpoint signature and its chain hash, and reports every problem. A
/// chain without entries is Unauthenticated, never valid, unless a signed
/// checkpoint covers the sequence before the range.
/// </summary>
public sealed class AuditChainVerifier
{
    private readonly ImmutableArray<IAuditContentHasher> _hashers;
    private readonly TimeProvider _clock;

    public AuditChainVerifier(
        IEnumerable<IAuditContentHasher> hashers,
        TimeProvider? clock = null
    )
    {
        ArgumentNullException.ThrowIfNull(hashers);
        _clock = clock ?? TimeProvider.System;
        _hashers =
        [
            new AuditRecordContentHasher(),
            new AccessAuditContentHasher(),
            .. hashers,
        ];
    }

    public static bool SignatureValid(
        AuditCheckpoint checkpoint,
        IReadOnlyList<AuditPublicKey> keys
    )
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        ArgumentNullException.ThrowIfNull(keys);
        if (
            checkpoint.CreatedUtcTicks < 0
            || checkpoint.CreatedUtcTicks > DateTimeOffset.MaxValue.UtcTicks
        )
        {
            return false;
        }
        var created = new DateTimeOffset(
            checkpoint.CreatedUtcTicks,
            TimeSpan.Zero
        );
        // A key signs only inside its validity period.
        AuditPublicKey? key = keys.FirstOrDefault(item =>
            item.KeyId == checkpoint.KeyId
            && item.Algorithm == checkpoint.Algorithm
            && (item.ValidFrom is null || item.ValidFrom <= created)
            && (item.ValidUntil is null || created < item.ValidUntil)
        );
        if (
            key is null
            || checkpoint.Algorithm != PemAuditCheckpointSigner.Es256
            || !AuditHashes.IsHash(checkpoint.ChainHash)
        )
        {
            return false;
        }
        byte[] signature;
        try
        {
            signature = Base64Url.DecodeFromChars(checkpoint.Signature);
        }
        catch (FormatException)
        {
            return false;
        }
        return PemAuditCheckpointSigner.Verify(
            key.PublicKey,
            AuditHashes.CheckpointPayload(
                checkpoint.ChainId,
                checkpoint.Sequence,
                checkpoint.ChainHash,
                checkpoint.CreatedUtcTicks,
                checkpoint.KeyId,
                checkpoint.Algorithm
            ),
            signature
        );
    }

    public async Task<AuditVerificationReport> VerifySourceAsync(
        IAuditChainSource source,
        string chainId,
        IReadOnlyList<AuditPublicKey> keys,
        AuditVerificationOptions? options = null,
        CancellationToken cancellationToken = default
    )
    {
        using Activity? activity = AuditActivities.StartVerify("source");
        try
        {
            return AuditActivities.Tag(
                activity,
                await VerifySourceCoreAsync(
                    source,
                    chainId,
                    keys,
                    options,
                    cancellationToken
                )
            );
        }
        catch (Exception error) when (AuditActivities.Fail(activity, error))
        {
            throw;
        }
    }

    /// <summary>
    /// Verifies an export bundle (JSON Lines) without the database. The stream
    /// must be seekable: the first pass reads checkpoints and the manifest,
    /// the second verifies entries in constant memory. Without trustedKeys the
    /// manifest's keys are used, which proves consistency, not origin, so the
    /// report is never valid. Entries that end before the manifest's
    /// toSequence, or before a trusted checkpoint of the chain (whatever the
    /// manifest's range), are Truncated. A line or a member that the exporter
    /// does not write, an entry without its seal, and revealed values that
    /// stand for no protected field are ContentAltered; members of the
    /// manifest, which nothing signs, are not checked. That a revealed value
    /// is the one its ciphertext holds cannot be checked without its key;
    /// RevealedValues counts such values. A bundle without entries is never
    /// valid.
    /// </summary>
    public Task<AuditVerificationReport> VerifyBundleAsync(
        Stream bundle,
        IReadOnlyList<AuditPublicKey>? trustedKeys = null,
        ImmutableArray<AuditCheckpoint> trustedCheckpoints = default,
        CancellationToken cancellationToken = default
    ) =>
        VerifyBundleAsync(
            bundle,
            trustedKeys,
            trustedCheckpoints,
            null,
            cancellationToken
        );

    /// <summary>
    /// As VerifyBundleAsync, with the retention keys, minimum retention and
    /// receipt parser that a bundle whose manifest carries an origin needs;
    /// the range, head and checkpoints still come from the bundle.
    /// </summary>
    public async Task<AuditVerificationReport> VerifyBundleAsync(
        Stream bundle,
        IReadOnlyList<AuditPublicKey>? trustedKeys,
        ImmutableArray<AuditCheckpoint> trustedCheckpoints,
        AuditVerificationOptions? options,
        CancellationToken cancellationToken = default
    )
    {
        using Activity? activity = AuditActivities.StartVerify("bundle");
        try
        {
            return AuditActivities.Tag(
                activity,
                await VerifyBundleCoreAsync(
                    bundle,
                    trustedKeys,
                    trustedCheckpoints,
                    options,
                    cancellationToken
                )
            );
        }
        catch (Exception error) when (AuditActivities.Fail(activity, error))
        {
            throw;
        }
    }

    /// <summary>
    /// Verifies entries that the caller read. As from a source, a range whose
    /// last entry no checkpoint signed by one of the keys covers is
    /// Unauthenticated.
    /// </summary>
    public async Task<AuditVerificationReport> VerifyAsync(
        string chainId,
        IAsyncEnumerable<AuditChainItem> items,
        IReadOnlyList<AuditCheckpoint> checkpoints,
        IReadOnlyList<AuditPublicKey> keys,
        AuditVerificationOptions options,
        CancellationToken cancellationToken = default
    )
    {
        using Activity? activity = AuditActivities.StartVerify("items");
        try
        {
            return AuditActivities.Tag(
                activity,
                Authenticated(
                    await VerifyChainAsync(
                        chainId,
                        items,
                        checkpoints,
                        keys,
                        options,
                        cancellationToken
                    ),
                    options.ToSequence is null,
                    options.MaximumIssues
                )
            );
        }
        catch (Exception error) when (AuditActivities.Fail(activity, error))
        {
            throw;
        }
    }

    /// <summary>
    /// Checks the origin against the database: the seal of its Audit.Retired
    /// event, read through the access chain, must carry RetiredUtcTicks and
    /// the event must name this chain, its sequence and the retire format.
    /// Null when it holds.
    /// </summary>
    internal static async Task<AuditVerificationIssue?> AttestAsync(
        AuditRetirement origin,
        IAuditChainSource? access,
        CancellationToken cancellationToken
    )
    {
        if (access is null)
        {
            return new(
                AuditVerificationIssueKind.RetirementUnattested,
                origin.ThroughSequence
            );
        }
        AuditChainItem? item = await access.FindSealAsync(
            origin.AccessEventId,
            cancellationToken
        );
        return item is not null && Attests(item, origin)
            ? null
            : new(
                AuditVerificationIssueKind.RetirementInvalid,
                origin.ThroughSequence
            );
    }

    internal static bool Attests(AuditChainItem item, AuditRetirement origin)
    {
        if (
            item.Seal.SealedUtcTicks != origin.RetiredUtcTicks
            || item.Seal.EntryId != origin.AccessEventId
            || item.RecomputedContentHash is null
            || item.RecomputedContentHash != item.Seal.ContentHash
            || item.Content is not { } content
            || !AuditChains.TryParse(
                item.Seal.ChainId,
                out AuditStream stream,
                out string accessPartition
            )
            || stream != AuditStream.Access
            || !AuditChains.TryParse(
                origin.ChainId,
                out _,
                out string partition
            )
            || accessPartition != partition
        )
        {
            return false;
        }
        try
        {
            var retired = AccessAuditContent.FromJson(content);
            return retired.Id == origin.AccessEventId
                && retired.EventCode == AuditInspection.Retired
                && retired.Inspection is { } details
                && details.ChainId == origin.ChainId
                && details.ToSequence == origin.ThroughSequence
                && details.FromSequence
                    == origin.ThroughSequence - origin.EntriesRetired + 1
                && details.Format == AuditRetirements.Format;
        }
        catch (Exception error)
            when (error
                    is KeyNotFoundException
                        or FormatException
                        or InvalidOperationException
            )
        {
            return false;
        }
    }

    internal static string Encode(byte[] signature) =>
        Base64Url.EncodeToString(signature);

    private async Task<AuditVerificationReport> VerifySourceCoreAsync(
        IAuditChainSource source,
        string chainId,
        IReadOnlyList<AuditPublicKey> keys,
        AuditVerificationOptions? options,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(source);
        options ??= new AuditVerificationOptions();
        // Asked of the range of the caller: one that ends before the origin of
        // the chain is a report with RangeRetired.
        if (options.FromSequence > options.ToSequence)
        {
            throw new ArgumentException(
                "FromSequence must not be greater than ToSequence.",
                nameof(options)
            );
        }
        // Read before the head: an entry sealed meanwhile is counted here and
        // checked below, never missed.
        AuditPendingCount? waiting = await source.CountPendingAsync(
            chainId,
            cancellationToken
        );
        AuditChainHead? head = options.Head
            ?? await source.ReadHeadAsync(chainId, cancellationToken);
        AuditRetirement? origin = options.Origin
            ?? await source.ReadOriginAsync(chainId, cancellationToken);
        long from = origin is null
            ? options.FromSequence
            : Math.Max(options.FromSequence, origin.ThroughSequence + 1);
        var checkpoints = new List<AuditCheckpoint>();
        await foreach (
            AuditCheckpoint checkpoint in source.ReadCheckpointsAsync(
                chainId,
                cancellationToken
            )
        )
        {
            checkpoints.Add(checkpoint);
        }
        AuditVerificationReport report = await VerifyChainAsync(
            chainId,
            source.ReadHashesAsync(
                chainId,
                from,
                options.ToSequence ?? long.MaxValue,
                cancellationToken
            ),
            checkpoints,
            keys,
            options with
            {
                Head = head,
                Origin = origin,
                FromSequence = from,
            },
            cancellationToken
        );
        if (origin is not null)
        {
            report = report with
            {
                RetirementPending = await source.CountSealedAsync(
                    chainId,
                    origin.ThroughSequence,
                    cancellationToken
                ),
            };
            AuditVerificationIssue? attestation = await AttestAsync(
                origin,
                options.AccessSource,
                cancellationToken
            );
            if (attestation is not null)
            {
                report = Failed(report, attestation, options);
            }
        }
        return Authenticated(
            report with
            {
                Waiting = waiting?.Entries,
                // The pending row may hold any number; a date may not.
                WaitingSince = waiting?.OldestUtcTicks is { } oldest
                    ? new DateTimeOffset(
                        Math.Clamp(oldest, 0, DateTimeOffset.MaxValue.UtcTicks),
                        TimeSpan.Zero
                    )
                    : null,
            },
            options.ToSequence is null,
            options.MaximumIssues
        );
    }

    private async Task<AuditVerificationReport> VerifyBundleCoreAsync(
        Stream bundle,
        IReadOnlyList<AuditPublicKey>? trustedKeys,
        ImmutableArray<AuditCheckpoint> trustedCheckpoints,
        AuditVerificationOptions? options,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(bundle);
        if (!bundle.CanSeek)
        {
            throw new ArgumentException(
                "The bundle stream must be seekable.",
                nameof(bundle)
            );
        }
        long start = bundle.Position;
        var checkpoints = new List<AuditCheckpoint>();
        AuditBundleManifest? manifest = null;
        long revealed = 0;
        await foreach (
            JsonElement line in AuditBundleFormat.ReadLinesAsync(
                bundle,
                cancellationToken
            )
        )
        {
            switch (line.GetProperty("type").GetString())
            {
                case "entry":
                    revealed += AuditBundleCover.RevealedValues(line);
                    break;
                case "checkpoint":
                    checkpoints.Add(AuditBundleFormat.ReadCheckpoint(line));
                    break;
                case "manifest":
                    manifest = AuditBundleFormat.ReadManifest(line);
                    break;
                default:
                    break;
            }
        }
        if (manifest is null)
        {
            throw new InvalidDataException("The bundle has no manifest.");
        }
        IAuditContentHasher hasher = _hashers.FirstOrDefault(item =>
            item.Stream == manifest.Stream
        )
            ?? throw new InvalidOperationException(
                "No content hasher for the bundle's stream."
            );
        bundle.Position = start;
        options ??= new AuditVerificationOptions();
        // A bundle is compared as a whole, so its list is cut only at the end.
        int? limit = options.MaximumIssues;
        ArgumentOutOfRangeException.ThrowIfLessThan(
            limit ?? 1,
            1,
            nameof(options)
        );
        options = options with { MaximumIssues = null };
        AuditRetirement? origin = manifest.Origin;
        var uncovered = new List<AuditVerificationIssue>();
        AuditVerificationReport report = await VerifyChainAsync(
            manifest.ChainId,
            BundleItemsAsync(
                bundle,
                hasher,
                manifest,
                uncovered,
                cancellationToken
            ),
            checkpoints,
            trustedKeys ?? manifest.PublicKeys,
            options with
            {
                FromSequence = origin is null
                    ? manifest.FromSequence
                    : Math.Max(
                        manifest.FromSequence,
                        origin.ThroughSequence + 1
                    ),
                ToSequence = manifest.ToSequence,
                Head = null,
                Origin = origin,
                AccessSource = null,
                TrustedCheckpoints = trustedCheckpoints.IsDefault
                    ? []
                    : trustedCheckpoints,
            },
            cancellationToken
        );
        report = report with { RevealedValues = revealed };
        if (uncovered.Count > 0)
        {
            report = Failed(report, uncovered[0], options);
            report = report with
            {
                Issues = report.Issues.AddRange(uncovered.Skip(1)),
            };
        }
        // The seal of the Audit.Retired event is a plain bundle field that
        // whoever prepares the bundle could choose: only a time-stamped
        // receipt attests the retirement time here.
        if (origin is not null)
        {
            DateTimeOffset? receipt = options.ReceiptTime?.ReceiptTime(origin);
            if (receipt is null)
            {
                report = report with
                {
                    Issues = report.Issues.Add(
                        new(
                            AuditVerificationIssueKind.RetirementUnattested,
                            origin.ThroughSequence
                        )
                    ),
                };
            }
            else if (receipt.Value.UtcTicks < origin.RetiredUtcTicks)
            {
                report = Failed(
                    report,
                    new(
                        AuditVerificationIssueKind.RetirementInvalid,
                        origin.ThroughSequence
                    ),
                    options
                );
            }
        }
        // The manifest is unsigned, but entries short of the range it
        // declares are missing entries whoever wrote it.
        long declared = manifest.ToSequence;
        if (
            declared >= report.FromSequence
            && report.LastSequence < declared
            && !report.Issues.Contains(
                new(AuditVerificationIssueKind.Truncated, declared)
            )
        )
        {
            report = Failed(
                report,
                new(AuditVerificationIssueKind.Truncated, declared),
                options
            );
        }
        // Manifest keys travel with the bundle, so they prove nothing, and a
        // bundle without entries has nothing a signature could cover, unless
        // it is the origin of a fully retired chain.
        report =
            trustedKeys is not null
            && (
                report.LastSequence >= report.FromSequence || origin is not null
            )
            && report.UnsignedTail == 0
            && report.CheckpointsVerified > 0
                ? report
                : report with
                {
                    Issues = report.Issues.Add(
                        new(
                            AuditVerificationIssueKind.Unauthenticated,
                            report.LastSequence
                        )
                    ),
                };
        return limit is { } keep ? Cut(report, keep) : report;
    }

    private async Task<AuditVerificationReport> VerifyChainAsync(
        string chainId,
        IAsyncEnumerable<AuditChainItem> items,
        IReadOnlyList<AuditCheckpoint> checkpoints,
        IReadOnlyList<AuditPublicKey> keys,
        AuditVerificationOptions options,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(checkpoints);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentOutOfRangeException.ThrowIfLessThan(
            options.MaximumIssues ?? 1,
            1,
            nameof(options)
        );
        var issues = new IssueCollector(options.MaximumIssues);
        long from = Math.Max(1, options.FromSequence);
        long to = options.ToSequence ?? long.MaxValue;
        bool openEnded = options.ToSequence is null;
        AuditRetirement? origin = options.Origin;
        int anchorsRetired = 0;
        if (origin is not null)
        {
            from = Math.Max(from, origin.ThroughSequence + 1);
            anchorsRetired = options.TrustedCheckpoints.Count(item =>
                item.ChainId == chainId
                && item.Sequence < origin.ThroughSequence
            );
            if (!OriginHolds(origin, chainId, checkpoints, keys, options))
            {
                issues.Add(
                    new(
                        AuditVerificationIssueKind.RetirementInvalid,
                        origin.ThroughSequence
                    )
                );
            }
        }

        // Every checkpoint is checked once: signature now, chain hash when the
        // walk reaches its sequence.
        var signed = new Dictionary<long, List<AuditCheckpoint>>();
        int verified = 0;
        foreach (
            AuditCheckpoint checkpoint in checkpoints.Concat(
                options.TrustedCheckpoints
            )
        )
        {
            if (
                checkpoint.ChainId != chainId
                || checkpoint.Sequence < from - 1
                || checkpoint.Sequence > to
            )
            {
                continue;
            }
            if (!SignatureValid(checkpoint, keys))
            {
                issues.Add(
                    new(
                        AuditVerificationIssueKind.CheckpointSignatureInvalid,
                        checkpoint.Sequence
                    )
                );
                continue;
            }
            verified++;
            if (
                !signed.TryGetValue(
                    checkpoint.Sequence,
                    out List<AuditCheckpoint>? list
                )
            )
            {
                signed[checkpoint.Sequence] = list = [];
            }
            list.Add(checkpoint);
        }

        // A range starting after 1 trusts a signed checkpoint at from - 1, or
        // else the first seal's PreviousHash. A retired chain starts from the
        // origin's signed ThroughChainHash, which the checkpoint at its
        // sequence must equal (OriginHolds checks every one).
        string? strict =
            from == 1 ? AuditHashes.Genesis(chainId)
            : origin is not null && from == origin.ThroughSequence + 1
                ? origin.ThroughChainHash
            : signed.TryGetValue(from - 1, out List<AuditCheckpoint>? start)
                ? start[0].ChainHash
            : null;
        string? linked = strict;
        long expected = from;
        long checkedCount = 0;
        long? firstBreak = null;
        long lastValidCheckpoint = signed.ContainsKey(from - 1) ? from - 1 : 0;
        long pending = 0;
        await foreach (
            AuditChainItem item in items.WithCancellation(cancellationToken)
        )
        {
            AuditSeal seal = item.Seal;
            // Rows an interrupted retirement left are not evidence any more.
            if (
                origin is not null
                && seal.ChainId == chainId
                && seal.Sequence <= origin.ThroughSequence
            )
            {
                pending++;
                continue;
            }
            if (seal.Sequence < expected || seal.ChainId != chainId)
            {
                issues.Add(
                    new(
                        AuditVerificationIssueKind.ChainBroken,
                        seal.Sequence,
                        seal.EntryId
                    )
                );
                continue;
            }
            if (seal.Sequence > expected)
            {
                issues.Add(
                    new(AuditVerificationIssueKind.SequenceGap, expected)
                );
                firstBreak ??= expected;
            }
            strict ??= seal.PreviousHash;
            linked ??= seal.PreviousHash;
            string content = seal.ContentHash;
            if (item.RecomputedContentHash is not { } recomputed)
            {
                issues.Add(
                    new(
                        AuditVerificationIssueKind.MissingEntry,
                        seal.Sequence,
                        seal.EntryId
                    )
                );
                firstBreak ??= seal.Sequence;
            }
            else
            {
                content = recomputed;
                if (recomputed != seal.ContentHash)
                {
                    issues.Add(
                        new(
                            AuditVerificationIssueKind.ContentAltered,
                            seal.Sequence,
                            seal.EntryId
                        )
                    );
                    firstBreak ??= seal.Sequence;
                }
                // The stored hash is the evidence of an edit before sealing;
                // it is compared whatever the seal's status says (an edit
                // after sealing is ContentAltered above).
                if (
                    seal.Status == AuditSealStatus.ContentMismatch
                    || recomputed == seal.ContentHash
                        && item.StoredContentHash is { } stored
                        && stored != recomputed
                )
                {
                    issues.Add(
                        new(
                            AuditVerificationIssueKind.ContentMismatch,
                            seal.Sequence,
                            seal.EntryId
                        )
                    );
                }
            }
            if (
                seal.PreviousHash != linked
                || !AuditHashes.IsHash(seal.ChainHash)
                || AuditHashes.Link(
                    chainId,
                    seal.Sequence,
                    seal.PreviousHash,
                    seal.ContentHash,
                    seal.Status
                ) != seal.ChainHash
            )
            {
                issues.Add(
                    new(
                        AuditVerificationIssueKind.ChainBroken,
                        seal.Sequence,
                        seal.EntryId
                    )
                );
                firstBreak ??= seal.Sequence;
            }

            // strict never resynchronizes, so a chain recomputed after an edit
            // still disagrees with every checkpoint signed before the edit.
            // The honest status follows from the stored and recomputed
            // hashes when both are known.
            AuditSealStatus honest =
                item.StoredContentHash is { } evidence
                && item.RecomputedContentHash is { } actual
                && actual == seal.ContentHash
                    ? evidence == actual
                        ? AuditSealStatus.Sealed
                        : AuditSealStatus.ContentMismatch
                    : seal.Status;
            strict = AuditHashes.Link(
                chainId,
                seal.Sequence,
                strict,
                content,
                honest
            );
            linked = AuditHashes.IsHash(seal.ChainHash)
                ? seal.ChainHash
                : strict;
            if (
                signed.TryGetValue(
                    seal.Sequence,
                    out List<AuditCheckpoint>? here
                )
            )
            {
                bool matches = here.All(checkpoint =>
                    checkpoint.ChainHash == strict
                );
                if (matches)
                {
                    lastValidCheckpoint = seal.Sequence;
                }
                else
                {
                    issues.Add(
                        new(
                            AuditVerificationIssueKind.CheckpointMismatch,
                            seal.Sequence
                        )
                    );
                    firstBreak ??= seal.Sequence;
                }
            }
            checkedCount++;
            expected = seal.Sequence + 1;
        }
        long last = expected - 1;
        var truncated = new SortedSet<long>(
            signed.Keys.Where(item => item > last)
        );
        long? headSequence =
            options.Head is { } given && given.ChainId == chainId
                ? given.Sequence
                : null;
        if (!openEnded)
        {
            // A range names its end: entries short of the head are missing.
            if (headSequence is { } known && Math.Min(to, known) > last)
            {
                truncated.Add(Math.Min(to, known));
            }
            // An anchor past the range proves the chain reached it; past the
            // head (or, without a head, past the last entry) the tail was
            // removed. Only anchors count: a checkpoint read from the source
            // may have been signed after the head was read. Signatures are
            // checked only here, so the cost stays bounded by the anchors.
            // Anchors inside the range were checked above.
            long end = Math.Max(last, headSequence ?? last);
            foreach (
                AuditCheckpoint checkpoint in options.TrustedCheckpoints.Where(
                    item =>
                        item.ChainId == chainId
                        && item.Sequence > to
                        && item.Sequence > end
                )
            )
            {
                if (SignatureValid(checkpoint, keys))
                {
                    truncated.Add(checkpoint.Sequence);
                }
                else
                {
                    issues.Add(
                        new(
                            AuditVerificationIssueKind.CheckpointSignatureInvalid,
                            checkpoint.Sequence
                        )
                    );
                }
            }
        }
        foreach (long sequence in truncated)
        {
            issues.Add(new(AuditVerificationIssueKind.Truncated, sequence));
        }
        if (
            origin is not null
            && options.Head is { } retiredHead
            && retiredHead.ChainId == chainId
        )
        {
            // A head behind the origin contradicts it; a fully retired chain
            // ends at the origin, whose hash the head must still carry.
            if (retiredHead.Sequence < origin.ThroughSequence)
            {
                issues.Add(
                    new(
                        AuditVerificationIssueKind.RetirementInvalid,
                        retiredHead.Sequence
                    )
                );
            }
            else if (
                retiredHead.Sequence == origin.ThroughSequence
                && last < from
                && retiredHead.ChainHash != origin.ThroughChainHash
            )
            {
                issues.Add(
                    new(
                        AuditVerificationIssueKind.HeadMismatch,
                        retiredHead.Sequence
                    )
                );
            }
        }
        if (openEnded && options.Head is { } head && head.ChainId == chainId)
        {
            if (head.Sequence > last)
            {
                issues.Add(
                    new(AuditVerificationIssueKind.Truncated, head.Sequence)
                );
            }
            else if (
                head.Sequence == last
                && last >= from
                && head.ChainHash != linked
            )
            {
                issues.Add(
                    new(AuditVerificationIssueKind.HeadMismatch, head.Sequence)
                );
            }
        }
        var report = new AuditVerificationReport(
            chainId,
            from,
            last,
            checkedCount,
            verified,
            Math.Max(0, last - lastValidCheckpoint),
            issues.Kept()
        )
        {
            IssueCounts = issues.Counts(),
            FirstBreak = firstBreak,
            RetiredThrough = origin?.ThroughSequence,
            RetirementPending = pending,
            AnchorsRetired = anchorsRetired,
        };
        if (!report.IsValid)
        {
            CountFailure(options);
        }
        // A range ending at the origin still checks the retirement and the
        // checkpoint at its sequence; one ending before it checks nothing,
        // which a reader of IsValid alone must not take for a valid range.
        // Not an integrity issue, so it is added after the metric.
        if (origin is not null && !openEnded && to < origin.ThroughSequence)
        {
            report = With(
                report,
                new(AuditVerificationIssueKind.RangeRetired, to),
                options.MaximumIssues
            );
        }
        return report;
    }

    // Signature with the retention keys, the signed checkpoint at the
    // origin, and the class's minimum retention between its signed time and
    // the attested retirement time, which is not in the future.
    private bool OriginHolds(
        AuditRetirement origin,
        string chainId,
        IReadOnlyList<AuditCheckpoint> checkpoints,
        IReadOnlyList<AuditPublicKey> keys,
        AuditVerificationOptions options
    )
    {
        if (
            origin.ChainId != chainId
            || !AuditRetirements.SignatureValid(origin, options.RetentionKeys)
            || AuditRetirements.RetentionClass(chainId)
                is not { } retentionClass
            || !options.MinimumRetention.TryGetValue(
                retentionClass,
                out TimeSpan minimum
            )
            || minimum < TimeSpan.Zero
            || origin.RetiredUtcTicks > _clock.GetUtcNow().UtcTicks
            || origin.CheckpointCreatedUtcTicks
                > origin.RetiredUtcTicks - minimum.Ticks
        )
        {
            return false;
        }
        AuditCheckpoint[] atOrigin =
        [
            .. checkpoints
                .Concat(options.TrustedCheckpoints)
                .Where(item =>
                    item.ChainId == chainId
                    && item.Sequence == origin.ThroughSequence
                ),
        ];
        return atOrigin.Any(item =>
                item.Id == origin.CheckpointId
                && item.CreatedUtcTicks == origin.CheckpointCreatedUtcTicks
                && item.ChainHash == origin.ThroughChainHash
                && SignatureValid(item, keys)
            )
            && atOrigin.All(item => item.ChainHash == origin.ThroughChainHash);
    }

    private static AuditVerificationReport Failed(
        AuditVerificationReport report,
        AuditVerificationIssue issue,
        AuditVerificationOptions options
    )
    {
        // Counted once per report, on its first integrity issue.
        if (
            (
                report.IssueCounts?.Keys
                ?? report.Issues.Select(item => item.Kind)
            ).All(kind =>
                kind
                    is AuditVerificationIssueKind.Unauthenticated
                        or AuditVerificationIssueKind.RetirementUnattested
                        or AuditVerificationIssueKind.RangeRetired
            )
        )
        {
            CountFailure(options);
        }
        return With(report, issue, options.MaximumIssues);
    }

    private static void CountFailure(AuditVerificationOptions options)
    {
        if (options.Failure is { } told)
        {
            told();
        }
        else
        {
            AuditMetrics.VerificationFailures.Add(1);
        }
    }

    private static AuditVerificationReport With(
        AuditVerificationReport report,
        AuditVerificationIssue issue,
        int? keep
    ) =>
        report with
        {
            Issues =
                report.Issues.Length < (keep ?? int.MaxValue)
                    ? report.Issues.Add(issue)
                    : report.Issues,
            IssueCounts = report.IssueCounts?.SetItem(
                issue.Kind,
                report.IssueCounts.GetValueOrDefault(issue.Kind) + 1
            ),
        };

    private static AuditVerificationReport Cut(
        AuditVerificationReport report,
        int keep
    ) =>
        report with
        {
            Issues =
                report.Issues.Length > keep
                    ? [.. report.Issues.Take(keep)]
                    : report.Issues,
            IssueCounts = report
                .Issues.GroupBy(issue => issue.Kind)
                .ToImmutableDictionary(
                    group => group.Key,
                    group => group.LongCount()
                ),
        };

    // A range is authentic only when a trusted signature covers its last
    // sequence. Without entries that is the one before its start, which a
    // chain with nothing sealed does not have; any other issue says more.
    // Entries that wait for their seal will follow that sequence, so a range
    // without an end is not authentic with them.
    private static AuditVerificationReport Authenticated(
        AuditVerificationReport report,
        bool openEnded,
        int? keep
    ) =>
        (report.UnsignedTail > 0 || report.CheckpointsVerified == 0)
            && (report.LastSequence >= report.FromSequence || report.IsValid)
        || openEnded && report.Waiting > 0
            ? With(
                report,
                new(
                    AuditVerificationIssueKind.Unauthenticated,
                    report.LastSequence
                ),
                keep
            )
            : report;

    // Entries precede their seal in the bundle; a seal without the entry just
    // before it is reported as a missing entry. What no seal or signature
    // covers goes to uncovered.
    private static async IAsyncEnumerable<AuditChainItem> BundleItemsAsync(
        Stream bundle,
        IAuditContentHasher hasher,
        AuditBundleManifest manifest,
        List<AuditVerificationIssue> uncovered,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        JsonElement? entry = null;
        int manifests = 0;
        await foreach (
            JsonElement line in AuditBundleFormat.ReadLinesAsync(
                bundle,
                cancellationToken
            )
        )
        {
            switch (line.GetProperty("type").GetString())
            {
                case "entry":
                    Unsealed(entry);
                    _ = line.GetProperty("content");
                    entry = line;
                    continue;
                case "seal":
                    break;
                case "checkpoint":
                    AuditCheckpoint checkpoint =
                        AuditBundleFormat.ReadCheckpoint(line);
                    if (
                        !AuditBundleCover.Checkpoint(line, checkpoint, manifest)
                    )
                    {
                        Uncovered(checkpoint.Sequence, null);
                    }
                    continue;
                case "manifest" when ++manifests == 1:
                    continue;
                default:
                    Uncovered(null, null);
                    continue;
            }
            AuditSeal seal = AuditBundleFormat.ReadSeal(line);
            JsonElement? content =
                entry?.GetProperty("content") is { } candidate
                && candidate.GetProperty("id").GetString()
                    == seal.EntryId.ToString("D")
                    ? candidate
                    : null;
            if (content is null)
            {
                Unsealed(entry);
            }
            string? recomputed = null;
            bool covered =
                AuditBundleCover.Seal(line)
                && !(seal.Sequence <= manifest.Origin?.ThroughSequence);
            if (content is { } present)
            {
                try
                {
                    recomputed = hasher.Compute(present);
                    // An altered entry is reported for its hash.
                    covered &=
                        recomputed != seal.ContentHash
                        || AuditBundleCover.Entry(entry!.Value, hasher.Stream);
                }
                catch (Exception error)
                    when (error
                            is KeyNotFoundException
                                or FormatException
                                or InvalidOperationException
                                or JsonException
                                or AuditException
                    )
                {
                    recomputed = new string('0', 64);
                }
            }
            entry = null;
            if (!covered)
            {
                Uncovered(seal.Sequence, seal.EntryId);
            }
            yield return new AuditChainItem(seal)
            {
                StoredContentHash =
                    content is { } entryContent
                    && entryContent.TryGetProperty(
                        "contentHash",
                        out JsonElement stored
                    )
                    && stored.ValueKind == JsonValueKind.String
                        ? stored.GetString()
                        : null,
                RecomputedContentHash = recomputed,
                Content = content,
            };
        }
        Unsealed(entry);

        void Unsealed(JsonElement? line)
        {
            if (line is { } unsealed)
            {
                Uncovered(
                    null,
                    unsealed
                        .GetProperty("content")
                        .TryGetProperty("id", out JsonElement id)
                    && id.ValueKind == JsonValueKind.String
                    && Guid.TryParse(id.GetString(), out Guid value)
                        ? value
                        : null
                );
            }
        }

        void Uncovered(long? sequence, Guid? entryId) =>
            uncovered.Add(
                new(
                    AuditVerificationIssueKind.ContentAltered,
                    sequence,
                    entryId
                )
            );
    }

    // Holds the first issues up to the limit and counts all of them.
    private sealed class IssueCollector(int? keep)
    {
        private readonly ImmutableArray<AuditVerificationIssue>.Builder _issues =
            ImmutableArray.CreateBuilder<AuditVerificationIssue>();
        private readonly Dictionary<AuditVerificationIssueKind, long>? _counts =
            keep is null ? null : [];

        public void Add(AuditVerificationIssue issue)
        {
            if (_issues.Count < (keep ?? int.MaxValue))
            {
                _issues.Add(issue);
            }
            _counts?[issue.Kind] = _counts.GetValueOrDefault(issue.Kind) + 1;
        }

        public ImmutableArray<AuditVerificationIssue> Kept() =>
            _issues.ToImmutable();

        public ImmutableDictionary<
            AuditVerificationIssueKind,
            long
        >? Counts() => _counts?.ToImmutableDictionary();
    }
}
