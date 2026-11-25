using System.Buffers.Text;
using System.Collections.Immutable;
using System.Runtime.CompilerServices;
using System.Text.Json;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

public enum AuditVerificationIssueKind
{
    /// <summary>A sequence number is missing (deleted seal).</summary>
    SequenceGap = 1,

    /// <summary>A seal points to an entry that no longer exists.</summary>
    MissingEntry = 2,

    /// <summary>The entry recomputes to a hash other than the sealed one (edited after sealing).</summary>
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
    /// unsigned tail, no verified checkpoint, or (bundles) no trusted keys
    /// given. The range is consistent, but someone with database write
    /// access could have rewritten it and deleted the checkpoints that would
    /// show it; only checkpoints kept outside the database (anchors) bound
    /// that.
    /// </summary>
    Unauthenticated = 10,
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
}

/// <summary>
/// Recomputes content hashes, chain hashes and sequence density, checks every
/// checkpoint signature and its chain hash, and reports every problem.
/// </summary>
public sealed class AuditChainVerifier
{
    private readonly ImmutableArray<IAuditContentHasher> _hashers;

    public AuditChainVerifier(IEnumerable<IAuditContentHasher> hashers)
    {
        ArgumentNullException.ThrowIfNull(hashers);
        _hashers =
        [
            new AuditRecordContentHasher(),
            new AccessAuditContentHasher(),
            .. hashers,
        ];
    }

    public async Task<AuditVerificationReport> VerifySourceAsync(
        IAuditChainSource source,
        string chainId,
        IReadOnlyList<AuditPublicKey> keys,
        AuditVerificationOptions? options = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(source);
        options ??= new AuditVerificationOptions();
        AuditChainHead? head = options.Head
            ?? await source.ReadHeadAsync(chainId, cancellationToken);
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
        AuditVerificationReport report = await VerifyAsync(
            chainId,
            source.ReadSealedAsync(
                chainId,
                options.FromSequence,
                options.ToSequence ?? long.MaxValue,
                cancellationToken
            ),
            checkpoints,
            keys,
            options with
            {
                Head = head,
            },
            cancellationToken
        );
        return Authenticated(report, trusted: true);
    }

    /// <summary>
    /// Verifies an export bundle (JSON Lines) without the database. The stream
    /// must be seekable: the first pass reads checkpoints and the manifest,
    /// the second verifies entries in constant memory. Without trustedKeys the
    /// manifest's keys are used, which proves consistency, not origin, so the
    /// report is never valid. Entries that end before the manifest's
    /// toSequence, or before a trusted checkpoint of the chain (whatever the
    /// manifest's range), are Truncated. A bundle without entries is never
    /// valid.
    /// </summary>
    public async Task<AuditVerificationReport> VerifyBundleAsync(
        Stream bundle,
        IReadOnlyList<AuditPublicKey>? trustedKeys = null,
        ImmutableArray<AuditCheckpoint> trustedCheckpoints = default,
        CancellationToken cancellationToken = default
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
        await foreach (
            JsonElement line in AuditBundleFormat.ReadLinesAsync(
                bundle,
                cancellationToken
            )
        )
        {
            switch (line.GetProperty("type").GetString())
            {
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
        AuditVerificationReport report = await VerifyAsync(
            manifest.ChainId,
            BundleItemsAsync(bundle, hasher, cancellationToken),
            checkpoints,
            trustedKeys ?? manifest.PublicKeys,
            new AuditVerificationOptions
            {
                FromSequence = manifest.FromSequence,
                ToSequence = manifest.ToSequence,
                TrustedCheckpoints = trustedCheckpoints.IsDefault
                    ? []
                    : trustedCheckpoints,
            },
            cancellationToken
        );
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
                new(AuditVerificationIssueKind.Truncated, declared)
            );
        }
        // Manifest keys travel with the bundle, so they prove nothing, and a
        // bundle without entries has nothing a signature could cover.
        return
            trustedKeys is not null
            && report.LastSequence >= report.FromSequence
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
    }

    public async Task<AuditVerificationReport> VerifyAsync(
        string chainId,
        IAsyncEnumerable<AuditChainItem> items,
        IReadOnlyList<AuditCheckpoint> checkpoints,
        IReadOnlyList<AuditPublicKey> keys,
        AuditVerificationOptions options,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(checkpoints);
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(options);
        ImmutableArray<AuditVerificationIssue>.Builder issues =
            ImmutableArray.CreateBuilder<AuditVerificationIssue>();
        long from = Math.Max(1, options.FromSequence);
        long to = options.ToSequence ?? long.MaxValue;
        bool openEnded = options.ToSequence is null;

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
        // else the first seal's PreviousHash.
        string? strict =
            from == 1 ? AuditHashes.Genesis(chainId)
            : signed.TryGetValue(from - 1, out List<AuditCheckpoint>? origin)
                ? origin[0].ChainHash
            : null;
        string? linked = strict;
        long expected = from;
        long checkedCount = 0;
        long? firstBreak = null;
        long lastValidCheckpoint = signed.ContainsKey(from - 1) ? from - 1 : 0;
        await foreach (
            AuditChainItem item in items.WithCancellation(cancellationToken)
        )
        {
            AuditSeal seal = item.Seal;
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
            issues.ToImmutable()
        )
        {
            FirstBreak = firstBreak,
        };
        if (!report.IsValid)
        {
            AuditMetrics.VerificationFailures.Add(1);
        }
        return report;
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

    internal static string Encode(byte[] signature) =>
        Base64Url.EncodeToString(signature);

    private static AuditVerificationReport Failed(
        AuditVerificationReport report,
        AuditVerificationIssue issue
    )
    {
        if (report.IsValid)
        {
            AuditMetrics.VerificationFailures.Add(1);
        }
        return report with { Issues = report.Issues.Add(issue) };
    }

    // A range is authentic only when a trusted signature covers its last
    // sequence.
    private static AuditVerificationReport Authenticated(
        AuditVerificationReport report,
        bool trusted
    ) =>
        report.LastSequence >= report.FromSequence
        && (
            !trusted
            || report.UnsignedTail > 0
            || report.CheckpointsVerified == 0
        )
            ? report with
            {
                Issues = report.Issues.Add(
                    new(
                        AuditVerificationIssueKind.Unauthenticated,
                        report.LastSequence
                    )
                ),
            }
            : report;

    // Entries precede their seal in the bundle; a seal without the entry just
    // before it is reported as a missing entry.
    private static async IAsyncEnumerable<AuditChainItem> BundleItemsAsync(
        Stream bundle,
        IAuditContentHasher hasher,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        JsonElement? entry = null;
        await foreach (
            JsonElement line in AuditBundleFormat.ReadLinesAsync(
                bundle,
                cancellationToken
            )
        )
        {
            string? type = line.GetProperty("type").GetString();
            if (type == "entry")
            {
                entry = line.GetProperty("content");
            }
            else if (type == "seal")
            {
                AuditSeal seal = AuditBundleFormat.ReadSeal(line);
                JsonElement? content =
                    entry is { } candidate
                    && candidate.GetProperty("id").GetString()
                        == seal.EntryId.ToString("D")
                        ? candidate
                        : null;
                entry = null;
                string? recomputed = null;
                if (content is { } present)
                {
                    try
                    {
                        recomputed = hasher.Compute(present);
                    }
                    catch (Exception error)
                        when (error
                                is KeyNotFoundException
                                    or FormatException
                                    or InvalidOperationException
                                    or AuditException
                        )
                    {
                        recomputed = new string('0', 64);
                    }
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
        }
    }
}
