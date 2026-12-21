using System.Collections.Concurrent;
using System.Diagnostics;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

public sealed class AuditSealerSettings
{
    public int BatchSize { get; set; } = 500;

    public TimeSpan LeaseDuration { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>A checkpoint after this many sealed entries...</summary>
    public long CheckpointEvery { get; set; } = 10_000;

    /// <summary>...or after this interval when at least one entry was sealed since the last one.</summary>
    public TimeSpan CheckpointInterval { get; set; } = TimeSpan.FromHours(1);

    public bool IsValid() =>
        BatchSize is >= 1 and <= 5000
        && LeaseDuration >= TimeSpan.FromSeconds(1)
        && CheckpointEvery >= 1
        && CheckpointInterval > TimeSpan.Zero;
}

/// <summary>
/// Seals one chain of any IAuditChainSource: lease, read pending in
/// commit-visible order, recompute each content hash, link, commit with the
/// head CAS, then checkpoint when due. The last checkpoint's signature is
/// checked against the signer's keys and the verification keys, so a signer
/// that lists only its current key still continues a chain signed before a
/// rotation.
/// </summary>
public sealed class AuditChainSealer(
    AuditSealerSettings settings,
    IAuditCheckpointSigner? signer,
    IEnumerable<IAuditCheckpointAnchor> anchors,
    TimeProvider clock,
    IEnumerable<AuditPublicKey>? verificationKeys = null
)
{
    // The lease owner prefix of a closed chain; no sealer may use it, or it
    // could release the closed head and seal the chain again.
    internal const string ClosedOwner = "tasselli:closed";

    private readonly IAuditCheckpointAnchor[] _anchors = [.. anchors];
    private readonly AuditPublicKey[] _verificationKeys =
    [
        .. verificationKeys ?? [],
    ];

    // Chains whose head was refused, with the time of the next attempt: a
    // refused chain is not rescanned on every pass. Keyed by database and
    // chain id, since an unprefixed legacy chain id such as Records:default
    // exists in several tenant databases: a tenant database is its index and
    // a sealing target the negative number of TargetDatabase. A source a
    // caller supplies has no entry: its database is not known.
    private readonly ConcurrentDictionary<
        (int Database, string Chain),
        long
    > _refused = new();

    // The newest checkpoint this sealer saw per database and chain: while it
    // says nothing is due, a sealed batch reads neither the head nor the
    // checkpoint. Another node's checkpoint only postpones the due time, and
    // a due answer is read again before anything is signed. A scan never
    // trusts it, so it finds a checkpoint deleted since, and a source a
    // caller supplies has none: its database is not known.
    private readonly ConcurrentDictionary<
        (int Database, string Chain),
        CheckpointMark
    > _known = new();

    internal bool Anchored => _anchors.Length > 0;

    /// <summary>
    /// Seals batches until the chain has no pending entry or the lease is
    /// lost. Returns the number of entries sealed.
    /// </summary>
    public Task<long> SealAsync(
        IAuditChainSource source,
        string chainId,
        string owner,
        CancellationToken cancellationToken
    ) => SealAsync(source, chainId, owner, null, cancellationToken);

    /// <summary>Signs a checkpoint at the head when due; returns it, or null.</summary>
    public Task<AuditCheckpoint?> CheckpointAsync(
        IAuditChainSource source,
        string chainId,
        CancellationToken cancellationToken
    ) => CheckpointAsync(source, chainId, null, cancellationToken);

    // The database key of a registered sealing target, apart from the
    // indexes of the tenant databases.
    internal static int TargetDatabase(int position) => -1 - position;

    internal async Task<long> SealAsync(
        IAuditChainSource source,
        string chainId,
        string owner,
        int? database,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(source);
        RequireOwner(owner);
        long total = 0;
        int batches = 0;
        // A refused chain is verified once per call, whatever its source.
        bool refused = false;
        // Started once a batch is found, so an idle pass leaves no span.
        Activity? activity = null;
        try
        {
            while (true)
            {
                long now = clock.GetUtcNow().UtcTicks;
                AuditChainHead? head = await source.TryLeaseAsync(
                    chainId,
                    owner,
                    now,
                    now + settings.LeaseDuration.Ticks,
                    cancellationToken
                );
                if (head is null)
                {
                    return total;
                }
                long headSequence = head.Sequence;
                IReadOnlyList<AuditChainCandidate> batch =
                    await source.ReadPendingAsync(
                        chainId,
                        settings.BatchSize,
                        cancellationToken
                    );
                if (batch.Count > 0)
                {
                    activity ??= AuditActivities.Source.StartActivity(
                        AuditActivities.Seal
                    );
                    batches++;
                    List<AuditSeal> seals = Link(head, batch, now);
                    if (
                        !await source.CommitAsync(
                            head,
                            owner,
                            seals,
                            cancellationToken
                        )
                    )
                    {
                        return total;
                    }
                    total += seals.Count;
                    headSequence = seals[^1].Sequence;
                    AuditMetrics.ContentMismatches.Add(
                        seals.Count(seal =>
                            seal.Status == AuditSealStatus.ContentMismatch
                        )
                    );
                    foreach (AuditChainCandidate item in batch)
                    {
                        AuditMetrics.SealLag.Record(
                            TimeSpan
                                .FromTicks(
                                    Math.Max(0, now - item.RecordedUtcTicks)
                                )
                                .TotalSeconds
                        );
                    }
                }
                if (!refused)
                {
                    await CheckpointAsync(
                        source,
                        chainId,
                        database,
                        false,
                        headSequence,
                        () => refused = true,
                        cancellationToken
                    );
                }
                if (batch.Count < settings.BatchSize)
                {
                    return total;
                }
            }
        }
        catch (Exception error) when (AuditActivities.Fail(activity, error))
        {
            throw;
        }
        finally
        {
            try
            {
                await source.ReleaseAsync(
                    chainId,
                    owner,
                    CancellationToken.None
                );
            }
            finally
            {
                if (activity is not null)
                {
                    activity.SetTag("tasselli.audit.sealed", total);
                    activity.SetTag("tasselli.audit.batches", batches);
                    activity.Dispose();
                }
            }
        }
    }

    internal Task<AuditCheckpoint?> CheckpointAsync(
        IAuditChainSource source,
        string chainId,
        int? database,
        CancellationToken cancellationToken
    ) =>
        CheckpointAsync(
            source,
            chainId,
            database,
            false,
            null,
            null,
            cancellationToken
        );

    // For a scan: refused is called when this call refused the chain.
    internal Task<AuditCheckpoint?> CheckpointAsync(
        IAuditChainSource source,
        string chainId,
        int database,
        Action refused,
        CancellationToken cancellationToken
    ) =>
        CheckpointAsync(
            source,
            chainId,
            database,
            false,
            null,
            refused,
            cancellationToken
        );

    // The refused chains of a database that are not due another attempt.
    internal IEnumerable<string> Held(int database)
    {
        long now = clock.GetUtcNow().UtcTicks;
        return _refused
            .Where(item => item.Key.Database == database && now < item.Value)
            .Select(item => item.Key.Chain);
    }

    // The checkpoint that closes a legacy chain: signed at the head whatever
    // the due rule, or the last one when it already covers the head, and
    // anchored when it has no receipt yet. Null when none can be signed.
    internal Task<AuditCheckpoint?> FinalCheckpointAsync(
        IAuditChainSource source,
        string chainId,
        short database,
        CancellationToken cancellationToken
    ) =>
        CheckpointAsync(
            source,
            chainId,
            database,
            true,
            null,
            null,
            cancellationToken
        );

    internal static void RequireOwner(string owner)
    {
        ArgumentException.ThrowIfNullOrEmpty(owner);
        if (owner.StartsWith(ClosedOwner, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "The owner prefix tasselli:closed is reserved for closed chains.",
                nameof(owner)
            );
        }
    }

    private async Task<AuditCheckpoint?> CheckpointAsync(
        IAuditChainSource source,
        string chainId,
        int? database,
        bool final,
        long? knownHead,
        Action? refused,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(source);
        if (signer is null)
        {
            return null;
        }
        long now = clock.GetUtcNow().UtcTicks;
        (int Database, string Chain) key = (database ?? 0, chainId);
        // The caller holds the lease and just sealed up to knownHead.
        if (
            database is not null
            && knownHead is { } sealedTo
            && _known.TryGetValue(key, out CheckpointMark? mark)
            && !DueAt(mark, sealedTo, now)
        )
        {
            return null;
        }
        AuditChainHead? head = await source.ReadHeadAsync(
            chainId,
            cancellationToken
        );
        if (head is null || head.Sequence == 0)
        {
            return null;
        }
        AuditCheckpoint? last = await source.LastCheckpointAsync(
            chainId,
            cancellationToken
        );
        if (last is null)
        {
            _known.TryRemove(key, out _);
        }
        else if (database is not null)
        {
            _known[key] = new CheckpointMark(
                last.Sequence,
                last.CreatedUtcTicks
            );
        }
        long since = head.Sequence - (last?.Sequence ?? 0);
        if (final && last is not null && since == 0)
        {
            if (
                !AuditChainVerifier.SignatureValid(
                    last,
                    [.. signer.PublicKeys, .. _verificationKeys]
                )
            )
            {
                return null;
            }
            return last.ExternalReceipt is null
                ? await AnchorAsync(
                    source,
                    last,
                    (short?)database,
                    cancellationToken
                )
                : last;
        }
        bool due =
            since >= settings.CheckpointEvery
            || since > 0
                && (
                    final
                    || now - (last?.CreatedUtcTicks ?? 0)
                        >= settings.CheckpointInterval.Ticks
                );
        if (
            !due
            || database is not null
                && _refused.TryGetValue(key, out long retry)
                && now < retry
        )
        {
            return null;
        }
        // A key signs only inside its validity, or verification would
        // reject the checkpoint; with none valid the checkpoint waits.
        if (
            signer.SigningKeyId(new DateTimeOffset(now, TimeSpan.Zero))
            is not { } keyId
        )
        {
            AuditMetrics.CheckpointsSkipped.Add(1);
            return null;
        }
        // Never sign a head that does not follow from the last signed
        // checkpoint: a chain rewritten after it stays unsigned and is
        // reported, instead of being signed as if it were history.
        if (!await FollowsAsync(source, head, last, cancellationToken))
        {
            AuditMetrics.CheckpointsRefused.Add(1);
            if (database is not null)
            {
                _refused[key] = now + settings.CheckpointInterval.Ticks;
            }
            refused?.Invoke();
            return null;
        }
        if (database is not null)
        {
            _refused.TryRemove(key, out _);
        }
        // Only a checkpoint that is signed has a span.
        using Activity? activity = AuditActivities.Source.StartActivity(
            AuditActivities.Checkpoint
        );
        activity?.SetTag("tasselli.audit.final", final);
        activity?.SetTag("tasselli.audit.anchors", _anchors.Length);
        try
        {
            byte[] payload = AuditHashes.CheckpointPayload(
                chainId,
                head.Sequence,
                head.ChainHash,
                now,
                keyId,
                signer.Algorithm
            );
            byte[] signature = await signer.SignAsync(
                keyId,
                payload,
                cancellationToken
            );
            var checkpoint = new AuditCheckpoint(
                Guid.CreateVersion7(),
                chainId,
                head.Sequence,
                head.ChainHash,
                now,
                keyId,
                signer.Algorithm,
                AuditChainVerifier.Encode(signature)
            );
            if (!await source.AddCheckpointAsync(checkpoint, cancellationToken))
            {
                // Another sealer signed this head first; a close reuses its one.
                activity?.SetTag("tasselli.audit.written", false);
                return final
                    ? await CheckpointAsync(
                        source,
                        chainId,
                        database,
                        true,
                        null,
                        refused,
                        cancellationToken
                    )
                    : null;
            }
            activity?.SetTag("tasselli.audit.written", true);
            if (database is not null)
            {
                _known[key] = new CheckpointMark(
                    checkpoint.Sequence,
                    checkpoint.CreatedUtcTicks
                );
            }
            return await AnchorAsync(
                source,
                checkpoint,
                final ? (short?)database : null,
                cancellationToken
            );
        }
        catch (Exception error) when (AuditActivities.Fail(activity, error))
        {
            throw;
        }
    }

    // False only when the remembered checkpoint proves that none is due at
    // this head: a head behind it means the database was replaced, so the
    // checkpoint is read again.
    private bool DueAt(CheckpointMark mark, long head, long now) =>
        head < mark.Sequence
        || head - mark.Sequence >= settings.CheckpointEvery
        || head > mark.Sequence
            && now - mark.CreatedUtcTicks >= settings.CheckpointInterval.Ticks;

    // A legacy chain's final checkpoint names the database it closes in, so
    // an anchor can record the index with its receipt.
    private async Task<AuditCheckpoint> AnchorAsync(
        IAuditChainSource source,
        AuditCheckpoint checkpoint,
        short? database,
        CancellationToken cancellationToken
    )
    {
        foreach (IAuditCheckpointAnchor anchor in _anchors)
        {
            try
            {
                string? receipt = database is { } index
                    ? await anchor.AnchorAsync(
                        checkpoint,
                        index,
                        cancellationToken
                    )
                    : await anchor.AnchorAsync(checkpoint, cancellationToken);
                if (receipt is not null)
                {
                    await source.SetCheckpointReceiptAsync(
                        checkpoint.Id,
                        receipt,
                        cancellationToken
                    );
                    checkpoint = checkpoint with { ExternalReceipt = receipt };
                }
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                // The checkpoint stands; the anchor is retried by nothing and
                // the failure is counted for an alert.
                AuditMetrics.ObserverFailures.Add(1);
            }
        }
        return checkpoint;
    }

    private async Task<bool> FollowsAsync(
        IAuditChainSource source,
        AuditChainHead head,
        AuditCheckpoint? last,
        CancellationToken cancellationToken
    )
    {
        if (
            last is not null
            && (
                last.Sequence > head.Sequence
                || !AuditChainVerifier.SignatureValid(
                    last,
                    [.. signer!.PublicKeys, .. _verificationKeys]
                )
            )
        )
        {
            return false;
        }
        string previous = last?.ChainHash ?? AuditHashes.Genesis(head.ChainId);
        long expected = (last?.Sequence ?? 0) + 1;
        await foreach (
            AuditChainItem item in source.ReadHashesAsync(
                head.ChainId,
                expected,
                head.Sequence,
                cancellationToken
            )
        )
        {
            AuditSeal seal = item.Seal;
            if (
                seal.Sequence != expected
                || seal.PreviousHash != previous
                || item.RecomputedContentHash != seal.ContentHash
                || !AuditHashes.IsHash(seal.ContentHash)
                || AuditHashes.Link(
                    head.ChainId,
                    seal.Sequence,
                    previous,
                    seal.ContentHash,
                    seal.Status
                ) != seal.ChainHash
            )
            {
                return false;
            }
            previous = seal.ChainHash;
            expected++;
        }
        return expected == head.Sequence + 1 && previous == head.ChainHash;
    }

    private static List<AuditSeal> Link(
        AuditChainHead head,
        IReadOnlyList<AuditChainCandidate> batch,
        long now
    )
    {
        var seals = new List<AuditSeal>(batch.Count);
        string previous = head.ChainHash;
        long sequence = head.Sequence;
        foreach (AuditChainCandidate item in batch)
        {
            sequence++;
            AuditSealStatus status =
                item.StoredContentHash == item.RecomputedContentHash
                    ? AuditSealStatus.Sealed
                    : AuditSealStatus.ContentMismatch;
            string chainHash = AuditHashes.Link(
                head.ChainId,
                sequence,
                previous,
                item.RecomputedContentHash,
                status
            );
            seals.Add(
                new AuditSeal(
                    item.EntryId,
                    head.ChainId,
                    sequence,
                    previous,
                    item.RecomputedContentHash,
                    chainHash,
                    status,
                    now
                )
            );
            previous = chainHash;
        }
        return seals;
    }
}

internal sealed record CheckpointMark(long Sequence, long CreatedUtcTicks);
