using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing.EntityFrameworkCore;

/// <summary>
/// The Records stream over the 6.1 tables of TContext. Every write is a
/// conditional statement or a unique insert, so several sealers on several
/// nodes can share the tables; contexts come from the given factory, which
/// for the sealer should connect as the sealer database principal.
/// </summary>
public sealed class EfRecordsChainSource<TContext>
    : IAuditChainSource,
        IAuditHashSource,
        IAuditPendingSource,
        IAuditChainListSource,
        IAuditRetirementMapping
    where TContext : DbContext
{
    private const int PageSize = 500;

    private readonly Func<CancellationToken, ValueTask<DbContext>> _open;

    public AuditStream Stream => AuditStream.Records;

    public EfRecordsChainSource(IDbContextFactory<TContext> factory)
    {
        ArgumentNullException.ThrowIfNull(factory);
        _open = async cancellationToken =>
            await factory.CreateDbContextAsync(cancellationToken);
    }

    /// <summary>
    /// Opens every context through open, for example a tenant database
    /// router's OpenAsync with the Sealer role. The context only needs the
    /// audit tables mapped, whatever its type.
    /// </summary>
    public EfRecordsChainSource(
        Func<CancellationToken, ValueTask<DbContext>> open
    )
    {
        ArgumentNullException.ThrowIfNull(open);
        _open = open;
    }

    public async Task<IReadOnlyList<string>> ListPendingChainsAsync(
        int limit,
        CancellationToken cancellationToken
    ) =>
        [
            .. (await ListPendingAsync(limit, [], cancellationToken)).Select(
                chain => chain.ChainId
            ),
        ];

    Task<IReadOnlyList<AuditPendingChain>> IAuditPendingSource.ListPendingAsync(
        int limit,
        IReadOnlyCollection<string> excluded,
        CancellationToken cancellationToken
    ) => ListPendingAsync(limit, excluded, cancellationToken);

    async Task<AuditPendingCount> IAuditPendingSource.CountPendingAsync(
        string chainId,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        return await Pending(context)
            .Where(row => row.ChainId == chainId)
            .GroupBy(row => row.ChainId)
            .Select(group => new AuditPendingCount(
                group.LongCount(),
                group.Min(row => row.RecordedUtcTicks)
            ))
            .SingleOrDefaultAsync(cancellationToken);
    }

    // One statement, so the parts of a row are of one moment. The union and
    // the order run in the database, whose collation the cursor follows.
    async Task<IReadOnlyList<AuditChainState>?> IAuditChainListSource.ListChainsAsync(
        string? after,
        int limit,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        if (!MapsTables(context.Model))
        {
            return null;
        }
        IQueryable<AuditChainHeadRecord> heads =
            context.Set<AuditChainHeadRecord>();
        IQueryable<AuditCheckpointRecord> checkpoints =
            context.Set<AuditCheckpointRecord>();
        IQueryable<AuditSealRecord> seals = context.Set<AuditSealRecord>();
        IQueryable<AuditPendingRecord> pending = Pending(context);
        if (after is not null)
        {
            heads = heads.Where(head => head.ChainId.CompareTo(after) > 0);
            pending = pending.Where(row => row.ChainId.CompareTo(after) > 0);
        }
        return await heads
            .Select(head => new
            {
                head.ChainId,
                Sequence = (long?)head.Sequence,
                Waiting = 0L,
            })
            .Concat(
                pending
                    .GroupBy(row => row.ChainId)
                    .Select(group => new
                    {
                        ChainId = group.Key,
                        Sequence = (long?)null,
                        Waiting = group.LongCount(),
                    })
            )
            .GroupBy(row => row.ChainId)
            .Select(group => new
            {
                ChainId = group.Key,
                Sequence = group.Max(row => row.Sequence),
                Waiting = group.Max(row => row.Waiting),
            })
            .OrderBy(row => row.ChainId)
            .Take(limit)
            .Select(row => new AuditChainState(
                row.ChainId,
                row.Sequence,
                row.Waiting,
                checkpoints
                    .Where(checkpoint => checkpoint.ChainId == row.ChainId)
                    .Max(checkpoint => (long?)checkpoint.Sequence),
                checkpoints
                    .Where(checkpoint => checkpoint.ChainId == row.ChainId)
                    .OrderByDescending(checkpoint => checkpoint.Sequence)
                    .Select(checkpoint => (long?)checkpoint.CreatedUtcTicks)
                    .FirstOrDefault(),
                // Two seeks: with a default for the missing checkpoint in the
                // comparison, SQL Server reads every seal of the chain.
                checkpoints.Any(checkpoint => checkpoint.ChainId == row.ChainId)
                    ? seals
                        .Where(seal =>
                            seal.ChainId == row.ChainId
                            && seal.Sequence
                                > checkpoints
                                    .Where(checkpoint =>
                                        checkpoint.ChainId == row.ChainId
                                    )
                                    .Max(checkpoint => checkpoint.Sequence)
                        )
                        .OrderBy(seal => seal.Sequence)
                        .Select(seal => (long?)seal.SealedUtcTicks)
                        .FirstOrDefault()
                    : seals
                        .Where(seal => seal.ChainId == row.ChainId)
                        .OrderBy(seal => seal.Sequence)
                        .Select(seal => (long?)seal.SealedUtcTicks)
                        .FirstOrDefault(),
                checkpoints
                    .Where(checkpoint => checkpoint.ChainId == row.ChainId)
                    .OrderByDescending(checkpoint => checkpoint.Sequence)
                    .Select(checkpoint => checkpoint.KeyId)
                    .FirstOrDefault()
            ))
            .ToListAsync(cancellationToken);
    }

    async Task<AuditChainSums?> IAuditChainListSource.SumChainsAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        if (!MapsTables(context.Model))
        {
            return null;
        }
        IQueryable<AuditPendingRecord> pending = Pending(context);
        var waiting = await pending
            .GroupBy(_ => 1)
            .Select(group => new
            {
                Count = group.LongCount(),
                Oldest = group.Min(row => row.RecordedUtcTicks),
            })
            .SingleOrDefaultAsync(cancellationToken);
        IQueryable<AuditCheckpointRecord> checkpoints =
            context.Set<AuditCheckpointRecord>();
        IQueryable<AuditSealRecord> seals = context.Set<AuditSealRecord>();
        // The chains of the list, each with the first seal after its last
        // checkpoint. Distinct makes them a table of their own: SQL Server
        // takes no aggregate over a subquery.
        long? uncovered = await context
            .Set<AuditChainHeadRecord>()
            .Select(head => head.ChainId)
            .Union(pending.Select(row => row.ChainId))
            .Select(chainId =>
                checkpoints.Any(checkpoint => checkpoint.ChainId == chainId)
                    ? seals
                        .Where(seal =>
                            seal.ChainId == chainId
                            && seal.Sequence
                                > checkpoints
                                    .Where(checkpoint =>
                                        checkpoint.ChainId == chainId
                                    )
                                    .Max(checkpoint => checkpoint.Sequence)
                        )
                        .OrderBy(seal => seal.Sequence)
                        .Select(seal => (long?)seal.SealedUtcTicks)
                        .FirstOrDefault()
                    : seals
                        .Where(seal => seal.ChainId == chainId)
                        .OrderBy(seal => seal.Sequence)
                        .Select(seal => (long?)seal.SealedUtcTicks)
                        .FirstOrDefault()
            )
            .Distinct()
            .MinAsync(cancellationToken);
        return new(waiting?.Count ?? 0, waiting?.Oldest, uncovered);
    }

    public async Task<IReadOnlyList<string>> ListUncheckpointedChainsAsync(
        int limit,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        IQueryable<AuditCheckpointRecord> checkpoints =
            context.Set<AuditCheckpointRecord>();
        return await context
            .Set<AuditChainHeadRecord>()
            .Where(head =>
                head.Sequence > 0
                && !checkpoints.Any(checkpoint =>
                    checkpoint.ChainId == head.ChainId
                    && checkpoint.Sequence >= head.Sequence
                )
            )
            // Chains never checkpointed first, then the longest waiting.
            .Select(head => new
            {
                head.ChainId,
                Last = checkpoints
                    .Where(checkpoint => checkpoint.ChainId == head.ChainId)
                    .Max(checkpoint => (long?)checkpoint.CreatedUtcTicks),
            })
            .OrderBy(row => row.Last.HasValue)
            .ThenBy(row => row.Last)
            .ThenBy(row => row.ChainId)
            .Select(row => row.ChainId)
            .Take(limit)
            .ToListAsync(cancellationToken);
    }

    public async Task<AuditChainHead?> TryLeaseAsync(
        string chainId,
        string owner,
        long nowUtcTicks,
        long leaseUntilUtcTicks,
        CancellationToken cancellationToken
    )
    {
        AuditChainSealer.RequireOwner(owner);
        await using DbContext context = await _open(cancellationToken);
        DbSet<AuditChainHeadRecord> heads = context.Set<AuditChainHeadRecord>();
        for (int attempt = 0; attempt < 2; attempt++)
        {
            // Autocommit CAS: a free, expired or own lease is taken and the
            // version moves, so a commit planned under an older lease fails.
            int taken = await heads
                .Where(head =>
                    head.ChainId == chainId
                    && (
                        head.LeaseOwner == null
                        || head.LeaseOwner == owner
                        || head.LeaseUntilUtcTicks == null
                        || head.LeaseUntilUtcTicks <= nowUtcTicks
                    )
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(head => head.LeaseOwner, owner)
                            .SetProperty(
                                head => head.LeaseUntilUtcTicks,
                                leaseUntilUtcTicks
                            )
                            .SetProperty(
                                head => head.Version,
                                head => head.Version + 1
                            ),
                    cancellationToken
                );
            if (taken == 1)
            {
                return await ReadHeadAsync(context, chainId, cancellationToken);
            }
            if (
                await heads.AnyAsync(
                    head => head.ChainId == chainId,
                    cancellationToken
                )
            )
            {
                return null;
            }
            if (
                await context
                    .Set<AuditSealRecord>()
                    .AnyAsync(
                        seal => seal.ChainId == chainId,
                        cancellationToken
                    )
                || await context
                    .Set<AuditCheckpointRecord>()
                    .AnyAsync(
                        checkpoint => checkpoint.ChainId == chainId,
                        cancellationToken
                    )
            )
            {
                // Another sealer may have created the head and sealed since
                // it was looked for; else a new head would start the chain a
                // second time.
                if (attempt == 0)
                {
                    continue;
                }
                throw new AuditHeadMissingException(chainId);
            }
            context.Add(
                new AuditChainHeadRecord
                {
                    ChainId = chainId,
                    Sequence = 0,
                    ChainHash = AuditHashes.Genesis(chainId),
                    Version = 0,
                }
            );
            try
            {
                await context.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException)
            {
                // Another sealer created the head first; take the lease
                // through the CAS like any other.
            }
            context.ChangeTracker.Clear();
        }
        return null;
    }

    public async Task ReleaseAsync(
        string chainId,
        string owner,
        CancellationToken cancellationToken
    )
    {
        AuditChainSealer.RequireOwner(owner);
        await using DbContext context = await _open(cancellationToken);
        await context
            .Set<AuditChainHeadRecord>()
            .Where(head => head.ChainId == chainId && head.LeaseOwner == owner)
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(head => head.LeaseOwner, (string?)null)
                        .SetProperty(
                            head => head.LeaseUntilUtcTicks,
                            (long?)null
                        )
                        .SetProperty(
                            head => head.Version,
                            head => head.Version + 1
                        ),
                cancellationToken
            );
    }

    public async Task<IReadOnlyList<AuditChainCandidate>> ReadPendingAsync(
        string chainId,
        int batchSize,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        IQueryable<AuditSealRecord> seals = context.Set<AuditSealRecord>();

        // Inner join with a matching chain: a pending row pointing to a
        // missing entry, another chain or a sealed entry never enters a batch.
        IAsyncEnumerable<AuditEntryRecord> entries = context
            .Set<AuditPendingRecord>()
            .Where(pending => pending.ChainId == chainId)
            .Join(
                context.Set<AuditEntryRecord>(),
                pending => pending.EntryId,
                entry => entry.Id,
                (pending, entry) => new { pending, entry }
            )
            .Where(row =>
                row.entry.ChainId == row.pending.ChainId
                && !seals.Any(seal => seal.EntryId == row.pending.EntryId)
            )
            .OrderBy(row => row.pending.RecordedUtcTicks)
            .ThenBy(row => row.pending.EntryId)
            .Select(row => row.entry)
            .Take(batchSize)
            .AsNoTracking()
            .AsAsyncEnumerable();
        // Hashed as each row is read, so the batch keeps no payload.
        var batch = new List<AuditChainCandidate>();
        await foreach (
            AuditEntryRecord entry in entries.WithCancellation(
                cancellationToken
            )
        )
        {
            batch.Add(
                new AuditChainCandidate(
                    entry.Id,
                    entry.RecordedUtcTicks,
                    entry.ContentHash,
                    Recompute(entry)
                )
            );
        }
        return batch;
    }

    public async Task<bool> CommitAsync(
        AuditChainHead lease,
        string owner,
        IReadOnlyList<AuditSeal> seals,
        CancellationToken cancellationToken
    )
    {
        AuditChainSealer.RequireOwner(owner);
        ArgumentNullException.ThrowIfNull(lease);
        ArgumentNullException.ThrowIfNull(seals);
        if (seals.Count == 0)
        {
            return true;
        }
        AuditSeal last = seals[^1];
        await using DbContext context = await _open(cancellationToken);
        // A failed save abandons the transaction, so no savepoint is needed.
        context.Database.AutoSavepointsEnabled = false;
        IExecutionStrategy strategy =
            context.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            context.ChangeTracker.Clear();
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync(cancellationToken);
            int moved = await context
                .Set<AuditChainHeadRecord>()
                .Where(head =>
                    head.ChainId == lease.ChainId
                    && head.Version == lease.Version
                    && head.Sequence == lease.Sequence
                    && head.LeaseOwner == owner
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(head => head.Sequence, last.Sequence)
                            .SetProperty(head => head.ChainHash, last.ChainHash)
                            .SetProperty(
                                head => head.Version,
                                head => head.Version + 1
                            ),
                    cancellationToken
                );
            if (moved != 1)
            {
                await transaction.RollbackAsync(cancellationToken);
                return false;
            }
            context.AddRange(
                seals.Select(seal => new AuditSealRecord
                {
                    EntryId = seal.EntryId,
                    ChainId = seal.ChainId,
                    Sequence = seal.Sequence,
                    PreviousHash = seal.PreviousHash,
                    ContentHash = seal.ContentHash,
                    ChainHash = seal.ChainHash,
                    Status = seal.Status,
                    SealedUtcTicks = seal.SealedUtcTicks,
                })
            );
            await context.SaveChangesAsync(cancellationToken);
            IQueryable<AuditSealRecord> sealedRows =
                context.Set<AuditSealRecord>();
            string chainId = lease.ChainId;
            await context
                .Set<AuditPendingRecord>()
                .Where(pending =>
                    pending.ChainId == chainId
                    && sealedRows.Any(seal => seal.EntryId == pending.EntryId)
                )
                .ExecuteDeleteAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
            return true;
        });
    }

    public async Task<AuditChainHead?> ReadHeadAsync(
        string chainId,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        return await ReadHeadAsync(context, chainId, cancellationToken);
    }

    public async Task<AuditCheckpoint?> LastCheckpointAsync(
        string chainId,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        AuditCheckpointRecord? row = await context
            .Set<AuditCheckpointRecord>()
            .AsNoTracking()
            .Where(checkpoint => checkpoint.ChainId == chainId)
            .OrderByDescending(checkpoint => checkpoint.Sequence)
            .FirstOrDefaultAsync(cancellationToken);
        return row?.ToCheckpoint();
    }

    public async Task<bool> AddCheckpointAsync(
        AuditCheckpoint checkpoint,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        await using DbContext context = await _open(cancellationToken);
        context.Add(
            new AuditCheckpointRecord
            {
                Id = checkpoint.Id,
                ChainId = checkpoint.ChainId,
                Sequence = checkpoint.Sequence,
                ChainHash = checkpoint.ChainHash,
                CreatedUtcTicks = checkpoint.CreatedUtcTicks,
                KeyId = checkpoint.KeyId,
                Algorithm = checkpoint.Algorithm,
                Signature = checkpoint.Signature,
            }
        );
        try
        {
            await context.SaveChangesAsync(cancellationToken);
            return true;
        }
        catch (DbUpdateException)
        {
            context.ChangeTracker.Clear();
            if (
                await context
                    .Set<AuditCheckpointRecord>()
                    .AnyAsync(
                        row =>
                            row.ChainId == checkpoint.ChainId
                            && row.Sequence == checkpoint.Sequence,
                        cancellationToken
                    )
            )
            {
                return false;
            }
            throw;
        }
    }

    public async Task SetCheckpointReceiptAsync(
        Guid checkpointId,
        string receipt,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrEmpty(receipt);
        if (receipt.Length > 16384 || !AuditCanonicalWriter.IsValid(receipt))
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        await using DbContext context = await _open(cancellationToken);
        await context
            .Set<AuditCheckpointRecord>()
            .Where(row => row.Id == checkpointId && row.ExternalReceipt == null)
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(row => row.ExternalReceipt, receipt),
                cancellationToken
            );
    }

    public async IAsyncEnumerable<AuditChainItem> ReadSealedAsync(
        string chainId,
        long fromSequence,
        long toSequence,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        long next = Math.Max(1, fromSequence);
        while (next <= toSequence)
        {
            long start = next;
            List<SealedRow> page = await SealedPage(
                    context,
                    chainId,
                    start,
                    toSequence
                )
                .ToListAsync(cancellationToken);
            foreach (SealedRow row in page)
            {
                AuditSeal seal = row.Seal.ToSeal();
                if (row.Entry is null)
                {
                    yield return new AuditChainItem(seal);
                    continue;
                }
                yield return new AuditChainItem(seal)
                {
                    StoredContentHash = row.Entry.ContentHash,
                    RecomputedContentHash = Recompute(row.Entry),
                    RecordedUtcTicks = row.Entry.RecordedUtcTicks,
                    Content = row
                        .Entry.ToContent()
                        .ToJson(row.Entry.ContentHash),
                };
            }
            if (page.Count < PageSize)
            {
                yield break;
            }
            next = page[^1].Seal.Sequence + 1;
        }
    }

    // Each row is hashed as it is read: a page bounds how long the reader
    // stays open, and one entry is held at a time.
    async IAsyncEnumerable<AuditChainItem> IAuditHashSource.ReadSealedHashesAsync(
        string chainId,
        long fromSequence,
        long toSequence,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        long next = Math.Max(1, fromSequence);
        while (next <= toSequence)
        {
            int count = 0;
            await foreach (
                SealedRow row in SealedPage(context, chainId, next, toSequence)
                    .AsAsyncEnumerable()
                    .WithCancellation(cancellationToken)
            )
            {
                count++;
                next = row.Seal.Sequence + 1;
                AuditSeal seal = row.Seal.ToSeal();
                yield return row.Entry is null
                    ? new AuditChainItem(seal)
                    : new AuditChainItem(seal)
                    {
                        StoredContentHash = row.Entry.ContentHash,
                        RecomputedContentHash = Recompute(row.Entry),
                        RecordedUtcTicks = row.Entry.RecordedUtcTicks,
                    };
            }
            if (count < PageSize)
            {
                yield break;
            }
        }
    }

    public async IAsyncEnumerable<AuditCheckpoint> ReadCheckpointsAsync(
        string chainId,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        long next = 0;
        while (true)
        {
            long start = next;
            List<AuditCheckpointRecord> page = await context
                .Set<AuditCheckpointRecord>()
                .AsNoTracking()
                .Where(row => row.ChainId == chainId && row.Sequence >= start)
                .OrderBy(row => row.Sequence)
                .Take(PageSize)
                .ToListAsync(cancellationToken);
            foreach (AuditCheckpointRecord row in page)
            {
                yield return row.ToCheckpoint();
            }
            if (page.Count < PageSize)
            {
                yield break;
            }
            next = page[^1].Sequence + 1;
        }
    }

    public async Task<(long From, long To)?> FindSequenceRangeAsync(
        string chainId,
        long fromUtcTicks,
        long toUtcTicks,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        IQueryable<long> sequences = context
            .Set<AuditSealRecord>()
            .Where(seal => seal.ChainId == chainId)
            .Join(
                context
                    .Set<AuditEntryRecord>()
                    .Where(entry =>
                        entry.ChainId == chainId
                        && entry.RecordedUtcTicks >= fromUtcTicks
                        && entry.RecordedUtcTicks < toUtcTicks
                    ),
                seal => seal.EntryId,
                entry => entry.Id,
                (seal, entry) => seal.Sequence
            );
        long[] first = await sequences
            .OrderBy(sequence => sequence)
            .Take(1)
            .ToArrayAsync(cancellationToken);
        if (first.Length == 0)
        {
            return null;
        }
        long last = await sequences
            .OrderByDescending(sequence => sequence)
            .FirstAsync(cancellationToken);
        return (first[0], last);
    }

    /// <summary>The latest retirement of the chain; null when none or when the context does not map audit_retirements.</summary>
    public async Task<AuditRetirement?> ReadOriginAsync(
        string chainId,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        if (MapsRetirements(context.Model) != true)
        {
            return null;
        }
        AuditRetirementRecord? row = await context
            .Set<AuditRetirementRecord>()
            .AsNoTracking()
            .Where(retirement => retirement.ChainId == chainId)
            .OrderByDescending(retirement => retirement.ThroughSequence)
            .FirstOrDefaultAsync(cancellationToken);
        return row?.ToRetirement();
    }

    public async Task<long> CountSealedAsync(
        string chainId,
        long toSequence,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        return await context
            .Set<AuditSealRecord>()
            .LongCountAsync(
                seal => seal.ChainId == chainId && seal.Sequence <= toSequence,
                cancellationToken
            );
    }

    // Null when the context maps no audit tables.
    async Task<bool?> IAuditRetirementMapping.MapsRetirementsAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        return MapsRetirements(context.Model);
    }

    // Pending chains oldest first, without the excluded ones: foreign and
    // closed chains never drain, so they must not take the pass's slots, and
    // neither must pending rows that ReadPendingAsync never returns.
    internal async Task<IReadOnlyList<AuditPendingChain>> ListPendingAsync(
        int limit,
        IReadOnlyCollection<string> excluded,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        IQueryable<AuditPendingRecord> pending = Pending(context);
        if (excluded.Count > 0)
        {
            string[] skip = [.. excluded];
            pending = pending.Where(row => !skip.Contains(row.ChainId));
        }
        // Oldest backlog first, so busy partitions cannot starve the rest.
        return await pending
            .GroupBy(row => row.ChainId)
            .Select(group => new
            {
                ChainId = group.Key,
                Oldest = group.Min(row => row.RecordedUtcTicks),
            })
            .OrderBy(row => row.Oldest)
            .ThenBy(row => row.ChainId)
            .Take(limit)
            .Select(row => new AuditPendingChain(row.ChainId, row.Oldest))
            .ToListAsync(cancellationToken);
    }

    // Whether the contexts map the Records tables: a database whose model
    // has none (an account database without the audit trail) is skipped.
    internal async Task<bool> MapsTablesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        return MapsTables(context.Model);
    }

    internal static bool MapsTables(IModel model) =>
        model.FindEntityType(typeof(AuditPendingRecord)) is not null
        && model.FindEntityType(typeof(AuditChainHeadRecord)) is not null;

    // Heads that are not closed, by chain id after the given one.
    internal async Task<IReadOnlyList<string>> ListOpenHeadsAsync(
        string after,
        int limit,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        return await context
            .Set<AuditChainHeadRecord>()
            .Where(head =>
                head.ChainId.CompareTo(after) > 0
                && (
                    head.LeaseOwner == null
                    || !head.LeaseOwner.StartsWith(AuditChainSealer.ClosedOwner)
                )
            )
            .OrderBy(head => head.ChainId)
            .Select(head => head.ChainId)
            .Take(limit)
            .ToListAsync(cancellationToken);
    }

    internal async Task<bool> IsClosedAsync(
        string chainId,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        return await context
            .Set<AuditChainHeadRecord>()
            .AnyAsync(
                head =>
                    head.ChainId == chainId
                    && head.LeaseOwner != null
                    && head.LeaseOwner.StartsWith(AuditChainSealer.ClosedOwner),
                cancellationToken
            );
    }

    // When the entry at the head was sealed; null for a head at genesis.
    internal async Task<long?> HeadSealedUtcTicksAsync(
        AuditChainHead head,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        return await context
            .Set<AuditSealRecord>()
            .Where(seal =>
                seal.ChainId == head.ChainId && seal.Sequence == head.Sequence
            )
            .Select(seal => (long?)seal.SealedUtcTicks)
            .FirstOrDefaultAsync(cancellationToken);
    }

    // Turns the lease into the permanent closed owner: the conditional
    // update fails when the lease moved, and no sealer can take the lease
    // again, so the chain gets no further seal and its head never moves.
    internal async Task<bool> CloseAsync(
        AuditChainHead lease,
        string owner,
        string closedOwner,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        return await context
                .Set<AuditChainHeadRecord>()
                .Where(head =>
                    head.ChainId == lease.ChainId
                    && head.Version == lease.Version
                    && head.Sequence == lease.Sequence
                    && head.LeaseOwner == owner
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(head => head.LeaseOwner, closedOwner)
                            .SetProperty(
                                head => head.LeaseUntilUtcTicks,
                                long.MaxValue
                            )
                            .SetProperty(
                                head => head.Version,
                                head => head.Version + 1
                            ),
                    cancellationToken
                ) == 1;
    }

    internal static bool? MapsRetirements(IModel model) =>
        model.FindEntityType(typeof(AuditPendingRecord)) is null
            ? null
            : model.FindEntityType(typeof(AuditRetirementRecord)) is not null;

    // Chains with at least one seal, by chain id after the given one.
    internal async Task<IReadOnlyList<string>> ListSealedChainsAsync(
        string after,
        int limit,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        return await context
            .Set<AuditChainHeadRecord>()
            .Where(head =>
                head.Sequence > 0 && head.ChainId.CompareTo(after) > 0
            )
            .OrderBy(head => head.ChainId)
            .Select(head => head.ChainId)
            .Take(limit)
            .ToListAsync(cancellationToken);
    }

    // Inserts the retirement; when a run already wrote the row of this chain
    // and sequence (unique index), that row is returned instead.
    internal async Task<AuditRetirement> AddRetirementAsync(
        AuditRetirement retirement,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        context.Add(
            new AuditRetirementRecord
            {
                Id = retirement.Id,
                ChainId = retirement.ChainId,
                ThroughSequence = retirement.ThroughSequence,
                ThroughChainHash = retirement.ThroughChainHash,
                CheckpointId = retirement.CheckpointId,
                CheckpointCreatedUtcTicks =
                    retirement.CheckpointCreatedUtcTicks,
                RetiredUtcTicks = retirement.RetiredUtcTicks,
                AccessEventId = retirement.AccessEventId,
                EntriesRetired = retirement.EntriesRetired,
                KeyId = retirement.KeyId,
                Algorithm = retirement.Algorithm,
                Signature = retirement.Signature,
            }
        );
        try
        {
            await context.SaveChangesAsync(cancellationToken);
            return retirement;
        }
        catch (DbUpdateException)
        {
            context.ChangeTracker.Clear();
            AuditRetirementRecord? existing = await context
                .Set<AuditRetirementRecord>()
                .AsNoTracking()
                .FirstOrDefaultAsync(
                    row =>
                        row.ChainId == retirement.ChainId
                        && row.ThroughSequence == retirement.ThroughSequence,
                    cancellationToken
                );
            return existing?.ToRetirement()
                ?? throw new InvalidOperationException(
                    "The audit retirement could not be written."
                );
        }
    }

    internal async Task SetRetirementReceiptAsync(
        Guid retirementId,
        string receipt,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrEmpty(receipt);
        if (receipt.Length > 16384 || !AuditCanonicalWriter.IsValid(receipt))
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        await using DbContext context = await _open(cancellationToken);
        await context
            .Set<AuditRetirementRecord>()
            .Where(row => row.Id == retirementId && row.ExternalReceipt == null)
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(row => row.ExternalReceipt, receipt),
                cancellationToken
            );
    }

    // Whether seals at or below the retirement or checkpoints below it remain.
    internal async Task<bool> HasRetiredRowsAsync(
        string chainId,
        long throughSequence,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        return await context
                .Set<AuditSealRecord>()
                .AnyAsync(
                    seal =>
                        seal.ChainId == chainId
                        && seal.Sequence <= throughSequence,
                    cancellationToken
                )
            || await context
                .Set<AuditCheckpointRecord>()
                .AnyAsync(
                    checkpoint =>
                        checkpoint.ChainId == chainId
                        && checkpoint.Sequence < throughSequence,
                    cancellationToken
                );
    }

    // The lowest sealed sequence that retention must keep so the built-in
    // capture policy answers as before: per pattern, of the switches the
    // policy trusts, its latest not dated past now plus the policy's clock
    // skew, every switch within the skew of it and every switch dated past
    // that limit, whatever their value (a retired "on" under a kept "off" of
    // a shorter prefix turns capture off). A switch the policy never trusts
    // never stops retention. Null when no such switch is sealed.
    internal async Task<long?> ReadKeptSwitchAsync(
        string chainId,
        long now,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        (List<(string Pattern, bool Enabled, AuditEntryRecord Row)> usable, _) =
            await ChainAuditCapturePolicy.UsableAsync(
                context,
                chainId,
                long.MaxValue,
                false,
                cancellationToken
            );
        if (usable.Count == 0)
        {
            return null;
        }
        Guid[] ids = [.. usable.Select(item => item.Row.Id)];
        Dictionary<Guid, long> sequences = await context
            .Set<AuditSealRecord>()
            .AsNoTracking()
            .Where(seal =>
                seal.ChainId == chainId && ids.Contains(seal.EntryId)
            )
            .ToDictionaryAsync(
                seal => seal.EntryId,
                seal => seal.Sequence,
                cancellationToken
            );
        long limit = now + ChainAuditCapturePolicy.ClockSkew.Ticks;
        long? kept = null;
        foreach (
            IGrouping<
                string,
                (string Pattern, bool Enabled, AuditEntryRecord Row)
            > group in usable.GroupBy(
                item => item.Pattern,
                StringComparer.Ordinal
            )
        )
        {
            long? latest = group
                .Where(item => item.Row.RecordedUtcTicks <= limit)
                .Max(item => (long?)item.Row.RecordedUtcTicks);
            foreach ((string _, bool _, AuditEntryRecord row) in group)
            {
                if (
                    (
                        row.RecordedUtcTicks > limit
                        || row.RecordedUtcTicks
                            >= latest - ChainAuditCapturePolicy.ClockSkew.Ticks
                    )
                    && sequences.TryGetValue(row.Id, out long sequence)
                    && (kept is null || sequence < kept)
                )
                {
                    kept = sequence;
                }
            }
        }
        return kept;
    }

    // One idempotent batch in one transaction: the lowest seals at or below
    // the retirement with their pending rows and entries, by entry id, so a
    // crash never leaves an entry whose seal is gone. Returns the seals
    // deleted; 0 when none is left.
    internal async Task<int> DeleteRetiredBatchAsync(
        string chainId,
        long throughSequence,
        int batchSize,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        IExecutionStrategy strategy =
            context.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            context.ChangeTracker.Clear();
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync(cancellationToken);
            Guid[] ids = await context
                .Set<AuditSealRecord>()
                .Where(seal =>
                    seal.ChainId == chainId && seal.Sequence <= throughSequence
                )
                .OrderBy(seal => seal.Sequence)
                .Select(seal => seal.EntryId)
                .Take(batchSize)
                .ToArrayAsync(cancellationToken);
            if (ids.Length == 0)
            {
                await transaction.RollbackAsync(cancellationToken);
                return 0;
            }
            await context
                .Set<AuditPendingRecord>()
                .Where(row => ids.Contains(row.EntryId))
                .ExecuteDeleteAsync(cancellationToken);
            int deleted = await context
                .Set<AuditSealRecord>()
                .Where(seal =>
                    seal.ChainId == chainId && ids.Contains(seal.EntryId)
                )
                .ExecuteDeleteAsync(cancellationToken);
            await context
                .Set<AuditEntryRecord>()
                .Where(entry =>
                    entry.ChainId == chainId && ids.Contains(entry.Id)
                )
                .ExecuteDeleteAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
            return deleted;
        });
    }

    // The checkpoint at the retirement stays as the origin.
    internal async Task<int> DeleteRetiredCheckpointsAsync(
        string chainId,
        long throughSequence,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await _open(cancellationToken);
        return await context
            .Set<AuditCheckpointRecord>()
            .Where(checkpoint =>
                checkpoint.ChainId == chainId
                && checkpoint.Sequence < throughSequence
            )
            .ExecuteDeleteAsync(cancellationToken);
    }

    // A row whose strings no longer encode (a NUL written by hand) cannot
    // match any sealed hash.
    internal static string Recompute(AuditEntryRecord entry)
    {
        try
        {
            return entry.ToContent().ComputeHash();
        }
        catch (AuditException)
        {
            return new string('0', 64);
        }
    }

    // The pending rows that ReadPendingAsync returns, of every chain.
    private static IQueryable<AuditPendingRecord> Pending(DbContext context)
    {
        IQueryable<AuditEntryRecord> entries = context.Set<AuditEntryRecord>();
        IQueryable<AuditSealRecord> seals = context.Set<AuditSealRecord>();
        return context
            .Set<AuditPendingRecord>()
            .Where(row =>
                entries.Any(entry =>
                    entry.Id == row.EntryId && entry.ChainId == row.ChainId
                ) && !seals.Any(seal => seal.EntryId == row.EntryId)
            );
    }

    private static IQueryable<SealedRow> SealedPage(
        DbContext context,
        string chainId,
        long fromSequence,
        long toSequence
    ) =>
        context
            .Set<AuditSealRecord>()
            .AsNoTracking()
            .Where(seal =>
                seal.ChainId == chainId
                && seal.Sequence >= fromSequence
                && seal.Sequence <= toSequence
            )
            .OrderBy(seal => seal.Sequence)
            .Take(PageSize)
            .GroupJoin(
                context.Set<AuditEntryRecord>().AsNoTracking(),
                seal => seal.EntryId,
                entry => entry.Id,
                (seal, entries) => new { seal, entries }
            )
            .SelectMany(
                row => row.entries.DefaultIfEmpty(),
                (row, entry) => new SealedRow { Seal = row.seal, Entry = entry }
            )
            .OrderBy(row => row.Seal.Sequence);

    private static async Task<AuditChainHead?> ReadHeadAsync(
        DbContext context,
        string chainId,
        CancellationToken cancellationToken
    )
    {
        AuditChainHeadRecord? head = await context
            .Set<AuditChainHeadRecord>()
            .AsNoTracking()
            .FirstOrDefaultAsync(
                row => row.ChainId == chainId,
                cancellationToken
            );
        return head is null
            ? null
            : new AuditChainHead(
                head.ChainId,
                head.Sequence,
                head.ChainHash,
                head.Version
            );
    }

    private sealed class SealedRow
    {
        public required AuditSealRecord Seal { get; init; }

        // Null when the entry is gone.
        public AuditEntryRecord? Entry { get; init; }
    }
}

// Whether a source's contexts map audit_retirements; null when they map no
// audit tables.
internal interface IAuditRetirementMapping
{
    Task<bool?> MapsRetirementsAsync(CancellationToken cancellationToken);
}
