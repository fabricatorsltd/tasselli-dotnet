using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>
/// The Access stream over authentication_audit, authentication_audit_chain
/// and the access seal tables of TContext. Every write is a conditional
/// statement or a unique insert, so several sealers can share the tables;
/// contexts come from the given factory, which for the sealer should connect
/// as the sealer database principal.
/// </summary>
public sealed class EfAccessChainSource<TContext>(
    IDbContextFactory<TContext> factory
)
    : IAuditChainSource,
        IAuditHashSource,
        IAuditPendingSource,
        IAuditChainListSource,
        IAccessChainProbe
    where TContext : DbContext
{
    private const int PageSize = 500;

    public AuditStream Stream => AuditStream.Access;

    // Reads the model only; no connection is opened.
    bool IAccessChainProbe.MapsActionDetails()
    {
        using TContext context = factory.CreateDbContext();
        return MapsActionDetails(context);
    }

    // Reads the model only; no connection is opened.
    bool IAccessChainProbe.MapsAccessDetails()
    {
        using TContext context = factory.CreateDbContext();
        return MapsAccessDetails(context);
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await Pending(context)
            .Where(row => row.ChainId == chainId)
            .GroupBy(row => row.ChainId)
            .Select(group => new AuditPendingCount(
                group.LongCount(),
                group.Min(row => row.OccurredUtcTicks)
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IQueryable<AccessChainHeadRecord> heads =
            context.Set<AccessChainHeadRecord>();
        IQueryable<AccessCheckpointRecord> checkpoints =
            context.Set<AccessCheckpointRecord>();
        IQueryable<AccessSealRecord> seals = context.Set<AccessSealRecord>();
        IQueryable<AccessPendingRecord> pending = Pending(context);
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IQueryable<AccessPendingRecord> pending = Pending(context);
        var waiting = await pending
            .GroupBy(_ => 1)
            .Select(group => new
            {
                Count = group.LongCount(),
                Oldest = group.Min(row => row.OccurredUtcTicks),
            })
            .SingleOrDefaultAsync(cancellationToken);
        IQueryable<AccessCheckpointRecord> checkpoints =
            context.Set<AccessCheckpointRecord>();
        IQueryable<AccessSealRecord> seals = context.Set<AccessSealRecord>();
        // The chains of the list, each with the first seal after its last
        // checkpoint. Distinct makes them a table of their own: SQL Server
        // takes no aggregate over a subquery.
        long? uncovered = await context
            .Set<AccessChainHeadRecord>()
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IQueryable<AccessCheckpointRecord> checkpoints =
            context.Set<AccessCheckpointRecord>();
        return await context
            .Set<AccessChainHeadRecord>()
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        DbSet<AccessChainHeadRecord> heads =
            context.Set<AccessChainHeadRecord>();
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
                    .Set<AccessSealRecord>()
                    .AnyAsync(
                        seal => seal.ChainId == chainId,
                        cancellationToken
                    )
                || await context
                    .Set<AccessCheckpointRecord>()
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
                new AccessChainHeadRecord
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await context
            .Set<AccessChainHeadRecord>()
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IQueryable<AccessSealRecord> seals = context.Set<AccessSealRecord>();

        // Inner joins with a matching chain: a pending row pointing to a
        // missing event, another chain or a sealed event never enters a batch.
        var rows = await context
            .Set<AccessPendingRecord>()
            .Where(pending => pending.ChainId == chainId)
            .Join(
                context.Set<AuthenticationAuditChainRecord>(),
                pending => pending.AuditId,
                chain => chain.AuditId,
                (pending, chain) => new { pending, chain }
            )
            .Join(
                context.Set<AuthenticationAuditRecord>(),
                row => row.pending.AuditId,
                audit => audit.Id,
                (row, audit) =>
                    new
                    {
                        row.pending,
                        row.chain,
                        audit,
                    }
            )
            .Where(row =>
                row.chain.ChainId == row.pending.ChainId
                && !seals.Any(seal => seal.AuditId == row.pending.AuditId)
            )
            .OrderBy(row => row.pending.OccurredUtcTicks)
            .ThenBy(row => row.pending.AuditId)
            .Select(row => new { row.chain, row.audit })
            .Take(batchSize)
            .AsNoTracking()
            .ToListAsync(cancellationToken);
        Guid[] ids = [.. rows.Select(row => row.audit.Id)];
        Dictionary<Guid, AuthenticationAuditInspectionRecord> inspections =
            await InspectionsAsync(context, ids, cancellationToken);
        Dictionary<Guid, AuthenticationAuditActionRecord> actions =
            await ActionsAsync(context, ids, cancellationToken);
        Dictionary<Guid, AuthenticationAuditAccessRecord> accesses =
            await AccessesAsync(context, ids, cancellationToken);
        return
        [
            .. rows.Select(row => new AuditChainCandidate(
                row.audit.Id,
                row.audit.OccurredUtcTicks,
                row.chain.ContentHash,
                Recompute(
                    row.audit,
                    row.chain,
                    inspections.GetValueOrDefault(row.audit.Id),
                    actions.GetValueOrDefault(row.audit.Id),
                    accesses.GetValueOrDefault(row.audit.Id)
                )
            )),
        ];
    }

    public async Task<bool> CommitAsync(
        AuditChainHead lease,
        string owner,
        IReadOnlyList<AuditSeal> seals,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(lease);
        ArgumentNullException.ThrowIfNull(seals);
        if (seals.Count == 0)
        {
            return true;
        }
        AuditSeal last = seals[^1];
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        // A failed SaveChanges leaves the transaction, which rolls back whole.
        context.Database.AutoSavepointsEnabled = false;
        IExecutionStrategy strategy =
            context.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            context.ChangeTracker.Clear();
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync(cancellationToken);
            int moved = await context
                .Set<AccessChainHeadRecord>()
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
                seals.Select(seal => new AccessSealRecord
                {
                    AuditId = seal.EntryId,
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
            IQueryable<AccessSealRecord> sealedRows =
                context.Set<AccessSealRecord>();
            string chainId = lease.ChainId;
            await context
                .Set<AccessPendingRecord>()
                .Where(pending =>
                    pending.ChainId == chainId
                    && sealedRows.Any(seal => seal.AuditId == pending.AuditId)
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await ReadHeadAsync(context, chainId, cancellationToken);
    }

    public async Task<AuditCheckpoint?> LastCheckpointAsync(
        string chainId,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        AccessCheckpointRecord? row = await context
            .Set<AccessCheckpointRecord>()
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        context.Add(
            new AccessCheckpointRecord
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
                    .Set<AccessCheckpointRecord>()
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await context
            .Set<AccessCheckpointRecord>()
            .Where(row => row.Id == checkpointId && row.ExternalReceipt == null)
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(row => row.ExternalReceipt, receipt),
                cancellationToken
            );
    }

    public IAsyncEnumerable<AuditChainItem> ReadSealedAsync(
        string chainId,
        long fromSequence,
        long toSequence,
        CancellationToken cancellationToken
    ) =>
        ReadSealedAsync(
            chainId,
            fromSequence,
            toSequence,
            true,
            cancellationToken
        );

    IAsyncEnumerable<AuditChainItem> IAuditHashSource.ReadSealedHashesAsync(
        string chainId,
        long fromSequence,
        long toSequence,
        CancellationToken cancellationToken
    ) =>
        ReadSealedAsync(
            chainId,
            fromSequence,
            toSequence,
            false,
            cancellationToken
        );

    public async IAsyncEnumerable<AuditCheckpoint> ReadCheckpointsAsync(
        string chainId,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        long next = 0;
        while (true)
        {
            long start = next;
            List<AccessCheckpointRecord> page = await context
                .Set<AccessCheckpointRecord>()
                .AsNoTracking()
                .Where(row => row.ChainId == chainId && row.Sequence >= start)
                .OrderBy(row => row.Sequence)
                .Take(PageSize)
                .ToListAsync(cancellationToken);
            foreach (AccessCheckpointRecord row in page)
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

    /// <summary>The sealed position of one access event with its content; null when it is not sealed.</summary>
    public async Task<AuditChainItem?> FindSealAsync(
        Guid entryId,
        CancellationToken cancellationToken
    )
    {
        AccessSealRecord? seal;
        await using (
            TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            )
        )
        {
            seal = await context
                .Set<AccessSealRecord>()
                .AsNoTracking()
                .FirstOrDefaultAsync(
                    row => row.AuditId == entryId,
                    cancellationToken
                );
        }
        if (seal is null)
        {
            return null;
        }
        await foreach (
            AuditChainItem item in ReadSealedAsync(
                seal.ChainId,
                seal.Sequence,
                seal.Sequence,
                cancellationToken
            )
        )
        {
            return item;
        }
        return null;
    }

    public async Task<(long From, long To)?> FindSequenceRangeAsync(
        string chainId,
        long fromUtcTicks,
        long toUtcTicks,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IQueryable<long> sequences = context
            .Set<AccessSealRecord>()
            .Where(seal => seal.ChainId == chainId)
            .Join(
                context
                    .Set<AuthenticationAuditChainRecord>()
                    .Where(chain =>
                        chain.ChainId == chainId
                        && chain.OccurredUtcTicks >= fromUtcTicks
                        && chain.OccurredUtcTicks < toUtcTicks
                    ),
                seal => seal.AuditId,
                chain => chain.AuditId,
                (seal, chain) => seal.Sequence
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

    internal static bool MapsActionDetails(DbContext context) =>
        context.Model.FindEntityType(typeof(AuthenticationAuditActionRecord))
            is not null;

    internal static bool MapsAccessDetails(DbContext context) =>
        context.Model.FindEntityType(typeof(AuthenticationAuditAccessRecord))
            is not null;

    internal static AccessAuditContent Content(
        AuthenticationAuditRecord audit,
        AuthenticationAuditChainRecord chain,
        AuthenticationAuditInspectionRecord? inspection = null,
        AuthenticationAuditActionRecord? action = null,
        AuthenticationAuditAccessRecord? access = null
    ) =>
        new(
            audit.Id,
            chain.ChainId,
            audit.OccurredUtcTicks,
            audit.AuthorityHash,
            audit.AccountKey,
            audit.EventCode,
            audit.ActorKey,
            chain.SessionId,
            chain.Commitment
        )
        {
            Inspection = inspection is null
                ? null
                : EfStrongAuthenticationStore<TContext>.InspectionDetails(
                    inspection
                ),
            Action = action is null
                ? null
                : EfStrongAuthenticationStore<TContext>.ActionDetails(action),
            Access = access is null
                ? null
                : EfStrongAuthenticationStore<TContext>.AccessDetails(access),
        };

    // A row whose values no longer encode (a NUL or a non-hex commitment
    // written by hand) cannot match any sealed hash.
    internal static string Recompute(
        AuthenticationAuditRecord audit,
        AuthenticationAuditChainRecord chain,
        AuthenticationAuditInspectionRecord? inspection = null,
        AuthenticationAuditActionRecord? action = null,
        AuthenticationAuditAccessRecord? access = null
    )
    {
        try
        {
            return Content(audit, chain, inspection, action, access)
                .ComputeHash();
        }
        catch (AuditException)
        {
            return new string('0', 64);
        }
    }

    private async Task<IReadOnlyList<AuditPendingChain>> ListPendingAsync(
        int limit,
        IReadOnlyCollection<string> excluded,
        CancellationToken cancellationToken
    )
    {
        string[] skip = [.. excluded];
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        // Oldest backlog first, so busy partitions cannot starve the rest;
        // rows that ReadPendingAsync never returns take no place.
        return await Pending(context)
            .Where(row => !skip.Contains(row.ChainId))
            .GroupBy(row => row.ChainId)
            .Select(group => new
            {
                ChainId = group.Key,
                Oldest = group.Min(row => row.OccurredUtcTicks),
            })
            .OrderBy(row => row.Oldest)
            .ThenBy(row => row.ChainId)
            .Take(limit)
            .Select(row => new AuditPendingChain(row.ChainId, row.Oldest))
            .ToListAsync(cancellationToken);
    }

    // The pending rows that ReadPendingAsync returns, of every chain.
    private static IQueryable<AccessPendingRecord> Pending(TContext context)
    {
        IQueryable<AuthenticationAuditChainRecord> chains =
            context.Set<AuthenticationAuditChainRecord>();
        IQueryable<AuthenticationAuditRecord> audits =
            context.Set<AuthenticationAuditRecord>();
        IQueryable<AccessSealRecord> seals = context.Set<AccessSealRecord>();
        return context
            .Set<AccessPendingRecord>()
            .Where(row =>
                chains.Any(chain =>
                    chain.AuditId == row.AuditId && chain.ChainId == row.ChainId
                )
                && audits.Any(audit => audit.Id == row.AuditId)
                && !seals.Any(seal => seal.AuditId == row.AuditId)
            );
    }

    // Without content, for the walks that compare hashes only.
    private async IAsyncEnumerable<AuditChainItem> ReadSealedAsync(
        string chainId,
        long fromSequence,
        long toSequence,
        bool content,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        long next = Math.Max(1, fromSequence);
        while (next <= toSequence)
        {
            long start = next;
            var page = await context
                .Set<AccessSealRecord>()
                .AsNoTracking()
                .Where(seal =>
                    seal.ChainId == chainId
                    && seal.Sequence >= start
                    && seal.Sequence <= toSequence
                )
                .OrderBy(seal => seal.Sequence)
                .Take(PageSize)
                .GroupJoin(
                    context
                        .Set<AuthenticationAuditChainRecord>()
                        .AsNoTracking(),
                    seal => seal.AuditId,
                    chain => chain.AuditId,
                    (seal, chains) => new { seal, chains }
                )
                .SelectMany(
                    row => row.chains.DefaultIfEmpty(),
                    (row, chain) => new { row.seal, chain }
                )
                .GroupJoin(
                    context.Set<AuthenticationAuditRecord>().AsNoTracking(),
                    row => row.seal.AuditId,
                    audit => audit.Id,
                    (row, audits) =>
                        new
                        {
                            row.seal,
                            row.chain,
                            audits,
                        }
                )
                .SelectMany(
                    row => row.audits.DefaultIfEmpty(),
                    (row, audit) =>
                        new
                        {
                            row.seal,
                            row.chain,
                            audit,
                        }
                )
                .OrderBy(row => row.seal.Sequence)
                .ToListAsync(cancellationToken);
            Guid[] ids = [.. page.Select(row => row.seal.AuditId)];
            Dictionary<Guid, AuthenticationAuditInspectionRecord> inspections =
                await InspectionsAsync(context, ids, cancellationToken);
            Dictionary<Guid, AuthenticationAuditActionRecord> actions =
                await ActionsAsync(context, ids, cancellationToken);
            Dictionary<Guid, AuthenticationAuditAccessRecord> accesses =
                await AccessesAsync(context, ids, cancellationToken);
            foreach (var row in page)
            {
                AuditSeal seal = row.seal.ToSeal();
                AuthenticationAuditInspectionRecord? inspection =
                    inspections.GetValueOrDefault(row.seal.AuditId);
                AuthenticationAuditActionRecord? action =
                    actions.GetValueOrDefault(row.seal.AuditId);
                AuthenticationAuditAccessRecord? access =
                    accesses.GetValueOrDefault(row.seal.AuditId);
                if (row.audit is null || row.chain is null)
                {
                    yield return new AuditChainItem(seal);
                    continue;
                }
                yield return new AuditChainItem(seal)
                {
                    StoredContentHash = row.chain.ContentHash,
                    RecomputedContentHash = Recompute(
                        row.audit,
                        row.chain,
                        inspection,
                        action,
                        access
                    ),
                    RecordedUtcTicks = row.audit.OccurredUtcTicks,
                    Content = content
                        ? Content(
                                row.audit,
                                row.chain,
                                inspection,
                                action,
                                access
                            )
                            .ToJson(row.chain.ContentHash)
                        : null,
                };
            }
            if (page.Count < PageSize)
            {
                yield break;
            }
            next = page[^1].seal.Sequence + 1;
        }
    }

    // Inspection details are part of an inspection event's content; a
    // deleted or edited details row changes the recomputed hash.
    private static async Task<
        Dictionary<Guid, AuthenticationAuditInspectionRecord>
    > InspectionsAsync(
        TContext context,
        Guid[] ids,
        CancellationToken cancellationToken
    ) =>
        ids.Length == 0
        || context.Model.FindEntityType(
            typeof(AuthenticationAuditInspectionRecord)
        )
            is null
            ? []
            : await context
                .Set<AuthenticationAuditInspectionRecord>()
                .AsNoTracking()
                .Where(row => ids.Contains(row.AuditId))
                .ToDictionaryAsync(row => row.AuditId, cancellationToken);

    // Action details are part of an action confirmation event's content, as
    // inspection details are of an inspection event's.
    private static async Task<
        Dictionary<Guid, AuthenticationAuditActionRecord>
    > ActionsAsync(
        TContext context,
        Guid[] ids,
        CancellationToken cancellationToken
    ) =>
        ids.Length == 0 || !MapsActionDetails(context)
            ? []
            : await context
                .Set<AuthenticationAuditActionRecord>()
                .AsNoTracking()
                .Where(row => ids.Contains(row.AuditId))
                .ToDictionaryAsync(row => row.AuditId, cancellationToken);

    // Access details are part of a conditional access event's content, as
    // action details are of an action confirmation event's.
    private static async Task<
        Dictionary<Guid, AuthenticationAuditAccessRecord>
    > AccessesAsync(
        TContext context,
        Guid[] ids,
        CancellationToken cancellationToken
    ) =>
        ids.Length == 0 || !MapsAccessDetails(context)
            ? []
            : await context
                .Set<AuthenticationAuditAccessRecord>()
                .AsNoTracking()
                .Where(row => ids.Contains(row.AuditId))
                .ToDictionaryAsync(row => row.AuditId, cancellationToken);

    private static async Task<AuditChainHead?> ReadHeadAsync(
        TContext context,
        string chainId,
        CancellationToken cancellationToken
    )
    {
        AccessChainHeadRecord? head = await context
            .Set<AccessChainHeadRecord>()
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
}

// Lets a registration check the model of an access chain context whose type
// it does not know.
internal interface IAccessChainProbe
{
    bool MapsActionDetails();

    bool MapsAccessDetails();
}

/// <summary>The access sealer's own context factory (sealer database principal).</summary>
public sealed class AccessChainSealerContextFactory<TContext>(
    IDbContextFactory<TContext> factory
)
    where TContext : DbContext
{
    public IDbContextFactory<TContext> Factory { get; } =
        factory ?? throw new ArgumentNullException(nameof(factory));
}

/// <summary>
/// Operator steps and the periodic checks of the access chain, the access
/// counterpart of the Records maintenance: orphan count and requeue under
/// the application principal, pending cleanup under the sealer principal,
/// on the same tasselli.audit metrics. The hosted sealer runs
/// MaintainAsync at its maintenance interval.
/// </summary>
public sealed class AccessChainMaintenance<TContext>(
    IDbContextFactory<TContext> factory,
    IAuthenticationStateProtector protector,
    IOptions<AccessChainOptions> options,
    TimeProvider clock,
    IAccessContextAccessor? accessContext = null,
    IOptions<AccessContextOptions>? accessContextOptions = null,
    IAuditPartitionResolver? partitionResolver = null,
    AccessChainSealerContextFactory<TContext>? sealer = null,
    IServiceScopeFactory? scopes = null
) : IAuditMaintenance
    where TContext : DbContext
{
    private const int PageSize = 500;

    /// <summary>Counts orphans and removes rejected pending rows; both are counted on the audit meter.</summary>
    public async Task MaintainAsync(CancellationToken cancellationToken)
    {
        long orphans = await CountOrphansAsync(cancellationToken);
        if (orphans > 0)
        {
            AuditMetrics.OrphanEntries.Add(orphans);
        }
        int rejected = await CleanupPendingAsync(cancellationToken);
        if (rejected > 0)
        {
            AuditMetrics.PendingRejected.Add(rejected);
        }
    }

    /// <summary>
    /// Chained events (a chain row exists) recorded between now minus
    /// OrphanWindow and now minus OrphanAge with neither a seal nor a pending
    /// row. Unchained events are the backfill's, not orphans.
    /// </summary>
    public async Task<long> CountOrphansAsync(
        CancellationToken cancellationToken = default
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await Orphans(context).LongCountAsync(cancellationToken);
    }

    /// <summary>Re-inserts pending rows for orphaned events; returns how many.</summary>
    public async Task<long> RequeueOrphansAsync(
        CancellationToken cancellationToken = default
    )
    {
        long total = 0;
        while (true)
        {
            await using TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            );
            List<AccessPendingRecord> page = await Orphans(context)
                .OrderBy(chain => chain.OccurredUtcTicks)
                .Take(PageSize)
                .Select(chain => new AccessPendingRecord
                {
                    AuditId = chain.AuditId,
                    ChainId = chain.ChainId,
                    OccurredUtcTicks = chain.OccurredUtcTicks,
                })
                .ToListAsync(cancellationToken);
            if (page.Count == 0)
            {
                return total;
            }
            context.AddRange(page);
            try
            {
                await context.SaveChangesAsync(cancellationToken);
                total += page.Count;
            }
            catch (DbUpdateException)
            {
                // A concurrent requeue or seal won the race; the next pass
                // reads the orphans again.
                if (page.Count == 1)
                {
                    return total;
                }
            }
            if (page.Count < PageSize)
            {
                return total;
            }
        }
    }

    /// <summary>
    /// Deletes pending rows that match no chained event of their chain, or
    /// whose event is already sealed, whatever their date except those
    /// recorded within OrphanAge of now; returns how many.
    /// </summary>
    public async Task<int> CleanupPendingAsync(
        CancellationToken cancellationToken = default
    )
    {
        long now = clock.GetUtcNow().UtcTicks;
        long before = now - options.Value.OrphanAge.Ticks;
        long after = now + options.Value.OrphanAge.Ticks;
        await using TContext context = await (
            sealer?.Factory ?? factory
        ).CreateDbContextAsync(cancellationToken);
        IQueryable<AuthenticationAuditChainRecord> chains =
            context.Set<AuthenticationAuditChainRecord>();
        IQueryable<AuthenticationAuditRecord> audits =
            context.Set<AuthenticationAuditRecord>();
        IQueryable<AccessSealRecord> seals = context.Set<AccessSealRecord>();
        // An event and its pending row are written by one transaction. A row
        // the first statement returns is therefore committed, and so is its
        // event before the second one starts: only a statement of its own,
        // not one that reads the events first, can tell that none exists.
        IQueryable<AccessPendingRecord> rejected = context
            .Set<AccessPendingRecord>()
            .Where(pending =>
                (
                    pending.OccurredUtcTicks < before
                    || pending.OccurredUtcTicks > after
                )
                && (
                    !chains.Any(chain =>
                        chain.AuditId == pending.AuditId
                        && chain.ChainId == pending.ChainId
                    )
                    || !audits.Any(audit => audit.Id == pending.AuditId)
                    || seals.Any(seal => seal.AuditId == pending.AuditId)
                )
            );
        int total = 0;
        while (true)
        {
            Guid[] page = await rejected
                .OrderBy(pending => pending.AuditId)
                .Select(pending => pending.AuditId)
                .Take(PageSize)
                .ToArrayAsync(cancellationToken);
            int deleted =
                page.Length == 0
                    ? 0
                    : await rejected
                        .Where(pending => page.Contains(pending.AuditId))
                        .ExecuteDeleteAsync(cancellationToken);
            total += deleted;
            if (deleted == 0 || page.Length < PageSize)
            {
                return total;
            }
        }
    }

    /// <summary>
    /// One-time step after the chain is enabled on every node: chains the
    /// authentication_audit rows written before, older than now minus
    /// AccessChainOptions.BackfillMargin and than before when given, oldest
    /// first, skipping rows chained meanwhile, and records the run as an
    /// Audit.AccessChainBackfilled event chained after them. Reads
    /// authentication_audit by time without an index of its own: run it
    /// off-peak. Returns the count and the time range chained.
    /// </summary>
    public async Task<AccessChainBackfillResult> BackfillAccessChainAsync(
        DateTimeOffset? before = null,
        CancellationToken cancellationToken = default
    )
    {
        await using AsyncServiceScope? scope = scopes?.CreateAsyncScope();
        return await Store(scope)
            .BackfillAccessChainAsync(before, cancellationToken);
    }

    // Observers may be scoped: they come from a scope per run.
    private EfStrongAuthenticationStore<TContext> Store(
        AsyncServiceScope? scope
    ) =>
        new(
            factory,
            protector,
            accessContext,
            accessContextOptions,
            scope?.ServiceProvider.GetServices<IAccessContextObserver>(),
            clock,
            partitionResolver,
            options
        );

    private (long From, long To) Window()
    {
        long now = clock.GetUtcNow().UtcTicks;
        return (
            now - options.Value.OrphanWindow.Ticks,
            now - options.Value.OrphanAge.Ticks
        );
    }

    private IQueryable<AuthenticationAuditChainRecord> Orphans(TContext context)
    {
        (long from, long to) = Window();
        IQueryable<AccessPendingRecord> pending =
            context.Set<AccessPendingRecord>();
        IQueryable<AccessSealRecord> seals = context.Set<AccessSealRecord>();
        return context
            .Set<AuthenticationAuditChainRecord>()
            .AsNoTracking()
            .Where(chain =>
                chain.OccurredUtcTicks >= from
                && chain.OccurredUtcTicks < to
                && !pending.Any(row => row.AuditId == chain.AuditId)
                && !seals.Any(seal => seal.AuditId == chain.AuditId)
            );
    }
}

/// <summary>
/// Writes audit inspection events (Audit.Exported, Audit.Verified,
/// Audit.Revealed, Audit.Viewed, Audit.Retired) into authentication_audit.
/// </summary>
public sealed class EfAuditInspectionRecorder<TContext>(
    IDbContextFactory<TContext> factory,
    IAuthenticationStateProtector protector,
    TimeProvider? clock = null,
    IAccessContextAccessor? accessContext = null,
    IOptions<AccessContextOptions>? accessContextOptions = null,
    IAuditPartitionResolver? partitionResolver = null,
    IOptions<AccessChainOptions>? accessChainOptions = null,
    IServiceScopeFactory? scopes = null
) : IAuditInspectionRecorder
    where TContext : DbContext
{
    public async ValueTask RecordAsync(
        AuditInspection inspection,
        CancellationToken cancellationToken
    )
    {
        // Observers may be scoped: they come from a scope per event.
        await using AsyncServiceScope? scope = scopes?.CreateAsyncScope();
        await new EfStrongAuthenticationStore<TContext>(
            factory,
            protector,
            accessContext,
            accessContextOptions,
            scope?.ServiceProvider.GetServices<IAccessContextObserver>(),
            clock,
            partitionResolver,
            accessChainOptions
        ).RecordInspectionAsync(inspection, cancellationToken);
    }
}

public static class AccessChainRegistration
{
    /// <summary>
    /// Plugs the access stream into the audit sealer (AddTasselliAuditSealer,
    /// checked at start) and into export and verification, and registers
    /// AccessChainMaintenance and the inspection recorder. TContext must apply
    /// ApplyTasselliAccessChainTables; once mapped, the stores chain every
    /// event in the same SaveChanges with or without this call.
    /// sealerContextFactory should connect as the sealer database principal;
    /// without it the application factory is used.
    /// </summary>
    public static IServiceCollection AddTasselliAccessChain<TContext>(
        this IServiceCollection services,
        Action<AccessChainOptions>? configure = null,
        Func<
            IServiceProvider,
            IDbContextFactory<TContext>
        >? sealerContextFactory = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<AccessChainOptions>()
            .Configure(configure ?? (_ => { }))
            .Validate(
                options => options.IsValid(),
                "Invalid access chain configuration."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IAuditCheckpointSigner)),
                "Call AddTasselliAuditSealer with AddTasselliAccessChain."
            )
            .Validate<IDbContextFactory<TContext>>(
                (_, factory) => ChainTablesMapped(factory),
                "Apply ApplyTasselliAccessChainTables (with AuthenticationAuditConfiguration) to the context."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IAuditChainSource,
                EfAccessChainSource<TContext>
            >()
        );
        services.TryAddSingleton(
            provider => new AccessChainSealerContextFactory<TContext>(
                sealerContextFactory?.Invoke(provider)
                    ?? provider.GetRequiredService<
                        IDbContextFactory<TContext>
                    >()
            )
        );
        services.AddSingleton(provider => new AuditSealingTarget(
            new EfAccessChainSource<TContext>(
                provider
                    .GetRequiredService<
                        AccessChainSealerContextFactory<TContext>
                    >()
                    .Factory
            )
        ));
        services.TryAddSingleton<AccessChainMaintenance<TContext>>();
        services.AddSingleton<IAuditMaintenance>(provider =>
            provider.GetRequiredService<AccessChainMaintenance<TContext>>()
        );
        services.AddTasselliAuditInspectionRecorder<TContext>();
        return services;
    }

    /// <summary>
    /// For an audit retention host: registers only the access stream's
    /// source (reads, including the seal of an Audit.Retired event) and the
    /// inspection recorder, with no sealing target, maintenance or checkpoint
    /// signer. The access chain is sealed by the sealer host
    /// (AddTasselliAccessChain there). Contexts come from the registered
    /// IDbContextFactory of TContext, which connects as the identity
    /// database's application principal, never the sealer principal.
    /// </summary>
    public static IServiceCollection AddTasselliAccessChainRecorder<TContext>(
        this IServiceCollection services,
        Action<AccessChainOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<AccessChainOptions>()
            .Configure(configure ?? (_ => { }))
            .Validate(
                options => options.IsValid(),
                "Invalid access chain configuration."
            )
            .Validate<IDbContextFactory<TContext>>(
                (_, factory) => ChainTablesMapped(factory),
                "Apply ApplyTasselliAccessChainTables (with AuthenticationAuditConfiguration) to the context."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IAuditChainSource,
                EfAccessChainSource<TContext>
            >()
        );
        services.AddTasselliAuditInspectionRecorder<TContext>();
        return services;
    }

    /// <summary>
    /// Records every audit export and verification as an authentication_audit
    /// event (Audit.Exported, Audit.Verified) through TContext, with the
    /// inspected chain, range and format when TContext applies
    /// AuthenticationAuditInspectionConfiguration. Needs a singleton
    /// IDbContextFactory of TContext. Called by AddTasselliAccessChain;
    /// hosts that export without the access chain call it themselves
    /// (MapTasselliAuditExport refuses to map without a recorder).
    /// Idempotent.
    /// </summary>
    public static IServiceCollection AddTasselliAuditInspectionRecorder<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IAuditInspectionRecorder,
                EfAuditInspectionRecorder<TContext>
            >()
        );
        return services;
    }

    // Reads the model only; no connection is opened.
    private static bool ChainTablesMapped<TContext>(
        IDbContextFactory<TContext> factory
    )
        where TContext : DbContext
    {
        using TContext context = factory.CreateDbContext();
        return new[]
        {
            typeof(AuthenticationAuditRecord),
            typeof(AuthenticationAuditChainRecord),
            typeof(AccessPendingRecord),
            typeof(AccessSealRecord),
            typeof(AccessChainHeadRecord),
            typeof(AccessCheckpointRecord),
        }.All(type => context.Model.FindEntityType(type) is not null);
    }
}
