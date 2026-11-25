using System.Collections.Immutable;
using Fabricators.Detection.Crypto;
using Microsoft.EntityFrameworkCore;

namespace Fabricators.Detection.EntityFrameworkCore;

// The 64 rows of security_decoy_registry. On a true first start (no row at
// all) the 64 rows are inserted already sealed (an empty entry list at
// Version 0 under the current key), so every row sits in a padding bucket
// from the start and an untouched shard looks like a small one. When 1 to 63
// rows exist nothing is inserted: a recreated empty row would hide the
// decoys of a deleted one, so the catalog's first load fails instead.
// Deleting the table or rolling shards back before every node restarts
// cannot be told apart from a first start or a genuine older state without
// a reference outside the database (accepted residual). TryUpdateAsync is
// one ExecuteUpdate keyed by ShardId and the expected Version that sets
// Version to expected + 1: the value the caller's ciphertext was sealed
// for, so a writer that lost the race changes nothing and a stored row
// always opens with its own Version.
internal sealed class EfDecoyRegistryStore<TContext>(
    IDbContextFactory<TContext> factory,
    IDecoyRegistryCipher cipher,
    TimeProvider clock
) : IDecoyRegistryStore
    where TContext : DbContext
{
    // Concurrent first starts: the loser of the insert race re-reads.
    private const int EnsureAttempts = 5;

    public async Task EnsureShardsAsync(CancellationToken cancellationToken)
    {
        for (int attempt = 1; ; attempt++)
        {
            await using TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            );
            DbSet<DecoyRegistryShardRecord> set =
                context.Set<DecoyRegistryShardRecord>();
            if (await set.AnyAsync(cancellationToken))
            {
                return;
            }
            byte[] empty = RegistryPlaintext.Encode([]);
            long now = HourTicks();
            string keyId = cipher.CurrentKeyId;
            for (int id = 0; id < DecoyRegistryCipher.ShardCount; id++)
            {
                set.Add(
                    new DecoyRegistryShardRecord
                    {
                        ShardId = id,
                        KeyId = keyId,
                        Ciphertext = cipher.Encrypt(id, keyId, 0, empty),
                        Version = 0,
                        UpdatedUtcTicks = now,
                    }
                );
            }
            try
            {
                await context.SaveChangesAsync(cancellationToken);
                return;
            }
            catch (DbUpdateException) when (attempt < EnsureAttempts) { }
        }
    }

    // Index = ShardId; -1 for a row that does not exist.
    public async Task<ImmutableArray<long>> ReadVersionsAsync(
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        var rows = await context
            .Set<DecoyRegistryShardRecord>()
            .AsNoTracking()
            .Select(row => new { row.ShardId, row.Version })
            .ToListAsync(cancellationToken);
        long[] versions = new long[DecoyRegistryCipher.ShardCount];
        Array.Fill(versions, -1);
        foreach (var row in rows)
        {
            if (row.ShardId is >= 0 and < DecoyRegistryCipher.ShardCount)
            {
                versions[row.ShardId] = row.Version;
            }
        }
        return [.. versions];
    }

    public async Task<ImmutableArray<RegistryShard>> ReadShardsAsync(
        IReadOnlyCollection<int> shardIds,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(shardIds);
        int[] ids = [.. shardIds.Distinct()];
        if (ids.Length == 0)
        {
            return [];
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        List<DecoyRegistryShardRecord> rows = await context
            .Set<DecoyRegistryShardRecord>()
            .AsNoTracking()
            .Where(row => ids.Contains(row.ShardId))
            .OrderBy(row => row.ShardId)
            .ToListAsync(cancellationToken);
        return
        [
            .. rows.Select(row => new RegistryShard(
                row.ShardId,
                row.KeyId,
                row.Ciphertext,
                row.Version
            )),
        ];
    }

    // shard.Version must be expectedVersion + 1, the version its ciphertext
    // was sealed for.
    public async Task<bool> TryUpdateAsync(
        RegistryShard shard,
        long expectedVersion,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(shard);
        if (
            shard.ShardId is < 0 or >= DecoyRegistryCipher.ShardCount
            || expectedVersion < 0
            || expectedVersion == long.MaxValue
            || shard.Version != expectedVersion + 1
            || string.IsNullOrEmpty(shard.KeyId)
            || shard.Ciphertext is null
            || shard.Ciphertext.Length == 0
        )
        {
            throw new ArgumentException(
                "The shard must carry the expected version plus one.",
                nameof(shard)
            );
        }
        int shardId = shard.ShardId;
        string keyId = shard.KeyId;
        byte[] ciphertext = shard.Ciphertext;
        long next = shard.Version;
        long now = HourTicks();
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        int updated = await context
            .Set<DecoyRegistryShardRecord>()
            .Where(row =>
                row.ShardId == shardId && row.Version == expectedVersion
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.KeyId, keyId)
                        .SetProperty(row => row.Ciphertext, ciphertext)
                        .SetProperty(row => row.Version, next)
                        .SetProperty(row => row.UpdatedUtcTicks, now),
                cancellationToken
            );
        return updated == 1;
    }

    // Hour bucket only: an exact time would let a dump correlate a shard
    // update with a decoy creation.
    private long HourTicks()
    {
        long ticks = clock.GetUtcNow().UtcTicks;
        return ticks - ticks % TimeSpan.TicksPerHour;
    }
}
