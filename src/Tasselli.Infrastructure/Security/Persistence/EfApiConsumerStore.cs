using System.Transactions;
using Fabricators.Application.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Fabricators.Infrastructure.Security.Persistence;

public sealed class EfApiConsumerStore<TContext>(
    IDbContextFactory<TContext> factory,
    Func<TContext, DbSet<ApiConsumer>> consumerSetSelector,
    Func<TContext, DbSet<ApiKeyRecord>> keySetSelector) : IApiConsumerStore
    where TContext : DbContext
{
    public async Task<ApiConsumer?> GetConsumerAsync(
        string consumerId,
        CancellationToken cancellationToken = default)
    {
        await using TContext context = await factory.CreateDbContextAsync(cancellationToken);
        return await consumerSetSelector(context)
            .AsNoTracking()
            .FirstOrDefaultAsync(consumer => consumer.Id == consumerId, cancellationToken);
    }

    public async Task<IReadOnlyList<ApiKeyRecord>> GetKeysAsync(
        string consumerId,
        CancellationToken cancellationToken = default)
    {
        await using TContext context = await factory.CreateDbContextAsync(cancellationToken);
        return await keySetSelector(context)
            .AsNoTracking()
            .Where(key => key.ConsumerId == consumerId)
            .OrderByDescending(static key => key.CreatedUtc)
            .ToListAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<ApiKeySnapshotEntry>> LoadSnapshotAsync(
        CancellationToken cancellationToken = default)
    {
        await using TContext context = await factory.CreateDbContextAsync(cancellationToken);
        DbSet<ApiConsumer> consumers = consumerSetSelector(context);
        DbSet<ApiKeyRecord> keys = keySetSelector(context);

        var rows = await (
                from key in keys.AsNoTracking()
                join consumer in consumers.AsNoTracking() on key.ConsumerId equals consumer.Id
                select new { Consumer = consumer, Key = key })
            .ToListAsync(cancellationToken);

        return rows.Select(static row => new ApiKeySnapshotEntry(row.Consumer, row.Key)).ToArray();
    }

    public async Task AddConsumerAsync(
        ApiConsumer consumer,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(consumer);
        await using TContext context = await factory.CreateDbContextAsync(cancellationToken);
        await consumerSetSelector(context).AddAsync(consumer, cancellationToken);
        await context.SaveChangesAsync(cancellationToken);
    }

    public async Task<bool> TryAddKeyAsync(
        ApiKeyRecord key,
        int maximumActiveKeys,
        DateTimeOffset nowUtc,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumActiveKeys, 1);

        await using TContext strategyContext = await factory.CreateDbContextAsync(cancellationToken);
        IExecutionStrategy strategy = strategyContext.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            using TransactionScope transaction = new(
                TransactionScopeOption.Required,
                new TransactionOptions
                {
                    IsolationLevel = IsolationLevel.Serializable,
                    Timeout = TransactionManager.DefaultTimeout,
                },
                TransactionScopeAsyncFlowOption.Enabled);
            await using TContext context = await factory.CreateDbContextAsync(cancellationToken);
            bool consumerEnabled = await consumerSetSelector(context).AnyAsync(
                consumer => consumer.Id == key.ConsumerId && consumer.Enabled,
                cancellationToken);
            if (!consumerEnabled)
            {
                return false;
            }

            DbSet<ApiKeyRecord> keys = keySetSelector(context);
            int activeCount = await keys.CountAsync(
                candidate => candidate.ConsumerId == key.ConsumerId
                    && candidate.RevokedUtc == null
                    && candidate.ExpiresUtc > nowUtc,
                cancellationToken);
            if (activeCount >= maximumActiveKeys)
            {
                return false;
            }

            await keys.AddAsync(key, cancellationToken);
            await context.SaveChangesAsync(cancellationToken);
            transaction.Complete();
            return true;
        });
    }

    public async Task<bool> RevokeKeyAsync(
        string keyId,
        DateTimeOffset revokedUtc,
        CancellationToken cancellationToken = default)
    {
        await using TContext context = await factory.CreateDbContextAsync(cancellationToken);
        ApiKeyRecord? key = await keySetSelector(context)
            .FirstOrDefaultAsync(candidate => candidate.Id == keyId, cancellationToken);
        if (key is null)
        {
            return false;
        }

        if (key.RevokedUtc is null)
        {
            key.Revoke(revokedUtc);
            await context.SaveChangesAsync(cancellationToken);
        }

        return true;
    }

    public async Task UpdateLastUsedAsync(
        IReadOnlyDictionary<string, DateTimeOffset> observations,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(observations);
        if (observations.Count == 0)
        {
            return;
        }

        string[] keyIds = observations.Keys.ToArray();
        await using TContext context = await factory.CreateDbContextAsync(cancellationToken);
        List<ApiKeyRecord> keys = await keySetSelector(context)
            .Where(key => keyIds.Contains(key.Id))
            .ToListAsync(cancellationToken);
        foreach (ApiKeyRecord key in keys)
        {
            key.RecordUsage(observations[key.Id]);
        }

        await context.SaveChangesAsync(cancellationToken);
    }
}
