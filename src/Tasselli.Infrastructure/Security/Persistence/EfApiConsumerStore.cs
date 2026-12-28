using System.Data.Common;
using System.Transactions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Security;

namespace Tasselli.Infrastructure.Security.Persistence;

public sealed class EfApiConsumerStore<TContext>(
    IDbContextFactory<TContext> factory,
    Func<TContext, DbSet<ApiConsumer>> consumerSetSelector,
    Func<TContext, DbSet<ApiKeyRecord>> keySetSelector) : IApiConsumerStore, IUsableApiKeySnapshotSource
    where TContext : DbContext
{
    // For keys of one consumer added at once: all but one of them lose and count again.
    private const int AddKeyAttempts = 5;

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

    public Task<IReadOnlyList<ApiKeySnapshotEntry>> LoadSnapshotAsync(
        CancellationToken cancellationToken = default) =>
        LoadSnapshotAsync(usableOnly: false, cancellationToken);

    // The cache drops revoked keys and disabled consumers, so it never loads them.
    Task<IReadOnlyList<ApiKeySnapshotEntry>> IUsableApiKeySnapshotSource.LoadUsableSnapshotAsync(
        CancellationToken cancellationToken) =>
        LoadSnapshotAsync(usableOnly: true, cancellationToken);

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

        for (int attempt = 1; ; attempt++)
        {
            try
            {
                return await AddKeyOnceAsync(key, maximumActiveKeys, nowUtc, cancellationToken);
            }
            catch (Exception error) when (attempt < AddKeyAttempts
                && Transaction.Current is null
                && LostToAnother(error))
            {
                // Rolled back: the next attempt sees the key that won.
            }
        }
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

    private async Task<bool> AddKeyOnceAsync(
        ApiKeyRecord key,
        int maximumActiveKeys,
        DateTimeOffset nowUtc,
        CancellationToken cancellationToken)
    {
        await using TContext strategyContext = await factory.CreateDbContextAsync(cancellationToken);
        IExecutionStrategy strategy = strategyContext.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            await using TContext context = await factory.CreateDbContextAsync(cancellationToken);
            // Kept open: a connection reopened here can be another one, and SQL Server then
            // asks for a distributed transaction, which only Windows has.
            if (context.Database.IsRelational())
            {
                await context.Database.OpenConnectionAsync(cancellationToken);
            }

            try
            {
                return await TryAddKeyAsync(context, key, maximumActiveKeys, nowUtc, cancellationToken);
            }
            finally
            {
                await RestoreIsolationAsync(context);
            }
        });
    }

    private async Task<bool> TryAddKeyAsync(
        TContext context,
        ApiKeyRecord key,
        int maximumActiveKeys,
        DateTimeOffset nowUtc,
        CancellationToken cancellationToken)
    {
        using TransactionScope transaction = new(
            TransactionScopeOption.Required,
            new TransactionOptions
            {
                IsolationLevel = IsolationLevel.Serializable,
                Timeout = TransactionManager.DefaultTimeout,
            },
            TransactionScopeAsyncFlowOption.Enabled);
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
    }

    // PostgreSQL reports a serialization failure or a deadlock, often only at the commit. The
    // transaction scope then wraps it, and an execution strategy does not look inside.
    private static bool LostToAnother(Exception? error)
    {
        for (; error is not null; error = error.InnerException)
        {
            if (error is DbException { SqlState: "40001" or "40P01" })
            {
                return true;
            }
        }

        return false;
    }

    // SQL Server keeps the level of a transaction on the pooled connection, and the next
    // reads of the host would be serializable: the last transaction sets it back. Inside a
    // transaction of the host the level is the host's.
    private static async Task RestoreIsolationAsync(TContext context)
    {
        if (Transaction.Current is not null
            || context.Database.ProviderName?.EndsWith(".SqlServer", StringComparison.Ordinal) != true)
        {
            return;
        }

        try
        {
            // Not with the token of the caller: a cancelled call leaves the level too.
            await using IDbContextTransaction transaction = await context.Database.BeginTransactionAsync(
                System.Data.IsolationLevel.ReadCommitted,
                CancellationToken.None);
        }
        catch (Exception error) when (error is DbException or InvalidOperationException)
        {
            // A broken connection never goes back to the pool, and the outcome of the call
            // counts more.
        }
    }

    private async Task<IReadOnlyList<ApiKeySnapshotEntry>> LoadSnapshotAsync(
        bool usableOnly,
        CancellationToken cancellationToken)
    {
        await using TContext context = await factory.CreateDbContextAsync(cancellationToken);
        IQueryable<ApiConsumer> consumers = consumerSetSelector(context).AsNoTracking();
        IQueryable<ApiKeyRecord> keys = keySetSelector(context).AsNoTracking();
        if (usableOnly)
        {
            consumers = consumers.Where(static consumer => consumer.Enabled);
            keys = keys.Where(static key => key.RevokedUtc == null);
        }

        var rows = await (
                from key in keys
                join consumer in consumers on key.ConsumerId equals consumer.Id
                select new { Consumer = consumer, Key = key })
            .ToListAsync(cancellationToken);

        return rows.Select(static row => new ApiKeySnapshotEntry(row.Consumer, row.Key)).ToArray();
    }
}

// What the snapshot cache loads when the store can filter in the query.
internal interface IUsableApiKeySnapshotSource
{
    Task<IReadOnlyList<ApiKeySnapshotEntry>> LoadUsableSnapshotAsync(CancellationToken cancellationToken);
}
