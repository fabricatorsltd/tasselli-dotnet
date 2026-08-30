using System.Linq.Expressions;
using System.Reflection;
using Fabricators.Application.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.Logging;

namespace Fabricators.Infrastructure.Persistence;

public sealed class EfBatchUpserter<TDbContext, TEntity, TKey> : IBatchUpserter<TEntity, TKey>
    where TDbContext : DbContext
    where TEntity : class
    where TKey : notnull
{
    private static readonly MethodInfo ContainsMethod =
        new Func<IEnumerable<TKey>, TKey, bool>(Enumerable.Contains)
            .Method
            .GetGenericMethodDefinition()
            .MakeGenericMethod(typeof(TKey));

    private readonly IDbContextFactory<TDbContext> _dbContextFactory;
    private readonly IEfUpsertMap<TDbContext, TEntity, TKey> _map;
    private readonly ILogger<EfBatchUpserter<TDbContext, TEntity, TKey>> _logger;
    private readonly Func<TEntity, TKey> _keySelector;

    public EfBatchUpserter(
        IDbContextFactory<TDbContext> dbContextFactory,
        IEfUpsertMap<TDbContext, TEntity, TKey> map,
        ILogger<EfBatchUpserter<TDbContext, TEntity, TKey>> logger)
    {
        _dbContextFactory = dbContextFactory;
        _map = map;
        _logger = logger;
        _keySelector = _map.KeySelectorExpr.Compile();
    }

    public async Task UpsertBatchAsync(
        IReadOnlyCollection<TEntity> incoming,
        Expression<Func<TEntity, bool>>? scope,
        CancellationToken cancellationToken)
    {
        if (incoming.Count == 0)
        {
            return;
        }

        // Scope remains a mandatory caller-intent guard even though incoming
        // business keys drive the preload. This prevents accidental full-table
        // operations while allowing a date-drifted row to be found and updated.
        if (scope is null)
        {
            throw new InvalidOperationException(
                $"UpsertBatchAsync for {typeof(TEntity).Name} requires a non-null scope.");
        }

        await using TDbContext dbContext = await _dbContextFactory.CreateDbContextAsync(cancellationToken);
        DbSet<TEntity> set = _map.DbSet(dbContext);

        var keys = incoming.Select(_keySelector).Distinct().ToList();
        Expression<Func<TEntity, bool>> keyPredicate = BuildKeyPredicate(keys);
        List<TEntity> existing = await set.Where(keyPredicate).ToListAsync(cancellationToken);

        var existingMap = existing
            .GroupBy(_keySelector)
#pragma warning disable RS0030 // A GroupBy group is never empty.
            .ToDictionary(static group => group.Key, static group => group.First());
#pragma warning restore RS0030

        Dictionary<TKey, TEntity> incomingMap = new(incoming.Count);
        foreach (TEntity entity in incoming)
        {
            incomingMap[_keySelector(entity)] = entity;
        }

        foreach ((TKey key, TEntity entity) in incomingMap)
        {
            if (existingMap.TryGetValue(key, out TEntity? tracked))
            {
                EntityEntry<TEntity> entry = dbContext.Entry(tracked);

                // Ordering is load-bearing: copy source values first, then let
                // the consumer veto ownership-sensitive columns via OnUpdate.
                CopyUpdatableScalarValues(entry, entity);
                _map.OnUpdate?.Invoke(entry, entity);
            }
            else
            {
                set.Add(entity);
            }
        }

        int changes = await dbContext.SaveChangesAsync(cancellationToken);
        if (_logger.IsEnabled(LogLevel.Debug))
        {
            _logger.LogDebug(
                "Upserted {IncomingCount} {EntityName} rows with {ChangeCount} persisted changes.",
                incomingMap.Count,
                typeof(TEntity).Name,
                changes);
        }
    }

    internal Expression<Func<TEntity, bool>> BuildKeyPredicate(List<TKey> keys)
    {
        ParameterExpression parameter = _map.KeySelectorExpr.Parameters[0];
        Expression keyBody = _map.KeySelectorExpr.Body;
        var box = new KeyBox { Keys = keys };
        MemberExpression keysAccess = Expression.Field(Expression.Constant(box), nameof(KeyBox.Keys));
        MethodCallExpression contains = Expression.Call(ContainsMethod, keysAccess, keyBody);
        return Expression.Lambda<Func<TEntity, bool>>(contains, parameter);
    }

    private static void CopyUpdatableScalarValues(
        EntityEntry<TEntity> targetEntry,
        TEntity sourceEntity)
    {
        foreach (PropertyEntry property in targetEntry.Properties)
        {
            IProperty metadata = property.Metadata;
            if (metadata.IsKey() || metadata.ValueGenerated != ValueGenerated.Never)
            {
                continue;
            }

            property.CurrentValue = metadata.PropertyInfo?.GetValue(sourceEntity);
            property.IsModified = true;
        }
    }

    private sealed class KeyBox
    {
        public List<TKey> Keys = null!;
    }
}
