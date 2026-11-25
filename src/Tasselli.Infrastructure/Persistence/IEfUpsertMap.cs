using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;

namespace Fabricators.Infrastructure.Persistence;

public interface IEfUpsertMap<TDbContext, TEntity, TKey>
    where TDbContext : DbContext
    where TEntity : class
    where TKey : notnull
{
    Func<TDbContext, DbSet<TEntity>> DbSet { get; }

    Expression<Func<TEntity, TKey>> KeySelectorExpr { get; }

    Action<EntityEntry<TEntity>, TEntity>? OnUpdate { get; }
}

public sealed class EfUpsertMap<TDbContext, TEntity, TKey>(
    Func<TDbContext, DbSet<TEntity>> dbSet,
    Expression<Func<TEntity, TKey>> keySelectorExpr,
    Action<EntityEntry<TEntity>, TEntity>? onUpdate = null)
    : IEfUpsertMap<TDbContext, TEntity, TKey>
    where TDbContext : DbContext
    where TEntity : class
    where TKey : notnull
{
    public Func<TDbContext, DbSet<TEntity>> DbSet { get; } = dbSet;

    public Expression<Func<TEntity, TKey>> KeySelectorExpr { get; } = keySelectorExpr;

    public Action<EntityEntry<TEntity>, TEntity>? OnUpdate { get; } = onUpdate;
}
