using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;

namespace Tasselli.Infrastructure.Persistence;

public interface IEfUpsertMap<TDbContext, TEntity, TKey>
    where TDbContext : DbContext
    where TEntity : class
    where TKey : notnull
{
    Func<TDbContext, DbSet<TEntity>> DbSet { get; }

    /// <summary>
    /// The property that tells rows apart, or a new expression over several
    /// properties, such as row =&gt; new InvoiceKey(row.TenantId, row.Number).
    /// Where rows belong to tenants, it must contain the tenant: otherwise an
    /// incoming row updates the row of another tenant with the same number.
    /// Keys are compared by value: use a record, a tuple or an anonymous type.
    /// A class that does not override Equals is refused at the first batch.
    /// </summary>
    Expression<Func<TEntity, TKey>> KeySelectorExpr { get; }

    /// <summary>
    /// Runs after the incoming values are copied to a stored row, for example to
    /// keep a column as it was.
    /// </summary>
    Action<EntityEntry<TEntity>, TEntity>? OnUpdate { get; }

    /// <summary>
    /// Whose row it is, such as row =&gt; row.TenantId; null, the default, asks
    /// nothing, and logs a warning once when the entity has a TenantId that the
    /// key does not name. With it, a batch whose key also matches a row of another owner is
    /// refused with InvalidOperationException, and nothing is written.
    /// </summary>
    Func<TEntity, object?>? Owner => null;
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

    public Func<TEntity, object?>? Owner { get; init; }
}
