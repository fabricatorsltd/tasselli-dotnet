using System.Linq.Expressions;

namespace Tasselli.Application.Persistence;

public interface IBatchUpserter<TEntity, TKey>
    where TEntity : class
    where TKey : notnull
{
    /// <summary>
    /// Inserts the incoming rows, or updates the stored rows with the same key. The
    /// key alone decides which stored row is updated: where rows belong to tenants,
    /// it must contain the tenant, for example a record struct with the tenant and
    /// the number. The scope must not be null and states which rows the caller
    /// means. It does not filter: a stored row outside it is updated too when its
    /// key matches, so it does not protect the rows of another tenant. A map with an
    /// Owner refuses such a batch.
    /// </summary>
    Task UpsertBatchAsync(
        IReadOnlyCollection<TEntity> incoming,
        Expression<Func<TEntity, bool>>? scope,
        CancellationToken cancellationToken);
}
