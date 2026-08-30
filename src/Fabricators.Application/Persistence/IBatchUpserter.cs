using System.Linq.Expressions;

namespace Fabricators.Application.Persistence;

public interface IBatchUpserter<TEntity, TKey>
    where TEntity : class
    where TKey : notnull
{
    Task UpsertBatchAsync(
        IReadOnlyCollection<TEntity> incoming,
        Expression<Func<TEntity, bool>>? scope,
        CancellationToken cancellationToken);
}
