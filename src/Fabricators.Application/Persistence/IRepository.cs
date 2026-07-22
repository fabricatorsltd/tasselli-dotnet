using System.Linq.Expressions;

namespace Fabricators.Application.Persistence;

public interface IRepository<TEntity>
{
    Task<TEntity?> AddAsync(TEntity resource, CancellationToken cancellationToken);
    Task<TEntity?> UpdateAsync(TEntity resource, CancellationToken cancellationToken);
    Task<List<TEntity>> GetAsync(Expression<Func<TEntity, bool>> whereClause, CancellationToken cancellationToken);
    Task<TEntity?> FirstOrDefaultAsync(Expression<Func<TEntity, bool>> whereClause, CancellationToken cancellationToken);
}

public interface IRepositoryWithAddIdentity<TEntity>
{
    Task<TEntity?> AddWithIdentityAsync(TEntity resource, CancellationToken cancellationToken);
}

public interface IRepository<TEntity, in T1> : IRepository<TEntity>
{
    Task<TEntity?> GetAsync(T1 resourceId, CancellationToken cancellationToken);
    Task<bool> DeleteAsync(T1 resourceId, CancellationToken cancellationToken);
}

public interface IRepository<TEntity, in T1, in T2> : IRepository<TEntity>
{
    Task<TEntity?> GetAsync(T1 resourceId, T2 secondResourceId, CancellationToken cancellationToken);
    Task<bool> DeleteAsync(T1 resourceId, T2 secondResourceId, CancellationToken cancellationToken);
}

public interface IRepository<TEntity, in T1, in T2, in T3> : IRepository<TEntity>
{
    Task<TEntity?> GetAsync(T1 resourceId, T2 secondResourceId, T3 thirdResourceId, CancellationToken cancellationToken);
    Task<bool> DeleteAsync(T1 resourceId, T2 secondResourceId, T3 thirdResourceId, CancellationToken cancellationToken);
}

public interface IRepository<TEntity, in T1, in T2, in T3, in T4> : IRepository<TEntity>
{
    Task<TEntity?> GetAsync(T1 resourceId, T2 secondResourceId, T3 thirdResourceId, T4 fourthResourceId, CancellationToken cancellationToken);
    Task<bool> DeleteAsync(T1 resourceId, T2 secondResourceId, T3 thirdResourceId, T4 fourthResourceId, CancellationToken cancellationToken);
}
