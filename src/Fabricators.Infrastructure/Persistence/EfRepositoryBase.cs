using System.Linq.Expressions;
using Fabricators.Application.Persistence;
using Fabricators.Infrastructure.DomainEvents;
using Fabricators.Kernel.Events;
using Fabricators.Kernel.Primitives;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Fabricators.Infrastructure.Persistence;

public abstract class EfRepositoryBase<TEntity, TContext>(
    IDbContextFactory<TContext> factory,
    IDomainEventsDispatcher domainEventsDispatcher,
    ILogger logger,
    Func<TContext, DbSet<TEntity>> setSelector)
    : IRepository<TEntity>
    where TEntity : class
    where TContext : DbContext
{
    protected IDbContextFactory<TContext> Factory { get; } = factory;
    protected ILogger Logger { get; } = logger;
    protected Func<TContext, DbSet<TEntity>> SetSelector { get; } = setSelector;

    protected void LogUpdateError(Exception ex) =>
        Logger.LogError(ex, "Error updating {Entity}", typeof(TEntity).Name);

    protected void LogDeleteError(Exception ex) =>
        Logger.LogError(ex, "Error deleting {Entity}", typeof(TEntity).Name);

    public async Task<TEntity?> AddAsync(TEntity resource, CancellationToken cancellationToken)
    {
        try
        {
            await using TContext dbContext = await Factory.CreateDbContextAsync(cancellationToken);
            DbSet<TEntity> set = SetSelector(dbContext);

            await set.AddAsync(resource, cancellationToken);
            await SaveChangesAndDispatchAsync(dbContext, cancellationToken);

            return resource;
        }
        catch (Exception ex)
        {
            Logger.LogError(ex, "Error adding {Entity}", typeof(TEntity).Name);
            return null;
        }
    }

    public abstract Task<TEntity?> UpdateAsync(TEntity resource, CancellationToken cancellationToken);

    public async Task<List<TEntity>> GetAsync(Expression<Func<TEntity, bool>> whereClause, CancellationToken cancellationToken)
    {
        await using TContext dbContext = await Factory.CreateDbContextAsync(cancellationToken);
        DbSet<TEntity> set = SetSelector(dbContext);

        List<TEntity> results = await set
            .AsNoTracking()
            .Where(whereClause)
            .ToListAsync(cancellationToken);

        return results;
    }

    public async Task<TEntity?> FirstOrDefaultAsync(Expression<Func<TEntity, bool>> whereClause, CancellationToken cancellationToken)
    {
        await using TContext dbContext = await Factory.CreateDbContextAsync(cancellationToken);
        DbSet<TEntity> set = SetSelector(dbContext);

        TEntity? result = await set
            .AsNoTracking()
            .FirstOrDefaultAsync(whereClause, cancellationToken);

        return result;
    }

    protected async Task<int> SaveChangesAndDispatchAsync(DbContext dbContext, CancellationToken cancellationToken)
    {
        int changes = await dbContext.SaveChangesAsync(cancellationToken);

        List<IDomainEvent> domainEvents = CollectDomainEvents(dbContext);
        foreach (IHasDomainEvents entity in dbContext.ChangeTracker
                     .Entries<IHasDomainEvents>()
                     .Select(static e => e.Entity))
        {
            entity.ClearDomainEvents();
        }
        await domainEventsDispatcher.DispatchAsync(domainEvents, cancellationToken);

        return changes;
    }

    private List<IDomainEvent> CollectDomainEvents(DbContext dbContext)
    {
        var domainEvents = dbContext.ChangeTracker
            .Entries<IHasDomainEvents>()
            .SelectMany(static e => e.Entity.DomainEvents)
            .ToList();

        return domainEvents;
    }
}
