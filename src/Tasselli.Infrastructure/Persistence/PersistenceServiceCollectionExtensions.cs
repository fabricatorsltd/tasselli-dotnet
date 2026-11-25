using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Persistence;

namespace Tasselli.Infrastructure.Persistence;

public static class PersistenceServiceCollectionExtensions
{
    public static IServiceCollection AddEfBatchUpserter<TDbContext, TEntity, TKey>(
        this IServiceCollection services)
        where TDbContext : DbContext
        where TEntity : class
        where TKey : notnull
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddScoped<IBatchUpserter<TEntity, TKey>, EfBatchUpserter<TDbContext, TEntity, TKey>>();
        return services;
    }
}
