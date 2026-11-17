using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Infrastructure.Persistence;

public static class ModulePersistenceRegistration
{
    /// <summary>Registers only the scoped adapter; the host supplies its authorized EF factory.</summary>
    public static IServiceCollection AddFoundationModuleDbContext<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        Type implementation = typeof(ModuleDbContextFactory<TContext>);
        if (
            services.Any(value =>
                value.ServiceType == typeof(IModuleDbContextFactory)
                && (
                    value.ImplementationType != implementation
                    || value.Lifetime != ServiceLifetime.Scoped
                )
            )
        )
        {
            throw new InvalidOperationException(
                "A different module context factory is registered."
            );
        }
        services.TryAddScoped<
            IModuleDbContextFactory,
            ModuleDbContextFactory<TContext>
        >();
        return services;
    }

    /// <summary>Opt in to composition-aware EF caching; does not configure a database or model.</summary>
    public static DbContextOptionsBuilder UseFoundationModuleModelCache(
        this DbContextOptionsBuilder options
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.ReplaceService<
            IModelCacheKeyFactory,
            ModuleModelCacheKeyFactory
        >();
    }

    public static DbContextOptionsBuilder<TContext> UseFoundationModuleModelCache<TContext>(
        this DbContextOptionsBuilder<TContext> options
    )
        where TContext : DbContext
    {
        ((DbContextOptionsBuilder)options).UseFoundationModuleModelCache();
        return options;
    }
}
