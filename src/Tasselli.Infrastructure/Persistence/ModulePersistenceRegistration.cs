using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Tasselli.Infrastructure.Persistence;

public static class ModulePersistenceRegistration
{
    /// <summary>Registers only the scoped adapter; the host supplies its authorized EF factory.</summary>
    public static IServiceCollection AddTasselliModuleDbContext<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        Type implementation = typeof(ModuleDbContextFactory<TContext>);
        if (
            services.Any(value =>
                value.ServiceType == typeof(IModuleDbContextFactory)
                && !value.IsKeyedService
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

    /// <summary>
    /// Registers the scoped adapter of one of several contexts under a key. A
    /// module asks for it with FromKeyedServices and the same key; the factory
    /// without a key does not change. One key names one context: another
    /// context under it throws InvalidOperationException.
    /// </summary>
    public static IServiceCollection AddTasselliModuleDbContext<TContext>(
        this IServiceCollection services,
        string key
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        Type implementation = typeof(ModuleDbContextFactory<TContext>);
        if (
            services.Any(value =>
                value.ServiceType == typeof(IModuleDbContextFactory)
                && value.IsKeyedService
                && key.Equals(value.ServiceKey)
                && (
                    value.KeyedImplementationType != implementation
                    || value.Lifetime != ServiceLifetime.Scoped
                )
            )
        )
        {
            throw new InvalidOperationException(
                $"A different module context factory is registered with the key {key}."
            );
        }
        services.TryAddKeyedScoped<
            IModuleDbContextFactory,
            ModuleDbContextFactory<TContext>
        >(key);
        return services;
    }

    /// <summary>Opt in to composition-aware EF caching; does not configure a database or model.</summary>
    public static DbContextOptionsBuilder UseTasselliModuleModelCache(
        this DbContextOptionsBuilder options
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.ReplaceService<
            IModelCacheKeyFactory,
            ModuleModelCacheKeyFactory
        >();
    }

    public static DbContextOptionsBuilder<TContext> UseTasselliModuleModelCache<TContext>(
        this DbContextOptionsBuilder<TContext> options
    )
        where TContext : DbContext
    {
        ((DbContextOptionsBuilder)options).UseTasselliModuleModelCache();
        return options;
    }
}
