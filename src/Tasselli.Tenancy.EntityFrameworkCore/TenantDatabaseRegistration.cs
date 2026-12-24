using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Tasselli.Tenancy;

public static class TenantDatabaseRegistration
{
    /// <summary>
    /// Registers the built-in router for a host with one database: index 0,
    /// also the account database, IndexOfAsync answers 0 for any context.
    /// Contexts come from the registered IDbContextFactory of TContext;
    /// sealerContextFactory and retentionContextFactory connect as their own
    /// principals. A router registered earlier is kept; passing a principal
    /// factory then throws, so call this before the features that use it.
    /// </summary>
    public static IServiceCollection AddTasselliSingleTenantDatabase<TContext>(
        this IServiceCollection services,
        Func<
            IServiceProvider,
            IDbContextFactory<TContext>
        >? sealerContextFactory = null,
        Func<
            IServiceProvider,
            IDbContextFactory<TContext>
        >? retentionContextFactory = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        AddStartCheck(services);
        if (
            services.Any(descriptor =>
                descriptor.ServiceType == typeof(ITenantDatabaseRouter)
            )
        )
        {
            if (
                sealerContextFactory is not null
                || retentionContextFactory is not null
            )
            {
                throw new InvalidOperationException(
                    "A tenant database router is already registered; call AddTasselliSingleTenantDatabase with its principal factories before the features that use it."
                );
            }
            return services;
        }
        services.AddSingleton<ITenantDatabaseRouter>(
            provider => new SingleTenantDatabaseRouter<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>(),
                sealerContextFactory?.Invoke(provider),
                retentionContextFactory?.Invoke(provider),
                provider
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger<ITenantDatabaseRouter>()
            )
        );
        return services;
    }

    /// <summary>
    /// Declares that a feature opens databases with this access role. At
    /// start the host checks the router (non-negative, unique indexes, the
    /// account database listed) and refuses Retention without a principal of
    /// its own, and with AddTasselliTenantDatabases the Sealer too.
    /// </summary>
    public static IServiceCollection RequireTenantDatabaseAccess(
        this IServiceCollection services,
        TenantDatabaseAccess access
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        if (!Enum.IsDefined(access))
        {
            throw new ArgumentOutOfRangeException(nameof(access));
        }
        AddStartCheck(services);
        services.AddSingleton(new TenantDatabaseAccessRequirement(access));
        return services;
    }

    private static void AddStartCheck(IServiceCollection services) =>
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                TenantDatabaseStartCheck
            >()
        );
}
