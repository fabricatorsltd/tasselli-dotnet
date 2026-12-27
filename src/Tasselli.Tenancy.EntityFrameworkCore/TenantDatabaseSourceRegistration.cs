using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy;

/// <summary>Registers the tenants of a host that keeps its own list (RFC 0017).</summary>
public static class TenantDatabaseSourceRegistration
{
    /// <summary>
    /// Registers the ITenantDatabaseRouter over the list and the contexts of
    /// TSource, for a host with a database for each tenant that keeps its own
    /// list of tenants, and the ITenantScope that refuses an unknown or a
    /// suspended tenant. Index 0 is the account database, opened with the
    /// IDbContextFactory of TAccount. Call it before the features that use the
    /// router. TSource is a singleton; one that you registered earlier is
    /// used. The host does not start while the list cannot be read or breaks a
    /// rule. A host without a list of its own calls AddTasselliTenantDatabases,
    /// which also checks the identity of each database.
    /// </summary>
    /// <typeparam name="TAccount">The context of the account database.</typeparam>
    /// <typeparam name="TSource">The host's code that lists the tenants and opens their databases.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Sets the roles, the intervals and the account factories.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliTenantDatabaseSource<
        TAccount,
        TSource
    >(
        this IServiceCollection services,
        Action<TenantDatabaseSourceOptions<TAccount>>? configure = null
    )
        where TAccount : DbContext
        where TSource : class, ITenantDatabaseSource
    {
        ArgumentNullException.ThrowIfNull(services);
        if (
            services.Any(descriptor =>
                descriptor.ServiceType == typeof(ITenantDatabaseRouter)
            )
        )
        {
            throw new InvalidOperationException(
                "A tenant database router is already registered; call AddTasselliTenantDatabaseSource once, before the features that use the router."
            );
        }
        services
            .AddOptions<TenantDatabaseSourceOptions<TAccount>>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid tenant database source configuration."
            )
            .Validate(
                options => options.HasWholeRoles(),
                "AddTasselliTenantDatabaseSource needs both parts of a role: Sealer in Roles with AccountSealerContextFactory, Retention in Roles with AccountRetentionContextFactory."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IDbContextFactory<TAccount>)),
                "AddTasselliTenantDatabaseSource needs an IDbContextFactory of the account context, for example from AddDbContextFactory."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<TSource>();
        services.AddSingleton(provider => new HostTenantSource(() =>
            provider.GetRequiredService<TSource>()
        ));
        services.AddSingleton(provider =>
        {
            TenantDatabaseSourceOptions<TAccount> options = Options<TAccount>(
                provider
            );
            return new HostTenantList(
                provider.GetRequiredService<HostTenantSource>(),
                options.RefreshInterval,
                options.MaximumStaleness,
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<ILogger<HostTenantList>>()
            );
        });
        services.AddSingleton<ITenantDatabaseRouter>(
            provider => new HostTenantRouter<TAccount>(
                provider.GetRequiredService<HostTenantList>(),
                provider.GetRequiredService<HostTenantSource>(),
                Options<TAccount>(provider),
                provider
            )
        );
        // Over the plain scope of an earlier registration; a later one adds
        // none when it finds this.
        services.RemoveAll<ITenantScope>();
        services.AddSingleton<ITenantScope, HostTenantScope>();
        services.AddSingleton<
            IHostedService,
            HostTenantListRefresher<TAccount>
        >();
        // Its start check reads the list and stops a host that cannot.
        return services.RequireTenantDatabaseAccess(
            TenantDatabaseAccess.Application
        );
    }

    private static TenantDatabaseSourceOptions<TAccount> Options<TAccount>(
        IServiceProvider provider
    )
        where TAccount : DbContext =>
        provider
            .GetRequiredService<
                IOptions<TenantDatabaseSourceOptions<TAccount>>
            >()
            .Value;
}
