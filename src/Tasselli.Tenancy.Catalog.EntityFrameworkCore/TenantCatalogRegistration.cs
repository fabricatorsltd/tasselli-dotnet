using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Tenancy.Catalog;

/// <summary>Gives each tenant a database of its own (RFC 0017).</summary>
public static class TenantCatalogRegistration
{
    /// <summary>
    /// Registers the ITenantDatabaseRouter over the catalog in the account
    /// database, the ITenantScope that checks a tenant before its work starts,
    /// and the IDbContextFactory of TTenant, which opens the database of the
    /// running tenant and throws TenantRequiredException outside one. Call it
    /// before the features that use the router. TAccount needs its own
    /// IDbContextFactory and maps the catalog with ApplyTasselliTenantCatalog;
    /// TTenant maps ApplyTasselliTenantIdentity and is registered nowhere
    /// else. Requires an ISecretProtector. The host does not start while the
    /// catalog cannot be read. A TTenant that is injected belongs to the
    /// tenant in which it was first resolved: a request that enters several
    /// tenants creates a context inside each one, from IDbContextFactory.
    /// </summary>
    /// <typeparam name="TAccount">The context of the account database.</typeparam>
    /// <typeparam name="TTenant">The context of a tenant database.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <param name="configureTenant">Selects the EF Core provider for a connection string. It varies nothing else between tenants: a data source or a logger factory of its own makes EF Core build its internal services once per tenant. ConfigureDbContext of TTenant adds what is the same for all.</param>
    /// <param name="configure">Sets the catalog options.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliTenantDatabases<
        TAccount,
        TTenant
    >(
        this IServiceCollection services,
        Action<DbContextOptionsBuilder, string> configureTenant,
        Action<TenantCatalogOptions<TAccount>>? configure = null
    )
        where TAccount : DbContext
        where TTenant : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureTenant);
        // One type derived from the other would make a tenant context look
        // like the account database.
        if (
            typeof(TAccount).IsAssignableFrom(typeof(TTenant))
            || typeof(TTenant).IsAssignableFrom(typeof(TAccount))
        )
        {
            throw new InvalidOperationException(
                "The account database and the tenant databases need two context types, neither derived from the other."
            );
        }
        if (
            services.Any(descriptor =>
                descriptor.ServiceType == typeof(ITenantDatabaseRouter)
            )
        )
        {
            throw new InvalidOperationException(
                "A tenant database router is already registered; call AddTasselliTenantDatabases once, before the features that use the router."
            );
        }
        services
            .AddOptions<TenantCatalogOptions<TAccount>>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid tenant catalog configuration."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(ISecretProtector)),
                "AddTasselliTenantDatabases needs an ISecretProtector, for example from AddTasselliDataProtection."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IDbContextFactory<TAccount>)),
                "AddTasselliTenantDatabases needs an IDbContextFactory of the account context, for example from AddDbContextFactory."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    !registered.IsService(typeof(DbContextOptions<TTenant>)),
                "The tenant context is registered with AddDbContext or a factory of its own; AddTasselliTenantDatabases registers it. Use ConfigureDbContext for its options."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(provider => new TenantAccountFactories<TAccount>(
            provider,
            Options<TAccount>(provider),
            inner => inner.GetRequiredService<IDbContextFactory<TAccount>>()
        ));
        services.AddSingleton(provider =>
        {
            TenantCatalogOptions<TAccount> options = Options<TAccount>(
                provider
            );
            TenantAccountFactories<TAccount> accounts =
                provider.GetRequiredService<TenantAccountFactories<TAccount>>();
            return new TenantCatalog(
                new EfTenantCatalogSource<TAccount>(
                    () => accounts.Catalog,
                    provider.GetServices<TenantDatabaseAccessRequirement>()
                ),
                new(
                    options.RequiredSchemaVersion,
                    options.RefreshInterval,
                    options.MaximumStaleness,
                    options.IdentityInterval
                ),
                provider.GetRequiredService<TimeProvider>(),
                provider.GetRequiredService<ILogger<TenantCatalog>>()
            );
        });
        services.AddSingleton(provider => new TenantDatabases<TTenant>(
            provider.GetRequiredService<TenantCatalog>(),
            configureTenant,
            provider,
            provider.GetRequiredService<ILogger<TenantDatabases<TTenant>>>()
        ));
        services.AddSingleton<ITenantDatabaseRouter>(
            provider => new CatalogTenantRouter<TAccount, TTenant>(
                provider.GetRequiredService<TenantCatalog>(),
                provider.GetRequiredService<TenantDatabases<TTenant>>(),
                provider.GetRequiredService<TenantAccountFactories<TAccount>>(),
                Options<TAccount>(provider).TenantOfScope
            )
        );
        // Over the plain scope of an earlier registration; a later one adds
        // none when it finds this.
        services.RemoveAll<ITenantScope>();
        services.AddSingleton<ITenantScope, CatalogTenantScope<TTenant>>();
        services.RemoveAll<IDbContextFactory<TTenant>>();
        services.AddSingleton<
            IDbContextFactory<TTenant>,
            TenantDbContextFactory<TTenant>
        >();
        services.RemoveAll<TTenant>();
        services.AddScoped(provider =>
            provider
                .GetRequiredService<IDbContextFactory<TTenant>>()
                .CreateDbContext()
        );
        services.AddSingleton<
            IHostedService,
            TenantCatalogRefresher<TAccount, TTenant>
        >();
        // Its start check reads the catalog and stops a host that cannot.
        return services.RequireTenantDatabaseAccess(
            TenantDatabaseAccess.Application
        );
    }

    private static TenantCatalogOptions<TAccount> Options<TAccount>(
        IServiceProvider provider
    )
        where TAccount : DbContext =>
        provider
            .GetRequiredService<IOptions<TenantCatalogOptions<TAccount>>>()
            .Value;
}
