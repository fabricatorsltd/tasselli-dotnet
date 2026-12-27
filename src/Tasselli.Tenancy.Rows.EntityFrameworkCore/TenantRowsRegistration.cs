using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy.Rows;

/// <summary>Protects the tables that hold the rows of many tenants (RFC 0017).</summary>
public static class TenantRowsRegistration
{
    /// <summary>
    /// Protects the rows of a context whose tables hold many tenants, as
    /// IsTenantOwned and IsSharedByTenants declare them. A save gives new rows
    /// the current tenant and throws TenantRowException, before anything is
    /// written, for a row of another one. A save that deletes a row looks at
    /// every tracked one, because EF Core can cascade to rows that did not
    /// change. Registers ITenantScope and ITenantRows too. Call it after every
    /// other registration that adds a save interceptor to TContext, such as
    /// AddTasselliAuditTrail. Start fails when an entity is neither owned nor
    /// shared, when a table with rows of a tenant has no tenant column (an
    /// owned type in its own table, table-per-type inheritance, a split
    /// entity), when a stored procedure saves them, or when the interceptors
    /// are in another order. The tables that Tasselli maps need no declaration.
    /// </summary>
    public static IServiceCollection AddTasselliTenantRows<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<ITenantScope, TenantScope>();
        services.TryAddSingleton<ITenantRows, TenantRowsAcross>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                TenantRowsStartCheck<TContext>
            >()
        );
        // Interceptors run in the order of these registrations. A second call
        // takes its place after the registrations made in between.
        for (int index = services.Count - 1; index >= 0; index--)
        {
            if (
                services[index] is
                {
                    IsKeyedService: false,
                    ImplementationInstance: Interceptor<TContext>,
                }
            )
            {
                services.RemoveAt(index);
            }
        }
        services.Insert(0, Adding<TContext>(TenantRowStamp.Instance));
        services.Add(Adding<TContext>(TenantRowCheck.Instance));
        return services;
    }

    /// <summary>
    /// For a context that only reads the rows of the current tenant and is not
    /// registered with AddTasselliTenantRows, such as one built by hand. Every
    /// SaveChanges throws TenantRowException. ExecuteUpdate and ExecuteDelete
    /// do not go through it.
    /// </summary>
    public static DbContextOptionsBuilder UseTasselliReadOnlyTenantRows(
        this DbContextOptionsBuilder options
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.AddInterceptors(TenantRowRefusal.Instance);
    }

    private static ServiceDescriptor Adding<TContext>(IInterceptor interceptor)
        where TContext : DbContext =>
        ServiceDescriptor.Singleton<IDbContextOptionsConfiguration<TContext>>(
            new Interceptor<TContext>(interceptor)
        );

    // What ConfigureDbContext registers, in a type that can be found again.
    private sealed class Interceptor<TContext>(IInterceptor interceptor)
        : IDbContextOptionsConfiguration<TContext>
        where TContext : DbContext
    {
        public void Configure(
            IServiceProvider serviceProvider,
            DbContextOptionsBuilder optionsBuilder
        ) => optionsBuilder.AddInterceptors(interceptor);
    }
}
