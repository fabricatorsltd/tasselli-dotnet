using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Tenancy;

namespace Tasselli.Workflows.EntityFrameworkCore;

/// <summary>Registers workflows drawn at run time (RFC 0023). A host that does not call it sees no change.</summary>
public static class WorkflowRegistration
{
    /// <summary>
    /// Declares the entities that have a workflow, and what an administrator
    /// can use in it. Add the store with AddTasselliWorkflowStore. A wrong
    /// declaration throws here. Calling it twice throws
    /// InvalidOperationException.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="workflows">Declares the kinds.</param>
    /// <param name="configure">Sets the options.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliWorkflows(
        this IServiceCollection services,
        Action<WorkflowsBuilder> workflows,
        Action<WorkflowOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(workflows);
        if (services.Any(item => item.ServiceType == typeof(WorkflowKinds)))
        {
            throw new InvalidOperationException(
                "AddTasselliWorkflows is called once."
            );
        }
        var builder = new WorkflowsBuilder();
        workflows(builder);
        services.AddSingleton(new WorkflowKinds(builder.Kinds));
        foreach (
            Type action in builder
                .Kinds.SelectMany(kind => kind.Actions.Values)
                .Select(action => action.Implementation)
        )
        {
            services.TryAddScoped(action);
        }
        services
            .AddOptions<WorkflowOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid workflow configuration."
            )
            .ValidateOnStart();
        return services;
    }

    /// <summary>
    /// Registers IWorkflows, IWorkflowManagement and IWorkflowWriter as scoped
    /// services over the databases of the ITenantDatabaseRouter (a host with one database
    /// registers AddTasselliSingleTenantDatabase), and the check of every save
    /// of TContext, which refuses a state that was set without its workflow.
    /// Call it for each context that maps a kind, after AddTasselliWorkflows
    /// and before AddTasselliTenantRows. An interceptor registered after it can
    /// still change a state unseen. The host maps the tables with
    /// ApplyTasselliWorkflows and the state with HasWorkflowState; start fails
    /// when either is missing, when no such context maps a kind, and when a
    /// declared permission is not in the PermissionCatalog. Start also fails
    /// when Notifications, Mail or Webhook of a kind names a feature that is
    /// registered but whose type or tables are missing, and when the audit
    /// trail is registered and the context does not map its tables. It reads no
    /// database. A context that cannot be built at the start, such as the one
    /// of a tenant database, is checked when it is first used.
    /// </summary>
    /// <typeparam name="TContext">The context that holds the entities.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliWorkflowStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        if (!services.Any(item => item.ServiceType == typeof(WorkflowKinds)))
        {
            throw new InvalidOperationException(
                "AddTasselliWorkflowStore needs AddTasselliWorkflows registered first."
            );
        }
        // Twice for one context, the interceptor would see every save twice.
        if (
            services.Any(item =>
                item.ServiceType == typeof(IWorkflowStoreContext)
                && item.ImplementationType
                    == typeof(WorkflowStoreContext<TContext>)
            )
        )
        {
            return services;
        }
        services.AddSingleton<
            IWorkflowStoreContext,
            WorkflowStoreContext<TContext>
        >();
        services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Application);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IWorkflowEffects, EfWorkflowEffects>();
        services.TryAddSingleton<WorkflowModels>();
        services.TryAddSingleton<WorkflowVersions>();
        services.TryAddSingleton<WorkflowSaveInterceptor>();
        services.TryAddScoped<WorkflowScopes>();
        services.TryAddScoped<IWorkflows, EfWorkflows>();
        services.TryAddScoped<IWorkflowManagement, EfWorkflowManagement>();
        services.TryAddScoped<IWorkflowWriter, EfWorkflowManagement>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, WorkflowStartCheck>()
        );
        services.ConfigureDbContext<TContext>(
            (provider, options) =>
                options.AddInterceptors(
                    provider.GetRequiredService<WorkflowSaveInterceptor>()
                )
        );
        return services;
    }
}
