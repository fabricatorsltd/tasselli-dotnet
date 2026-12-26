using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Security.Erasure;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

/// <summary>Registers the webhook store, writer, dispatcher and erasure.</summary>
public static class WebhookStoreRegistration
{
    /// <summary>
    /// Registers the writer, the publisher, the hosted dispatcher, the
    /// management services (IWebhookSubscriptions and IWebhookVerification) and
    /// the subject erasure over the databases of the ITenantDatabaseRouter (a
    /// host with one database registers AddTasselliSingleTenantDatabase), and
    /// the work hint that passes a database at once after a TContext save
    /// commits messages or deliveries. Requires
    /// AddTasselliWebhooks, an ISecretProtector and an IBinarySecretProtector;
    /// start fails without them, and without the router. The host maps the
    /// tables with ApplyTasselliWebhooks in every database that holds a
    /// scope's webhooks.
    /// </summary>
    /// <typeparam name="TContext">The context type the work hint attaches to.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Sets the dispatcher options.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliWebhookStore<TContext>(
        this IServiceCollection services,
        Action<WebhookStoreOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        if (
            !services.Any(item =>
                item.ServiceType == typeof(WebhookTypeRegistry)
            )
        )
        {
            throw new InvalidOperationException(
                "AddTasselliWebhookStore needs AddTasselliWebhooks registered first."
            );
        }
        services
            .AddOptions<WebhookStoreOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid webhook store configuration."
            )
            .ValidateOnStart();
        services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Application);
        services.TryAddSingleton<WebhookPorts>();
        services.TryAddSingleton<WebhookSignals>();
        services.TryAddSingleton<WebhookRuntime>();
        services.TryAddSingleton<IWebhookWriter, EfWebhookWriter>();
        services.TryAddSingleton<IWebhookPublisher, EfWebhookPublisher>();
        services.TryAddSingleton<
            IWebhookSubscriptions,
            EfWebhookSubscriptions
        >();
        services.TryAddSingleton<
            IWebhookVerification,
            EfWebhookSubscriptions
        >();
        services.TryAddSingleton<
            IWebhookSecretResealer,
            EfWebhookSubscriptions
        >();
        services.TryAddSingleton<IWebhookScopeGroups, EfWebhookSubscriptions>();
        services.TryAddSingleton<IWebhookTraceReader, EfWebhookSubscriptions>();
        services.TryAddSingleton<WebhookDispatcher>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, WebhookDispatcher>(
                provider => provider.GetRequiredService<WebhookDispatcher>()
            )
        );
        services.TryAddSingleton(
            provider => new TenantDatabaseWorkHintInterceptor<WebhookMessageRecord>(
                provider.GetRequiredService<ITenantDatabaseRouter>(),
                provider.GetRequiredService<WebhookDispatcher>().Passes
            )
        );
        services.TryAddSingleton(
            provider => new TenantDatabaseWorkHintInterceptor<WebhookDeliveryRecord>(
                provider.GetRequiredService<ITenantDatabaseRouter>(),
                provider.GetRequiredService<WebhookDispatcher>().Passes
            )
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISubjectErasureStore,
                EfWebhookErasure
            >()
        );
        WebhookRecoveryRegistration.Add(services);
        return services.AddTasselliWebhookWorkHint<TContext>();
    }

    /// <summary>
    /// Attaches the webhook work hint to another context type, such as a
    /// tenant database whose DbContext differs from the first one: a save that
    /// commits messages or deliveries on it passes its database at once. Call
    /// it after AddTasselliWebhookStore. For options built by hand, add the
    /// registered WebhookWorkHintForwarder as an interceptor instead.
    /// </summary>
    /// <typeparam name="TOtherContext">The context type.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliWebhookWorkHint<TOtherContext>(
        this IServiceCollection services
    )
        where TOtherContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<WebhookWorkHintForwarder>();
        services.ConfigureDbContext<TOtherContext>(
            (provider, options) =>
                options.AddInterceptors(
                    provider.GetRequiredService<WebhookWorkHintForwarder>()
                )
        );
        return services;
    }

    /// <summary>
    /// Reports the webhook queue as gauges on the Tasselli.Webhooks meter: the
    /// deliveries that wait, how long the oldest due one has waited, the
    /// messages not fanned out yet, and the subscriptions by state and reason.
    /// A hosted sampler reads every database of the ITenantDatabaseRouter at
    /// an interval, except those of a suspended tenant, whose deliveries wait
    /// on purpose. It needs the router and the mapped tables, not the
    /// dispatcher, so any one process of the application can register it.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Sets the interval and the count limit.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliWebhookQueueMetrics(
        this IServiceCollection services,
        Action<WebhookQueueMetricsOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<WebhookQueueMetricsOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid webhook queue metrics configuration."
            )
            .ValidateOnStart();
        services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Application);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<WebhookQueueSampler>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, WebhookQueueSampler>(
                provider => provider.GetRequiredService<WebhookQueueSampler>()
            )
        );
        return services;
    }
}

/// <summary>
/// The webhook work hint as an EF Core interceptor, registered by
/// AddTasselliWebhookStore; add it to context options built by hand. It
/// resolves the hints at the first save, so a router that needs the context's
/// own factory is not resolved while the options are built.
/// </summary>
public sealed class WebhookWorkHintForwarder(IServiceProvider services)
    : SaveChangesInterceptor,
        IDbTransactionInterceptor
{
    // Null when this process does not dispatch: no pass waits for a hint.
    private readonly Lazy<WebhookHints?> _inner = new(() =>
        services.GetRequiredService<WebhookRuntime>().Dispatch
            ? new WebhookHints(
                services.GetRequiredService<
                    TenantDatabaseWorkHintInterceptor<WebhookMessageRecord>
                >(),
                services.GetRequiredService<
                    TenantDatabaseWorkHintInterceptor<WebhookDeliveryRecord>
                >()
            )
            : null
    );

    /// <inheritdoc/>
    public override InterceptionResult<int> SavingChanges(
        DbContextEventData eventData,
        InterceptionResult<int> result
    )
    {
        if (_inner.Value is not { } hints)
        {
            return result;
        }
        hints.Messages.SavingChanges(eventData, result);
        return hints.Deliveries.SavingChanges(eventData, result);
    }

    /// <inheritdoc/>
    public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        if (_inner.Value is not { } hints)
        {
            return result;
        }
        await hints.Messages.SavingChangesAsync(
            eventData,
            result,
            cancellationToken
        );
        return await hints.Deliveries.SavingChangesAsync(
            eventData,
            result,
            cancellationToken
        );
    }

    /// <inheritdoc/>
    public override int SavedChanges(
        SaveChangesCompletedEventData eventData,
        int result
    )
    {
        if (_inner.Value is not { } hints)
        {
            return result;
        }
        hints.Messages.SavedChanges(eventData, result);
        return hints.Deliveries.SavedChanges(eventData, result);
    }

    /// <inheritdoc/>
    public override async ValueTask<int> SavedChangesAsync(
        SaveChangesCompletedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    )
    {
        if (_inner.Value is not { } hints)
        {
            return result;
        }
        await hints.Messages.SavedChangesAsync(
            eventData,
            result,
            cancellationToken
        );
        return await hints.Deliveries.SavedChangesAsync(
            eventData,
            result,
            cancellationToken
        );
    }

    /// <inheritdoc/>
    public override void SaveChangesFailed(DbContextErrorEventData eventData)
    {
        if (_inner.Value is not { } hints)
        {
            return;
        }
        hints.Messages.SaveChangesFailed(eventData);
        hints.Deliveries.SaveChangesFailed(eventData);
    }

    /// <inheritdoc/>
    public override async Task SaveChangesFailedAsync(
        DbContextErrorEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        if (_inner.Value is not { } hints)
        {
            return;
        }
        await hints.Messages.SaveChangesFailedAsync(
            eventData,
            cancellationToken
        );
        await hints.Deliveries.SaveChangesFailedAsync(
            eventData,
            cancellationToken
        );
    }

    /// <inheritdoc/>
    public void TransactionCommitted(
        DbTransaction transaction,
        TransactionEndEventData eventData
    )
    {
        if (_inner.Value is not { } hints)
        {
            return;
        }
        hints.Messages.TransactionCommitted(transaction, eventData);
        hints.Deliveries.TransactionCommitted(transaction, eventData);
    }

    /// <inheritdoc/>
    public async Task TransactionCommittedAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        if (_inner.Value is not { } hints)
        {
            return;
        }
        await hints.Messages.TransactionCommittedAsync(
            transaction,
            eventData,
            cancellationToken
        );
        await hints.Deliveries.TransactionCommittedAsync(
            transaction,
            eventData,
            cancellationToken
        );
    }

    /// <inheritdoc/>
    public void TransactionRolledBack(
        DbTransaction transaction,
        TransactionEndEventData eventData
    )
    {
        if (_inner.Value is not { } hints)
        {
            return;
        }
        hints.Messages.TransactionRolledBack(transaction, eventData);
        hints.Deliveries.TransactionRolledBack(transaction, eventData);
    }

    /// <inheritdoc/>
    public async Task TransactionRolledBackAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        if (_inner.Value is not { } hints)
        {
            return;
        }
        await hints.Messages.TransactionRolledBackAsync(
            transaction,
            eventData,
            cancellationToken
        );
        await hints.Deliveries.TransactionRolledBackAsync(
            transaction,
            eventData,
            cancellationToken
        );
    }

    /// <inheritdoc/>
    public void TransactionFailed(
        DbTransaction transaction,
        TransactionErrorEventData eventData
    )
    {
        if (_inner.Value is not { } hints)
        {
            return;
        }
        hints.Messages.TransactionFailed(transaction, eventData);
        hints.Deliveries.TransactionFailed(transaction, eventData);
    }

    /// <inheritdoc/>
    public async Task TransactionFailedAsync(
        DbTransaction transaction,
        TransactionErrorEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        if (_inner.Value is not { } hints)
        {
            return;
        }
        await hints.Messages.TransactionFailedAsync(
            transaction,
            eventData,
            cancellationToken
        );
        await hints.Deliveries.TransactionFailedAsync(
            transaction,
            eventData,
            cancellationToken
        );
    }

    private sealed record WebhookHints(
        TenantDatabaseWorkHintInterceptor<WebhookMessageRecord> Messages,
        TenantDatabaseWorkHintInterceptor<WebhookDeliveryRecord> Deliveries
    )
    {
        public override string ToString() => "[webhook work hints]";
    }
}
