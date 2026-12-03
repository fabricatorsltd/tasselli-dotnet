using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

/// <summary>
/// The mail templates the dispatcher sends with, shipped in en and it. Serve
/// them through the host's template store: combine Packaged with the host's
/// own package, or sync it into the EF store.
/// </summary>
public static class NotificationMailTemplates
{
    /// <summary>The app id of the notification mail templates and outbox items.</summary>
    public const string AppId = "tasselli";

    /// <summary>The template of one notification mail.</summary>
    public const string NotificationKey = "tasselli.notification";

    /// <summary>The template of one digest mail.</summary>
    public const string DigestKey = "tasselli.notification-digest";

    private static readonly Lazy<PackagedMailTemplates> Templates = new(() =>
        PackagedMailTemplates.FromAssembly(
            typeof(NotificationMailTemplates).Assembly,
            "Tasselli.Infrastructure.Notifications.MailTemplates."
        )
    );

    /// <summary>The packaged templates, loaded and checked on first use.</summary>
    public static PackagedMailTemplates Packaged => Templates.Value;
}

public static class NotificationDispatcherRegistration
{
    /// <summary>
    /// Registers the hosted notification dispatcher on top of
    /// AddTasselliNotifications, and the work hint that passes a database at
    /// once after a TContext save commits delivery rows. Realtime notices go
    /// through the registered IInboxRealtimeChannel; without one they are
    /// claimed and counted, not sent. Mail goes through IMailOutbox with the
    /// tasselli.notification template; when a type allows mail, start fails
    /// without IMailOutbox, IInboxAccess and IInboxRecipientDirectory.
    /// </summary>
    public static IServiceCollection AddTasselliNotificationDispatcher<TContext>(
        this IServiceCollection services,
        Action<NotificationDispatcherOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<NotificationDispatcherOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid notification dispatcher configuration."
            )
            .ValidateOnStart();
        services.AddTasselliNotifications<TContext>();
        services.TryAddSingleton<NotificationDispatcher>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, NotificationDispatcher>(
                provider =>
                    provider.GetRequiredService<NotificationDispatcher>()
            )
        );
        services.TryAddSingleton(
            provider => new TenantDatabaseWorkHintInterceptor<NotificationDeliveryRecord>(
                provider.GetRequiredService<ITenantDatabaseRouter>(),
                provider.GetRequiredService<NotificationDispatcher>().Passes
            )
        );
        return services.AddTasselliNotificationWorkHint<TContext>();
    }

    /// <summary>
    /// Attaches the notification work hint to another context type, such as
    /// an account database whose DbContext differs from the tenant one: a
    /// save that commits delivery rows on it passes its database at once.
    /// Call it after AddTasselliNotificationDispatcher. For options built by
    /// hand, add the registered NotificationWorkHintForwarder as an
    /// interceptor instead.
    /// </summary>
    public static IServiceCollection AddTasselliNotificationWorkHint<TOtherContext>(
        this IServiceCollection services
    )
        where TOtherContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<NotificationWorkHintForwarder>();
        services.ConfigureDbContext<TOtherContext>(
            (provider, options) =>
                options.AddInterceptors(
                    provider.GetRequiredService<NotificationWorkHintForwarder>()
                )
        );
        return services;
    }
}

/// <summary>
/// The notification work hint as an EF Core interceptor, registered by
/// AddTasselliNotificationDispatcher; add it to context options built by
/// hand. It resolves the hint at the first save, so a router that needs the
/// context's own factory is not resolved while the options are built.
/// </summary>
public sealed class NotificationWorkHintForwarder(IServiceProvider services)
    : SaveChangesInterceptor,
        IDbTransactionInterceptor
{
    private readonly Lazy<
        TenantDatabaseWorkHintInterceptor<NotificationDeliveryRecord>
    > _inner = new(() =>
        services.GetRequiredService<
            TenantDatabaseWorkHintInterceptor<NotificationDeliveryRecord>
        >()
    );

    public override InterceptionResult<int> SavingChanges(
        DbContextEventData eventData,
        InterceptionResult<int> result
    ) => _inner.Value.SavingChanges(eventData, result);

    public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    ) => _inner.Value.SavingChangesAsync(eventData, result, cancellationToken);

    public override int SavedChanges(
        SaveChangesCompletedEventData eventData,
        int result
    ) => _inner.Value.SavedChanges(eventData, result);

    public override ValueTask<int> SavedChangesAsync(
        SaveChangesCompletedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    ) => _inner.Value.SavedChangesAsync(eventData, result, cancellationToken);

    public override void SaveChangesFailed(DbContextErrorEventData eventData) =>
        _inner.Value.SaveChangesFailed(eventData);

    public override Task SaveChangesFailedAsync(
        DbContextErrorEventData eventData,
        CancellationToken cancellationToken = default
    ) => _inner.Value.SaveChangesFailedAsync(eventData, cancellationToken);

    public void TransactionCommitted(
        DbTransaction transaction,
        TransactionEndEventData eventData
    ) => _inner.Value.TransactionCommitted(transaction, eventData);

    public Task TransactionCommittedAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    ) =>
        _inner.Value.TransactionCommittedAsync(
            transaction,
            eventData,
            cancellationToken
        );

    public void TransactionRolledBack(
        DbTransaction transaction,
        TransactionEndEventData eventData
    ) => _inner.Value.TransactionRolledBack(transaction, eventData);

    public Task TransactionRolledBackAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    ) =>
        _inner.Value.TransactionRolledBackAsync(
            transaction,
            eventData,
            cancellationToken
        );

    public void TransactionFailed(
        DbTransaction transaction,
        TransactionErrorEventData eventData
    ) => _inner.Value.TransactionFailed(transaction, eventData);

    public Task TransactionFailedAsync(
        DbTransaction transaction,
        TransactionErrorEventData eventData,
        CancellationToken cancellationToken = default
    ) =>
        _inner.Value.TransactionFailedAsync(
            transaction,
            eventData,
            cancellationToken
        );
}
