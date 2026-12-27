using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Localization;
using Tasselli.Application.Notifications;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

public static class NotificationRegistration
{
    /// <summary>
    /// Registers the notification writer, IInboxPublisher and the inbox, the
    /// type registry and its start check (also without any type), and the
    /// single-database router for TContext unless a router is registered. The
    /// host maps the records with ApplyTasselliNotifications, registers an
    /// ITranslationCatalogSource and generates the migrations. At start the
    /// host checks the options, requires an IActionLimiter when
    /// PublishBudget is set, and formats every type's base patterns in every
    /// locale with the type's sample: a failure in the default locale stops
    /// the start, one in another locale logs a warning. It also registers
    /// INotificationUnsubscriber, and start fails without
    /// UnsubscribeKeys when a type that is not mandatory allows mail.
    /// </summary>
    public static IServiceCollection AddTasselliNotifications<TContext>(
        this IServiceCollection services,
        Action<NotificationOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<NotificationOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid notification configuration."
            )
            .ValidateOnStart();
        NotificationTypeRegistration.AddRegistry(services);
        services.AddTasselliSingleTenantDatabase<TContext>();
        services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Application);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<NotificationCatalogCache>();
        services.TryAddSingleton<NotificationTextResolver>();
        services.TryAddScoped<EfNotificationWriter>();
        services.TryAddScoped<INotificationWriter>(provider =>
            provider.GetRequiredService<EfNotificationWriter>()
        );
        services.TryAddScoped<INotificationInbox, EfNotificationInbox>();
        services.TryAddScoped<NotificationPublisher>();
        services.TryAddScoped<IInboxPublisher>(provider =>
            provider.GetRequiredService<NotificationPublisher>()
        );
        services.TryAddScoped<ITasselliInboxPublisher>(provider =>
            provider.GetRequiredService<NotificationPublisher>()
        );
        services.TryAddScoped<
            INotificationUnsubscriber,
            EfNotificationUnsubscriber
        >();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                NotificationStartCheck
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, NotificationRecovery>(
                provider => new NotificationRecovery(
                    async token =>
                    {
                        ITenantDatabaseRouter router =
                            provider.GetRequiredService<ITenantDatabaseRouter>();
                        return await router.OpenAsync(
                            router.AccountDatabase,
                            TenantDatabaseAccess.Application,
                            token
                        );
                    },
                    provider.GetRequiredService<TimeProvider>()
                )
            )
        );
        return services;
    }
}

// Runs before every hosted service starts. The catalog check reads through
// the snapshot cache, so a source that loads lazily may answer differently
// later; publish then falls back as usual.
internal sealed class NotificationStartCheck(
    IServiceProvider services,
    ILogger<NotificationStartCheck> logger
) : IHostedLifecycleService
{
    public async Task StartingAsync(CancellationToken cancellationToken)
    {
        NotificationOptions options = services
            .GetRequiredService<IOptions<NotificationOptions>>()
            .Value;
        if (services.GetService<ITranslationCatalogSource>() is null)
        {
            throw new InvalidOperationException(
                "Notifications need a registered ITranslationCatalogSource."
            );
        }
        if (
            options.PublishBudget is not null
            && services.GetService<IActionLimiter>() is null
        )
        {
            throw new InvalidOperationException(
                "NotificationOptions.PublishBudget needs a registered IActionLimiter."
            );
        }
        NotificationTypeRegistry registry =
            services.GetRequiredService<NotificationTypeRegistry>();
        if (
            options.UnsubscribeKeys.Count == 0
            && registry.Types.Any(type =>
                !type.Mandatory && type.Allows(InboxChannel.Mail)
            )
        )
        {
            throw new InvalidOperationException(
                "A notification type that is not mandatory allows mail: NotificationOptions.UnsubscribeKeys needs a key."
            );
        }
        NotificationTextResolver texts =
            services.GetRequiredService<NotificationTextResolver>();
        foreach (
            NotificationType type in registry.Types.Where(type =>
                !type.PublisherTexts
            )
        )
        {
            foreach (string locale in texts.Locales.Allowed)
            {
                string? reason = await texts.CheckAsync(
                    type,
                    locale,
                    cancellationToken
                );
                if (reason is null)
                {
                    continue;
                }
                if (locale == texts.Locales.Default)
                {
                    throw new InvalidOperationException(
                        "Notification type "
                            + type.Key
                            + " fails its default base pattern check: "
                            + reason
                            + "."
                    );
                }
                NotificationTelemetry.StartCheckWarnings.Add(
                    1,
                    new("type", type.Key),
                    new("locale", locale)
                );
                logger.LogWarning(
                    "Notification type {Type} fails its base pattern check in {Locale}: {Reason}; publications fall back.",
                    type.Key,
                    locale,
                    reason
                );
            }
        }
    }

    public Task StartAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StartedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;
}
