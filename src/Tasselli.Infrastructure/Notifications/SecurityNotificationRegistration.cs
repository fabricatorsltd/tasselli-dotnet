using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Infrastructure.Notifications;

public static class SecurityNotificationRegistration
{
    /// <summary>
    /// Registers Tasselli's security notifications: the types of
    /// SecurityNotificationTypes, their packaged catalog (en, it) and a
    /// publisher that listens as IPostLoginHook and ISecurityEventObserver.
    /// Notices go to the subject in the account scope, with texts read with a
    /// null tenant. The options are read and checked at this call; a second
    /// call throws. Needs AddTasselliNotifications; start fails without it.
    /// </summary>
    public static IServiceCollection AddTasselliSecurityNotifications(
        this IServiceCollection services,
        Action<SecurityNotificationOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        if (
            services.Any(descriptor =>
                descriptor.ServiceType == typeof(SecurityNotificationSettings)
            )
        )
        {
            throw new InvalidOperationException(
                "AddTasselliSecurityNotifications is called once."
            );
        }
        var options = new SecurityNotificationOptions();
        configure?.Invoke(options);
        if (!options.IsValid())
        {
            throw new ArgumentException(
                "Invalid security notification options.",
                nameof(configure)
            );
        }
        services.AddSingleton(new SecurityNotificationSettings(options));
        services.AddSingleton(
            new NotificationTypeContribution(types => Register(types, options))
        );
        NotificationTypeRegistration.AddRegistry(services);
        services.TryAddSingleton<SecurityNotificationPublisher>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IPostLoginHook,
                SecurityNotificationPublisher
            >(provider =>
                provider.GetRequiredService<SecurityNotificationPublisher>()
            )
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISecurityEventObserver,
                SecurityNotificationPublisher
            >(provider =>
                provider.GetRequiredService<SecurityNotificationPublisher>()
            )
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                SecurityNotificationStartCheck
            >()
        );
        return services;
    }

    private static void Register(
        NotificationTypeRegistryBuilder types,
        SecurityNotificationOptions options
    )
    {
        InboxChannel[] inApp = [InboxChannel.InApp];
        InboxChannel[] both = [InboxChannel.InApp, InboxChannel.Mail];
        JsonElement method = JsonSerializer.SerializeToElement(
            new Dictionary<string, int> { ["method"] = 1 }
        );
        foreach (
            (string type, bool mail, bool withMethod) in new[]
            {
                (
                    SecurityNotificationTypes.SignedIn,
                    options.SignedInMail,
                    true
                ),
                (SecurityNotificationTypes.PasswordChanged, options.Mail, false),
                (SecurityNotificationTypes.PasswordReset, options.Mail, false),
                (
                    SecurityNotificationTypes.PasswordResetIssued,
                    options.Mail,
                    false
                ),
                (SecurityNotificationTypes.FactorAdded, options.Mail, true),
                (SecurityNotificationTypes.FactorRemoved, options.Mail, true),
                (
                    SecurityNotificationTypes.RecoveryCodesRegenerated,
                    options.Mail,
                    false
                ),
                (SecurityNotificationTypes.FactorsReset, options.Mail, false),
                (
                    SecurityNotificationTypes.LoginProviderUnlinked,
                    options.Mail,
                    false
                ),
            }
        )
        {
            types.AddTasselli(
                type,
                builder =>
                {
                    Describe(builder, type)
                        .Mandatory()
                        .Allow(mail ? both : inApp);
                    if (withMethod)
                    {
                        builder.Sample(method);
                    }
                }
            );
        }
        // Opt-in (D17): registered only when the product enables them, never
        // mandatory, so the person can mute them.
        if (options.ImpersonationNotices)
        {
            foreach (
                string type in new[]
                {
                    SecurityNotificationTypes.ImpersonationStarted,
                    SecurityNotificationTypes.ImpersonationEnded,
                }
            )
            {
                types.AddTasselli(
                    type,
                    builder => Describe(builder, type).Allow(inApp)
                );
            }
        }
        types.GrantTasselli(SecurityNotificationTypes.AppId);
    }

    private static NotificationTypeBuilder Describe(
        NotificationTypeBuilder builder,
        string type
    ) =>
        builder
            .Catalog(
                SecurityNotificationTypes.AppId,
                SecurityNotificationTypes.TitleKey(type),
                SecurityNotificationTypes.TextKey(type)
            )
            .Category("security");
}

// Without the notification store every security notice would fail and be
// swallowed, so start stops instead.
internal sealed class SecurityNotificationStartCheck(
    IServiceProviderIsService services
) : IHostedLifecycleService
{
    public Task StartingAsync(CancellationToken cancellationToken) =>
        services.IsService(typeof(ITasselliInboxPublisher))
            ? Task.CompletedTask
            : throw new InvalidOperationException(
                "AddTasselliSecurityNotifications needs AddTasselliNotifications."
            );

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
