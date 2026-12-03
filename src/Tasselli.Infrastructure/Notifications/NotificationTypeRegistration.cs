using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Notifications;

namespace Tasselli.Infrastructure.Notifications;

public static class NotificationTypeRegistration
{
    /// <summary>
    /// Registers notification types and grants. Each call is validated at
    /// once; at start the host builds the NotificationTypeRegistry from every
    /// call and stops on a key registered twice or a type no grant covers.
    /// </summary>
    public static IServiceCollection AddTasselliNotificationTypes(
        this IServiceCollection services,
        Action<NotificationTypeRegistryBuilder> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        // A throwaway builder reports a bad key or grant at the call site.
        configure(new NotificationTypeRegistryBuilder());
        services.AddSingleton(new NotificationTypeContribution(configure));
        return AddRegistry(services);
    }

    // The registry and its start check, also when no type is registered.
    internal static IServiceCollection AddRegistry(IServiceCollection services)
    {
        services.TryAddSingleton(provider =>
            NotificationTypeRegistry.Create(
                provider.GetServices<NotificationTypeContribution>()
            )
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                NotificationTypeStartCheck
            >()
        );
        return services;
    }
}

// Runs before every hosted service starts, so no dispatcher pass or route
// sees a registry that fails its checks.
internal sealed class NotificationTypeStartCheck(IServiceProvider services)
    : IHostedLifecycleService
{
    public Task StartingAsync(CancellationToken cancellationToken)
    {
        _ = services.GetRequiredService<NotificationTypeRegistry>();
        return Task.CompletedTask;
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
