using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Usage;

namespace Tasselli.Infrastructure.Usage;

public static class UsageRegistration
{
    /// <summary>
    /// Registers IUsageMemory and the usage sweep on this instance. Adds
    /// TimeProvider.System unless one is registered. The options are checked
    /// at start, and the start fails without an IUsageStore (AddTasselliUsageStore
    /// or AddTasselliUsageMemoryStore) or an IUsageItemResolver. A host that
    /// calls nothing here sees no change.
    /// </summary>
    public static IServiceCollection AddTasselliUsage(
        this IServiceCollection services,
        Action<UsageOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<UsageOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid usage configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddScoped<IUsageMemory, UsageService>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, UsageStartCheck>()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, UsageSweep>()
        );
        return services;
    }

    /// <summary>
    /// Registers the usage store in this process. For a single instance only
    /// and lost on restart: rows never reach another process, so a host with
    /// several instances registers AddTasselliUsageStore instead.
    /// </summary>
    public static IServiceCollection AddTasselliUsageMemoryStore(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<MemoryUsageStore>();
        services.TryAddSingleton<IUsageStore>(provider =>
            provider.GetRequiredService<MemoryUsageStore>()
        );
        return services;
    }
}

// Runs before every hosted service starts, so a missing port fails the start
// instead of the first write.
internal sealed class UsageStartCheck(IServiceProvider services)
    : IHostedLifecycleService
{
    public Task StartingAsync(CancellationToken cancellationToken)
    {
        IServiceProviderIsService known =
            services.GetRequiredService<IServiceProviderIsService>();
        if (!known.IsService(typeof(IUsageStore)))
        {
            throw new InvalidOperationException(
                "Usage memory needs a registered IUsageStore: AddTasselliUsageStore or AddTasselliUsageMemoryStore."
            );
        }
        if (!known.IsService(typeof(IUsageItemResolver)))
        {
            throw new InvalidOperationException(
                "Usage memory needs a registered IUsageItemResolver."
            );
        }
        // Resolves the options so an invalid configuration fails here too.
        _ = services.GetRequiredService<IOptions<UsageOptions>>().Value;
        return Task.CompletedTask;
    }

    public Task StartAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StartedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;
}
