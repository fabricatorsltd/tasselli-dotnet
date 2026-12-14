using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Presence;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Infrastructure.Presence;

public static class PresenceRegistration
{
    /// <summary>
    /// Registers IPresence, the presence sweep on this instance and the
    /// session end channel that removes the entries of ended sessions. Adds
    /// TimeProvider.System unless one is registered, and a channel that sends
    /// no notice unless an IPresenceNoticeChannel is registered, so a host
    /// without the presence hub runs with beats and reads only. The options
    /// are checked at start, and the start fails without an IPresenceStore or
    /// an IPresenceAuthorizer.
    /// </summary>
    public static IServiceCollection AddTasselliPresence(
        this IServiceCollection services,
        Action<PresenceOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<PresenceOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid presence configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<
            IPresenceNoticeChannel,
            NoPresenceNoticeChannel
        >();
        services.TryAddSingleton<PresenceNotifier>();
        services.TryAddScoped<IPresence, PresenceService>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISessionEndChannel,
                PresenceSessionEndChannel
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, PresenceStartCheck>()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, PresenceSweep>()
        );
        return services;
    }

    /// <summary>
    /// Registers the presence store in this process. For a single instance
    /// only: entries never reach another process, so a host with several
    /// instances registers AddTasselliPresenceStore instead.
    /// </summary>
    public static IServiceCollection AddTasselliPresenceMemoryStore(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<MemoryPresenceStore>();
        services.TryAddSingleton<IPresenceStore>(provider =>
            provider.GetRequiredService<MemoryPresenceStore>()
        );
        return services;
    }
}

// Runs before every hosted service starts, so a missing port fails the start
// instead of the first beat.
internal sealed class PresenceStartCheck(IServiceProvider services)
    : IHostedLifecycleService
{
    public Task StartingAsync(CancellationToken cancellationToken)
    {
        IServiceProviderIsService known =
            services.GetRequiredService<IServiceProviderIsService>();
        if (!known.IsService(typeof(IPresenceStore)))
        {
            throw new InvalidOperationException(
                "Presence needs a registered IPresenceStore: AddTasselliPresenceStore or AddTasselliPresenceMemoryStore."
            );
        }
        if (!known.IsService(typeof(IPresenceAuthorizer)))
        {
            throw new InvalidOperationException(
                "Presence needs a registered IPresenceAuthorizer."
            );
        }
        // Resolves the options so an invalid configuration fails here too.
        _ = services.GetRequiredService<IOptions<PresenceOptions>>().Value;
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
