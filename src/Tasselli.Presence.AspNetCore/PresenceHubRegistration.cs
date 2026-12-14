using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Notifications;
using Tasselli.Application.Presence;
using Tasselli.Realtime.SignalR;

namespace Tasselli.Presence.AspNetCore;

public static class PresenceHubRegistration
{
    /// <summary>
    /// Adds SignalR with Tasselli's defaults, TasselliPresenceHub with the
    /// realtime session close and re-authentication, the periodic watch check,
    /// and the hub IPresenceNoticeChannel: "changed" with { eventId, type,
    /// revision } to the hub group of each presence group. It replaces the
    /// channel AddTasselliPresence adds, in either registration order, and
    /// keeps a channel the host registered.
    /// </summary>
    public static IServiceCollection AddTasselliPresenceHub(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        RealtimeHubs.Add<TasselliPresenceHub>(services);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<PresenceWatches>();
        foreach (
            ServiceDescriptor placeholder in services
                .Where(descriptor =>
                    descriptor.ServiceType == typeof(IPresenceNoticeChannel)
                    && descriptor.ImplementationType
                        == typeof(NoPresenceNoticeChannel)
                )
                .ToList()
        )
        {
            services.Remove(placeholder);
        }
        if (
            !services.Any(descriptor =>
                descriptor.ServiceType == typeof(IPresenceNoticeChannel)
            )
        )
        {
            services.AddSingleton<
                IPresenceNoticeChannel,
                HubPresenceNoticeChannel
            >();
        }
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, PresenceWatchCheck>()
        );
        return services;
    }

    /// <summary>
    /// Maps TasselliPresenceHub at route behind the named authorization
    /// policy, closing connections when their authentication expires. A blank
    /// route or policy throws ArgumentException; a host without
    /// AddTasselliPresenceHub, AddTasselliPresence, an IPresenceAuthorizer or
    /// an IPresenceScopeSource throws InvalidOperationException.
    /// </summary>
    public static HubEndpointConventionBuilder MapTasselliPresenceHub(
        this IEndpointRouteBuilder endpoints,
        string route,
        string authorizationPolicy
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(route);
        ArgumentException.ThrowIfNullOrWhiteSpace(authorizationPolicy);
        IServiceProviderIsService services =
            endpoints.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
        if (
            !services.IsService(typeof(IPresence))
            || !services.IsService(typeof(IPresenceAuthorizer))
            || !services.IsService(typeof(IPresenceScopeSource))
            || !services.IsService(typeof(PresenceWatches))
        )
        {
            throw new InvalidOperationException(
                "MapTasselliPresenceHub requires AddTasselliPresenceHub, AddTasselliPresence, an IPresenceAuthorizer and an IPresenceScopeSource."
            );
        }
        return RealtimeHubs.Map<TasselliPresenceHub>(
            endpoints,
            route,
            authorizationPolicy
        );
    }
}

// Sends a change notice to the hub group of one presence group. Without a
// SignalR backplane a send reaches the connections of this node only.
internal sealed class HubPresenceNoticeChannel(
    IHubContext<TasselliPresenceHub> hub
) : IPresenceNoticeChannel
{
    public Task SendAsync(
        string resourceKey,
        string group,
        RealtimeNotice notice,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(notice);
        return hub
            .Clients.Group(PresenceRealtimeGroups.Name(resourceKey, group))
            .SendAsync(
                "changed",
                new
                {
                    eventId = notice.EventId,
                    type = notice.Type,
                    revision = notice.Revision,
                },
                cancellationToken
            );
    }
}

// Every realtime ReauthenticationInterval, or 60 seconds when that is off,
// runs the authorizer again for each watch of this process, spread across the
// interval. It has no HttpContext, so the resource resolved at Watch is
// reused.
internal sealed partial class PresenceWatchCheck(
    PresenceWatches watches,
    IHubContext<TasselliPresenceHub> hub,
    IOptions<TasselliRealtimeOptions> realtime,
    TimeProvider clock,
    ILogger<PresenceWatchCheck> logger
) : BackgroundService
{
    internal static readonly TimeSpan DefaultInterval = TimeSpan.FromSeconds(
        60
    );

    internal TimeSpan Interval =>
        realtime.Value.ReauthenticationInterval ?? DefaultInterval;

    internal Task CheckOnceAsync(CancellationToken cancellationToken) =>
        watches.CheckAsync(hub, TimeSpan.Zero, cancellationToken);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                // The pass spreads its checks over the interval itself.
                if (watches.Count == 0)
                {
                    await Task.Delay(Interval, clock, stoppingToken);
                }
                else
                {
                    await watches.CheckAsync(hub, Interval, stoppingToken);
                }
            }
            catch (OperationCanceledException)
                when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception error)
            {
                CheckFailed(logger, error.GetType().Name);
                try
                {
                    await Task.Delay(Interval, clock, stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }
        }
    }

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Warning,
        Message = "The presence watch check failed with {ErrorType}; it runs again at the next interval."
    )]
    private static partial void CheckFailed(ILogger logger, string errorType);
}
