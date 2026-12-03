using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Notifications;
using Tasselli.Realtime.SignalR;

namespace Tasselli.Notifications.AspNetCore;

public static class NotificationHubRegistration
{
    /// <summary>
    /// Adds SignalR with Tasselli's defaults (detailed errors off, 64 KiB
    /// messages), TasselliNotificationHub and the IInboxRealtimeChannel the
    /// notification dispatcher sends through, unless the host registered its
    /// own first, or replaces it with AddSingleton: "inbox" with { v } to the
    /// group Watch joins.
    /// </summary>
    public static IServiceCollection AddTasselliNotificationHub(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        RealtimeHubs.Add<TasselliNotificationHub>(services);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<
            IInboxRealtimeChannel,
            HubInboxRealtimeChannel
        >();
        return services;
    }

    /// <summary>
    /// Maps TasselliNotificationHub at route behind the named authorization
    /// policy, closing connections when their authentication expires. A blank
    /// route or policy throws ArgumentException; a host without
    /// AddTasselliNotificationHub, AddTasselliNotifications (whose options name
    /// the groups) or an IInboxAccess throws
    /// InvalidOperationException.
    /// </summary>
    public static HubEndpointConventionBuilder MapTasselliNotificationHub(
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
            !services.IsService(typeof(IInboxAccess))
            || !services.IsService(typeof(INotificationInbox))
            || !services.IsService(typeof(IHubContext<TasselliNotificationHub>))
        )
        {
            throw new InvalidOperationException(
                "MapTasselliNotificationHub requires AddTasselliNotificationHub, AddTasselliNotifications and an IInboxAccess."
            );
        }
        return RealtimeHubs.Map<TasselliNotificationHub>(
            endpoints,
            route,
            authorizationPolicy
        );
    }
}
