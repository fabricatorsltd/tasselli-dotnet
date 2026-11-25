using System.Security.Cryptography;
using System.Text;
using Fabricators.Application.Notifications;
using Fabricators.Application.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Realtime.SignalR;

public static class RealtimeRegistration
{
    public static IServiceCollection AddFabricatorsRealtime<THub>(
        this IServiceCollection services
    )
        where THub : Hub
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSignalR(options =>
        {
            options.EnableDetailedErrors = false;
            options.MaximumReceiveMessageSize = 65_536;
            options.StreamBufferCapacity = 10;
        });
        services.AddSingleton<IRealtimePublisher, SignalRPublisher<THub>>();
        return services;
    }

    public static HubEndpointConventionBuilder MapFabricatorsRealtime<THub>(
        this IEndpointRouteBuilder endpoints,
        string route,
        string authorizationPolicy
    )
        where THub : Hub
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(route);
        ArgumentException.ThrowIfNullOrWhiteSpace(authorizationPolicy);
        return endpoints
            .MapHub<THub>(route, options =>
                options.CloseOnAuthenticationExpiration = true
            )
            .RequireAuthorization(authorizationPolicy);
    }

    public static string GroupName(NotificationAudience audience)
    {
        ArgumentNullException.ThrowIfNull(audience);
        string key = new CacheScope(
            audience.Tenant,
            audience.Company,
            audience.App
        ).Key(audience.Channel);
        // Frozen pre-rename value: stored and in-flight data use it.
        return "fabricators:"
            + Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(key))
            );
    }

    private sealed class SignalRPublisher<THub>(IHubContext<THub> hub)
        : IRealtimePublisher
        where THub : Hub
    {
        public Task PublishAsync(
            NotificationAudience audience,
            RealtimeNotice notice,
            CancellationToken cancellationToken = default
        )
        {
            ArgumentNullException.ThrowIfNull(notice);
            if (
                string.IsNullOrWhiteSpace(notice.EventId)
                || notice.EventId.Length > 200
                || string.IsNullOrWhiteSpace(notice.Type)
                || notice.Type.Length > 160
                || notice.Revision < 0
            )
            {
                throw new ArgumentException("Invalid realtime notice.");
            }
            return hub
                .Clients.Group(GroupName(audience))
                .SendAsync("changed", notice, cancellationToken);
        }
    }
}
