using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Application.Services;

namespace Tasselli.Realtime.SignalR;

public static class RealtimeRegistration
{
    /// <summary>Adds SignalR with Tasselli's defaults, IRealtimePublisher for THub and the immediate-close registry with the periodic re-authentication every 60 seconds.</summary>
    public static IServiceCollection AddTasselliRealtime<THub>(
        this IServiceCollection services
    )
        where THub : Hub
    {
        ArgumentNullException.ThrowIfNull(services);
        RealtimeHubs.Add<THub>(services);
        services.AddSingleton<IRealtimePublisher, SignalRPublisher<THub>>();
        return services;
    }

    /// <summary>AddTasselliRealtime with the registry and re-authentication options.</summary>
    public static IServiceCollection AddTasselliRealtime<THub>(
        this IServiceCollection services,
        Action<TasselliRealtimeOptions> configure
    )
        where THub : Hub
    {
        ArgumentNullException.ThrowIfNull(configure);
        services.AddTasselliRealtime<THub>();
        services.Configure(configure);
        return services;
    }

    public static HubEndpointConventionBuilder MapTasselliRealtime<THub>(
        this IEndpointRouteBuilder endpoints,
        string route,
        string authorizationPolicy
    )
        where THub : Hub
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(route);
        ArgumentException.ThrowIfNullOrWhiteSpace(authorizationPolicy);
        return RealtimeHubs.Map<THub>(endpoints, route, authorizationPolicy);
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

// The hub registration shared by AddTasselliRealtime and the notification
// hub: SignalR defaults, the immediate-close registry and its filter, the
// local channel and the periodic re-authentication.
internal static class RealtimeHubs
{
    internal static ISignalRServerBuilder Add<THub>(IServiceCollection services)
        where THub : Hub
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<TasselliRealtimeOptions>()
            .Validate(
                options => options.IsValid(),
                "Invalid realtime configuration."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<RealtimeConnectionRegistry>();
        services.TryAddSingleton<RealtimeCredentialConnections>();
        services.TryAddSingleton<RealtimeSessionChecks>();
        services.TryAddSingleton<RealtimeSessionFilter>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISessionEndChannel,
                LocalSessionEndChannel
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, RealtimeSessionSweep>()
        );
        ISignalRServerBuilder builder = services.AddSignalR(options =>
        {
            options.EnableDetailedErrors = false;
            options.MaximumReceiveMessageSize = 65_536;
            options.StreamBufferCapacity = 10;
        });
        builder.AddHubOptions<THub>(options =>
            options.AddFilter<RealtimeSessionFilter>()
        );
        return builder;
    }

    internal static HubEndpointConventionBuilder Map<THub>(
        IEndpointRouteBuilder endpoints,
        string route,
        string authorizationPolicy
    )
        where THub : Hub =>
        endpoints
            .MapHub<THub>(route, options =>
                options.CloseOnAuthenticationExpiration = true
            )
            .RequireAuthorization(authorizationPolicy);
}
