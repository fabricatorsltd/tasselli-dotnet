using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection;

/// <summary>Adds alert sinks to AddFoundationSecurityAlerts.</summary>
public sealed class SecurityAlertsBuilder
{
    /// <summary>The host's service collection.</summary>
    public IServiceCollection Services { get; }

    internal SecurityAlertsBuilder(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        Services = services;
    }
}

/// <summary>The state of one alert delivery, stored as int in security_alert_deliveries.State.</summary>
public enum AlertDeliveryState
{
    /// <summary>Waiting to be sent or retried.</summary>
    Pending = 1,

    /// <summary>Leased by a dispatcher.</summary>
    Leased = 2,

    /// <summary>The sink accepted it.</summary>
    Delivered = 3,

    /// <summary>A permanent failure or MaxDeliveryAge passed.</summary>
    Failed = 4,
}

/// <summary>
/// Thrown by a sink to have the delivery retried, after RetryAfter when
/// given. Any other exception from a sink is permanent.
/// </summary>
public sealed class AlertDeliveryRetryException(
    TimeSpan? retryAfter,
    int? statusCode
) : Exception("Alert delivery should be retried.")
{
    /// <summary>The delay the destination asked for.</summary>
    public TimeSpan? RetryAfter { get; } = retryAfter;

    /// <summary>The destination's status code, when it has one.</summary>
    public int? StatusCode { get; } = statusCode;
}
