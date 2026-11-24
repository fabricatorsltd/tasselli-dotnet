using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection;

/// <summary>
/// Adds alert sinks to AddFoundationSecurityAlerts. Each sink is registered
/// as one singleton ISecurityAlertSink; the dispatcher and the default router
/// read every registered sink and match ISecurityAlertSink.Name ordinally.
/// Names are 1 to 64 characters of [a-z0-9._-] and unique per host.
/// </summary>
public sealed class SecurityAlertsBuilder
{
    /// <summary>The host's service collection.</summary>
    public IServiceCollection Services { get; }

    internal SecurityAlertsBuilder(IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        Services = services;
    }

    // Every Add...Sink calls it first: a malformed name is an argument
    // error, a name another sink already took fails the registration.
    internal void RegisterSinkName(string name)
    {
        if (!ValidSinkName(name))
        {
            throw new ArgumentException(
                "A sink name is 1 to 64 characters of [a-z0-9._-].",
                nameof(name)
            );
        }
        if (!DetectionRegistrationState.For(Services).SinkNames.Add(name))
        {
            throw new InvalidOperationException(
                "An alert sink named '" + name + "' is already registered."
            );
        }
    }

    private static bool ValidSinkName(string? name) =>
        name is { Length: > 0 and <= 64 }
        && name.All(c =>
            char.IsAsciiLetterLower(c)
            || char.IsAsciiDigit(c)
            || c is '.' or '_' or '-'
        );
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
