using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection.EntityFrameworkCore;

/// <summary>Registers signals and alerts.</summary>
public static class SecurityAlertsRegistration
{
    /// <summary>
    /// Registers ISecuritySignalWriter, ISecuritySignalEraser, admission, the
    /// alert dispatcher, the default ISecurityAlertRouter and the retention
    /// purge over TContext, which maps AddFoundationSecurityAlertTables.
    /// Requires the detection key; sinks are added through sinks.
    /// </summary>
    public static IServiceCollection AddFoundationSecurityAlerts<TContext>(
        this IServiceCollection services,
        Action<DetectionOptions> configure,
        Action<SecurityAlertsBuilder>? sinks = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        throw new NotImplementedException();
    }
}
