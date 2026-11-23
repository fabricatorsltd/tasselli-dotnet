using System.Diagnostics.Metrics;
using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Authentication;

internal static class SecurityEventEmitter
{
    // The Authentication package has no logging dependency; operators read
    // these through the "Fabricators.Authentication" meter.
    private static readonly Meter Telemetry = new("Fabricators.Authentication");

    private static readonly Counter<long> Failures =
        Telemetry.CreateCounter<long>(
            "fabricators.security_events.failures",
            description: "Security event observers that threw or were cancelled; the write still succeeded."
        );

    // Called after the write committed. Every observer runs once, in
    // registration order; no failure reaches the caller.
    internal static async Task EmitAsync(
        ISecurityEventObserver[] observers,
        SecurityEvent securityEvent,
        CancellationToken cancellationToken
    )
    {
        foreach (ISecurityEventObserver observer in observers)
        {
            try
            {
                await observer.OnEventAsync(securityEvent, cancellationToken);
            }
            catch (Exception)
            {
                Failures.Add(1);
            }
        }
    }
}
