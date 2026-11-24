using Microsoft.AspNetCore.Builder;

namespace Fabricators.Detection.AspNetCore;

/// <summary>Adds the honeypot middleware.</summary>
public static class HoneypotRegistration
{
    /// <summary>
    /// Records requests to honeypot paths and passes them on unchanged.
    /// Requires AddFoundationSecurityAlerts, and LoginNetworkKeys (from
    /// AddFoundationIdentity) to spend login budgets.
    /// </summary>
    public static IApplicationBuilder UseFoundationHoneypots(
        this IApplicationBuilder app,
        Action<HoneypotOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        throw new NotImplementedException();
    }
}
