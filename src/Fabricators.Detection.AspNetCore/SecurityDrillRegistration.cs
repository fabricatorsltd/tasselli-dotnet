using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection.AspNetCore;

/// <summary>Registers and maps the security drill for test environments.</summary>
public static class SecurityDrillRegistration
{
    /// <summary>
    /// Registers ISecurityDrill and the drill startup filter, inside the gate
    /// only: DrillOptions.Enabled and Development or an allowed environment.
    /// </summary>
    public static IServiceCollection AddFoundationSecurityDrill(
        this IServiceCollection services,
        Action<DrillOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        throw new NotImplementedException();
    }

    /// <summary>Maps the drill route; throws outside the drill's environment gate.</summary>
    public static IEndpointRouteBuilder MapFoundationSecurityDrill(
        this IEndpointRouteBuilder endpoints
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        throw new NotImplementedException();
    }
}
