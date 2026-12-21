using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// Checks, when routes are mapped, the services their handlers take as
/// parameters. The request delegate generator treats an unregistered one as
/// the request body and fails on each request, not at start.
/// </summary>
internal static class RouteServices
{
    public static void Require(
        IEndpointRouteBuilder endpoints,
        string method,
        params ReadOnlySpan<Type> services
    )
    {
        IServiceProviderIsService known =
            endpoints.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
        foreach (Type service in services)
        {
            if (!known.IsService(service))
            {
                throw new InvalidOperationException(
                    $"{method} needs {service.Name}, which is not registered."
                );
            }
        }
    }
}
