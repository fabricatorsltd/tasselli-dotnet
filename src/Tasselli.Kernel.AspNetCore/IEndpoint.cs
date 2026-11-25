using Microsoft.AspNetCore.Routing;

namespace Fabricators.Kernel.AspNetCore;

/// <summary>
/// One route (or a small set of related routes) mapped by the host through
/// <see cref="EndpointExtensions.MapEndpoints{TBuilder}"/>.
/// </summary>
public interface IEndpoint
{
    void MapEndpoint(IEndpointRouteBuilder app);
}
