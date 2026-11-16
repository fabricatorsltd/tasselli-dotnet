using System.Reflection;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Kernel.AspNetCore;

public static class EndpointExtensions
{
    /// <summary>
    /// Registers every concrete <see cref="IEndpoint"/>, public or internal, from
    /// the approved assemblies only. Repeated calls do not duplicate an endpoint.
    /// Endpoints are resolved once from the root provider while mapping, so their
    /// constructors take singleton services only; request services belong in the
    /// route handler parameters.
    /// </summary>
    public static IServiceCollection AddEndpoints(
        this IServiceCollection services,
        params Assembly[] approvedAssemblies)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(approvedAssemblies);
        if (approvedAssemblies.Length == 0 || approvedAssemblies.Any(x => x is null))
        {
            throw new ArgumentException(
                "Select approved endpoint assemblies.",
                nameof(approvedAssemblies));
        }

        services.TryAddEnumerable(approvedAssemblies
            .Distinct()
            .SelectMany(x => x.GetTypes())
            .Where(x => x is { IsClass: true, IsAbstract: false }
                && !x.ContainsGenericParameters
                && x.IsAssignableTo(typeof(IEndpoint)))
            .Select(x => ServiceDescriptor.Transient(typeof(IEndpoint), x)));

        return services;
    }

    /// <summary>
    /// Maps every registered <see cref="IEndpoint"/> onto <paramref name="builder"/>,
    /// which may be the application or a route group such as
    /// <c>app.MapGroup("/api")</c>.
    /// </summary>
    public static TBuilder MapEndpoints<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointRouteBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        foreach (IEndpoint endpoint in builder.ServiceProvider.GetServices<IEndpoint>())
        {
            endpoint.MapEndpoint(builder);
        }

        return builder;
    }
}
