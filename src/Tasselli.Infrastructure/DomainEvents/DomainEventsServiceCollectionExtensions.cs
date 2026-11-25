using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Infrastructure.DomainEvents;

public static class DomainEventsServiceCollectionExtensions
{
    public static IServiceCollection AddDomainEventsDispatcher(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddScoped<IDomainEventsDispatcher, DomainEventsDispatcher>();
        return services;
    }
}
