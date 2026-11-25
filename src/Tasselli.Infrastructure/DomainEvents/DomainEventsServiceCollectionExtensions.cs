using Microsoft.Extensions.DependencyInjection;

namespace Tasselli.Infrastructure.DomainEvents;

public static class DomainEventsServiceCollectionExtensions
{
    public static IServiceCollection AddDomainEventsDispatcher(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddScoped<IDomainEventsDispatcher, DomainEventsDispatcher>();
        return services;
    }
}
