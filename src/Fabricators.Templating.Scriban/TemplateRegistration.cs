using Fabricators.Application.Mailing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Templating.Scriban;

public static class TemplateRegistration
{
    public static IServiceCollection AddFabricatorsTemplates(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<ITemplateRenderer, ScribanTemplateRenderer>();
        return services;
    }
}
