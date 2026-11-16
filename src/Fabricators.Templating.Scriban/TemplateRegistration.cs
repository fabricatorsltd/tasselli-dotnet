using Fabricators.Application.Mailing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Templating.Scriban;

public static class TemplateRegistration
{
    public static IServiceCollection AddFabricatorsTemplates(
        this IServiceCollection services
    ) => services.AddFabricatorsTemplates(static _ => { });

    public static IServiceCollection AddFabricatorsTemplates(
        this IServiceCollection services,
        Action<TemplateCacheOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<TemplateCacheOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid template cache bounds."
            )
            .ValidateOnStart();
        services.TryAddSingleton<ITemplateRenderer, ScribanTemplateRenderer>();
        return services;
    }
}
