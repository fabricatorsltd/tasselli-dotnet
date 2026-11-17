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
    ) => services.AddFabricatorsTemplates(configure, static _ => { });

    public static IServiceCollection AddFabricatorsTemplates(
        this IServiceCollection services,
        Action<TemplateCacheOptions> configure,
        Action<TemplateRenderOptions> configureRendering
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        ArgumentNullException.ThrowIfNull(configureRendering);
        services
            .AddOptions<TemplateRenderOptions>()
            .Configure(configureRendering)
            .Validate(
                options => options.IsValid(),
                "Invalid template render bounds."
            )
            .ValidateOnStart();
        services
            .AddOptions<TemplateCacheOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Invalid template cache bounds."
            )
            .ValidateOnStart();
        services.TryAddSingleton<ITemplateRenderer, ScribanTemplateRenderer>();
        services.TryAddSingleton<TemplateBatchComposer>();
        return services;
    }
}
