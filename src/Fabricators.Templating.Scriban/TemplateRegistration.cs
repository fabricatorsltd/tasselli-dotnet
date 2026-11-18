using Fabricators.Application.Mailing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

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

    /// <summary>
    /// Registers LocalizedMailTemplates with a fixed locale allowlist and the
    /// template renderer; the host registers an IMailTemplateStore.
    /// </summary>
    public static IServiceCollection AddFabricatorsMailTemplates(
        this IServiceCollection services,
        Action<MailTemplateOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.AddFabricatorsTemplates();
        services
            .AddOptions<MailTemplateOptions>()
            .Configure(configure)
            .Validate(
                options => Locales(options) is not null,
                "Invalid mail template locales."
            )
            .ValidateOnStart();
        services.TryAddSingleton(provider =>
            Locales(
                provider
                    .GetRequiredService<IOptions<MailTemplateOptions>>()
                    .Value
            )
            ?? throw new OptionsValidationException(
                nameof(MailTemplateOptions),
                typeof(MailTemplateOptions),
                ["Invalid mail template locales."]
            )
        );
        services.TryAddScoped<LocalizedMailTemplates>();
        return services;
    }

    private static MailTemplateLocales? Locales(MailTemplateOptions options)
    {
        try
        {
            return new(options.Locales, options.DefaultLocale);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }
}
