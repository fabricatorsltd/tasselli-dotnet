using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Tasselli.Webhooks;

/// <summary>Registers outbound webhooks. A host that does not call it sees no change.</summary>
public static class WebhookRegistration
{
    /// <summary>
    /// Declares the event types and the options, and checks the options at
    /// start. Add the store with AddTasselliWebhookStore, and the routes with
    /// MapTasselliWebhooks. Calling it twice throws InvalidOperationException.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="types">Declares the event types.</param>
    /// <param name="configure">Sets the options.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliWebhooks(
        this IServiceCollection services,
        Action<WebhookTypeRegistryBuilder> types,
        Action<WebhookOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(types);
        if (
            services.Any(item =>
                item.ServiceType == typeof(WebhookTypeRegistry)
            )
        )
        {
            throw new InvalidOperationException(
                "AddTasselliWebhooks is called once."
            );
        }
        var builder = new WebhookTypeRegistryBuilder();
        types(builder);
        services.AddSingleton(builder.Build());
        services
            .AddOptions<WebhookOptions>()
            .Configure(options => configure?.Invoke(options))
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<WebhookOptions>,
                WebhookOptionsValidator
            >()
        );
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IWebhookNameResolver, SystemNameResolver>();
        services.TryAddSingleton<
            IWebhookHttpClientSource,
            GuardedWebhookClientSource
        >();
        services.TryAddSingleton<WebhookUrlChecker>();
        services.TryAddSingleton<WebhookSender>();
        return services;
    }
}
