using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Tasselli.Push;

/// <summary>Registers the sending of pushes. A host that does not call it sees no change.</summary>
public static class PushRegistration
{
    /// <summary>Registers IPushSender and checks the options at start.</summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Adds the apps.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliPush(
        this IServiceCollection services,
        Action<PushOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<PushOptions>()
            .Configure(configure)
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<PushOptions>,
                PushOptionsValidator
            >()
        );
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IPushSender, PushSender>();
        return services;
    }
}
