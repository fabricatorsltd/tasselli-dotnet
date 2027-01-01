using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Push.EntityFrameworkCore;

/// <summary>Registers the phones and their handles. A host that does not call it sees no change.</summary>
public static class PushPhoneRegistration
{
    /// <summary>
    /// Registers IPushPhones, IPushHandleSender and the limiter. It needs
    /// AddTasselliPush first, TContext in the services and an
    /// IBinarySecretProtector; start fails without the latter. The host maps the
    /// tables with ApplyTasselliPushPhones.
    /// </summary>
    /// <typeparam name="TContext">The context with the tables, which the sender reads.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Sets the options.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliPushPhones<TContext>(
        this IServiceCollection services,
        Action<PushPhoneOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        if (!services.Any(item => item.ServiceType == typeof(IPushSender)))
        {
            throw new InvalidOperationException(
                "AddTasselliPushPhones needs AddTasselliPush registered first."
            );
        }
        services
            .AddOptions<PushPhoneOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid push phone configuration."
            )
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IBinarySecretProtector)),
                "The push phones need an IBinarySecretProtector."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<PushPhoneSeal>();
        services.TryAddSingleton<IPushPhones, EfPushPhones>();
        services.TryAddSingleton<IPushLimiter, InMemoryPushLimiter>();
        services.TryAddSingleton<
            IPushHandleSender,
            PushHandleSender<TContext>
        >();
        return services;
    }

    /// <summary>
    /// Removes silent and dead phones in the background. It needs
    /// AddTasselliPushPhones.
    /// </summary>
    /// <typeparam name="TContext">The context with the tables.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Sets the ages and the interval.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliPushPhoneSweep<TContext>(
        this IServiceCollection services,
        Action<PushPhoneSweepOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<PushPhoneSweepOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid push phone sweep configuration."
            )
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                PushPhoneSweep<TContext>
            >()
        );
        return services;
    }
}
