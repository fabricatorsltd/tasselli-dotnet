using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Recovery;

namespace Tasselli.Recovery.EntityFrameworkCore;

/// <summary>Registers the recovery after a restore.</summary>
public static class RecoveryRegistration
{
    /// <summary>
    /// Registers IRecoveryRunner and a check that stops the start of the host
    /// while its database is behind the configured generation, belongs to
    /// another environment or misses a step of this process. Call it in every
    /// process that opens the database, with an IRecoveryHistory or with
    /// WithoutHistory. Requires an IDbContextFactory of TContext, whose model
    /// calls ApplyTasselliRecovery, and one database: a host with a database
    /// for each tenant does not start.
    /// </summary>
    /// <typeparam name="TContext">The context of the database that a restore takes back.</typeparam>
    /// <param name="services">The services of the host.</param>
    /// <param name="configure">Sets the environment and the generation.</param>
    /// <returns>The services.</returns>
    public static IServiceCollection AddTasselliRecovery<TContext>(
        this IServiceCollection services,
        Action<RecoveryOptions> configure
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<RecoveryOptions>()
            .Configure(configure)
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<RecoveryOptions>,
                RecoveryOptionsCheck
            >()
        );
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddScoped<
            IRecoveryStateStore,
            EfRecoveryStateStore<TContext>
        >();
        services.TryAddScoped<IRecoveryRunner, RecoveryRunner>();
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, ErasureRecovery>(
                provider => new ErasureRecovery(
                    provider,
                    provider.GetRequiredService<IOptions<RecoveryOptions>>(),
                    provider.GetRequiredService<TimeProvider>()
                )
            )
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, AuditRecovery>(
                provider => new AuditRecovery(
                    async token =>
                        await provider
                            .GetRequiredService<IDbContextFactory<TContext>>()
                            .CreateDbContextAsync(token),
                    provider
                )
            )
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, RecoveryStartCheck>()
        );
        return services;
    }
}
