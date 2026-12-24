using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Persistence;

public static class ConnectionLimitRegistration
{
    /// <summary>
    /// Compares the connections the pools of this host can open with the limit
    /// of the database server, once at start or also after each Interval, and
    /// logs a warning when they can exceed it. It runs in the background, and
    /// a database problem never stops the host. Call it once for each context;
    /// contextFactory names a factory that connects as another principal, and
    /// the registered IDbContextFactory of TContext is used without it. The
    /// options are shared by all calls.
    /// </summary>
    public static IServiceCollection AddTasselliConnectionLimitCheck<TContext>(
        this IServiceCollection services,
        Action<ConnectionLimitOptions>? configure = null,
        Func<IServiceProvider, IDbContextFactory<TContext>>? contextFactory =
            null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton(
            new ConnectionLimitTarget(
                typeof(TContext).Name,
                async (provider, cancellationToken) =>
                    await (
                        contextFactory?.Invoke(provider)
                        ?? provider.GetRequiredService<
                            IDbContextFactory<TContext>
                        >()
                    )
                        .CreateDbContextAsync(cancellationToken)
                        .ConfigureAwait(false)
            )
        );
        AddCheck(services, configure);
        return services;
    }

    /// <summary>
    /// Adds the pools of every database of the registered
    /// ITenantDatabaseRouter to the connection limit check, with or without
    /// AddTasselliConnectionLimitCheck. It counts the Application role, and
    /// Sealer and Retention when a feature of this host declares them with
    /// RequireTenantDatabaseAccess. It connects only to read the limit of a
    /// PostgreSQL server. A database the router does not open in 5 seconds is
    /// left out with a warning. Start fails without a router. The options are
    /// shared with AddTasselliConnectionLimitCheck.
    /// </summary>
    public static IServiceCollection AddTasselliTenantConnectionLimitCheck(
        this IServiceCollection services,
        Action<ConnectionLimitOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        AddCheck(services, configure)
            .Configure(options => options.TenantDatabases = true)
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(ITenantDatabaseRouter)),
                "AddTasselliTenantConnectionLimitCheck needs an ITenantDatabaseRouter."
            );
        return services;
    }

    private static OptionsBuilder<ConnectionLimitOptions> AddCheck(
        IServiceCollection services,
        Action<ConnectionLimitOptions>? configure
    )
    {
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, ConnectionLimitCheck>()
        );
        return services
            .AddOptions<ConnectionLimitOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid connection limit configuration."
            )
            .ValidateOnStart();
    }
}

internal sealed record ConnectionLimitTarget(
    string Name,
    Func<IServiceProvider, CancellationToken, Task<DbContext>> OpenAsync
);
