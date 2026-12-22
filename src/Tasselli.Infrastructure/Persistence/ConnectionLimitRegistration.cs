using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;

namespace Tasselli.Infrastructure.Persistence;

public static class ConnectionLimitRegistration
{
    /// <summary>
    /// Compares, once at start, the connections the pools of this host can open
    /// with the limit of the database server, and logs a warning when they can
    /// exceed it. It runs in the background, and a database problem never stops the host. Call it
    /// once for each context; contextFactory names a factory that connects as
    /// another principal, and the registered IDbContextFactory of TContext is
    /// used without it. The options are shared by all calls.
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
        services
            .AddOptions<ConnectionLimitOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid connection limit configuration."
            )
            .ValidateOnStart();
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
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, ConnectionLimitCheck>()
        );
        return services;
    }
}

internal sealed record ConnectionLimitTarget(
    string Name,
    Func<IServiceProvider, CancellationToken, Task<DbContext>> OpenAsync
);
