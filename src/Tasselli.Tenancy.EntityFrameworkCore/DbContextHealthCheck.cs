using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Tasselli.Tenancy;

public static class DbContextHealthRegistration
{
    /// <summary>
    /// Adds one health check that connects to the database of a registered EF
    /// context, such as a module database that is outside the
    /// ITenantDatabaseRouter. It uses the IDbContextFactory of the context, or
    /// else the scoped context. A database that does not answer gives
    /// failureStatus, Unhealthy by default. The name is
    /// "tasselli-database:" with the type name of the context, the tag is
    /// "ready" and the timeout 5 seconds unless you pass others.
    /// </summary>
    public static IHealthChecksBuilder AddTasselliDbContext<TContext>(
        this IHealthChecksBuilder builder,
        string? name = null,
        HealthStatus? failureStatus = null,
        IEnumerable<string>? tags = null,
        TimeSpan? timeout = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.Add(
            new HealthCheckRegistration(
                name ?? "tasselli-database:" + typeof(TContext).Name,
                services => new DbContextHealthCheck<TContext>(
                    services.GetRequiredService<IServiceScopeFactory>()
                ),
                failureStatus,
                tags ?? ["ready"],
                timeout ?? TimeSpan.FromSeconds(5)
            )
        );
    }
}

// Reports error types only: exception messages can carry connection details.
internal sealed class DbContextHealthCheck<TContext>(
    IServiceScopeFactory scopes
) : IHealthCheck
    where TContext : DbContext
{
    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default
    )
    {
        // Some drivers finish a connection attempt before they cancel it. The
        // health check service reports the timeout.
        string? reason = await ConnectAsync(cancellationToken)
            .WaitAsync(cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        return reason is null
            ? HealthCheckResult.Healthy()
            : new HealthCheckResult(
                context.Registration.FailureStatus,
                $"The database is unreachable ({reason})."
            );
    }

    // In a scope of its own: an attempt left behind keeps its context.
    private async Task<string?> ConnectAsync(
        CancellationToken cancellationToken
    )
    {
        try
        {
            await using AsyncServiceScope scope = scopes.CreateAsyncScope();
            IServiceProvider services = scope.ServiceProvider;
            if (
                services.GetService<IDbContextFactory<TContext>>() is
                { } factory
            )
            {
                await using TContext created =
                    await factory.CreateDbContextAsync(cancellationToken);
                return await ReasonAsync(created, cancellationToken);
            }
            return await ReasonAsync(
                services.GetRequiredService<TContext>(),
                cancellationToken
            );
        }
        catch (Exception error)
        {
            return error.GetType().Name;
        }
    }

    private static async Task<string?> ReasonAsync(
        TContext context,
        CancellationToken cancellationToken
    ) =>
        await context.Database.CanConnectAsync(cancellationToken)
            ? null
            : "no connection";
}
