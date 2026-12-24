using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy.Catalog;

// Refuses to start when a later registration took the place of the catalog,
// then reads the catalog every RefreshInterval.
internal sealed class TenantCatalogRefresher<TAccount, TTenant>(
    IServiceProvider services,
    TenantCatalog catalog,
    TimeProvider time
) : BackgroundService, IHostedLifecycleService
    where TAccount : DbContext
    where TTenant : DbContext
{
    public Task StartingAsync(CancellationToken cancellationToken) =>
        services.GetRequiredService<ITenantDatabaseRouter>()
            is CatalogTenantRouter<TAccount, TTenant>
        && services.GetRequiredService<ITenantScope>()
            is CatalogTenantScope<TTenant>
        && services.GetRequiredService<IDbContextFactory<TTenant>>()
            is TenantDbContextFactory<TTenant>
            ? Task.CompletedTask
            : throw new InvalidOperationException(
                "Another registration replaced the ITenantDatabaseRouter, the ITenantScope or the IDbContextFactory of "
                    + typeof(TTenant).Name
                    + " of AddTasselliTenantDatabases. Remove it."
            );

    public Task StartedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(
            catalog.Settings.RefreshInterval,
            time
        );
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                // Its own limit ends it, so a stop does not wait for it.
                await catalog.TryReadAsync().WaitAsync(stoppingToken);
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }
}
