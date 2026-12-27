using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy;

// The scope of a host with a list of its own: the tenant is known and active
// before the work starts. It opens no database.
internal sealed class HostTenantScope(HostTenantList list) : ITenantScope
{
    public string? Current => TenantFrame.Current?.TenantId;

    public Task RunAsync(
        string tenantId,
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(tenantId);
        ArgumentNullException.ThrowIfNull(work);
        if (!TenantIds.IsValid(tenantId))
        {
            throw new ArgumentException(
                "A tenant id has 1 to 128 characters, is not blank and has no control characters.",
                nameof(tenantId)
            );
        }
        return EnterAsync(tenantId, work, cancellationToken);
    }

    private async Task EnterAsync(
        string tenantId,
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    )
    {
        TenantFrame.RequireEnterable(tenantId);
        cancellationToken.ThrowIfCancellationRequested();
        TenantDatabaseEntry entry = await list.FindAsync(
            tenantId,
            cancellationToken
        ) ?? throw new TenantUnknownException();
        // Entering the open tenant again gives nothing new, so work of
        // Tasselli in a suspended tenant can do it while that one is open.
        if (entry.Suspended && TenantFrame.Current is null)
        {
            throw new TenantSuspendedException();
        }
        await TenantFrame.RunAsync(tenantId, work, cancellationToken);
    }
}

// Refuses to start when a later registration took the place of the router or
// the scope, then reads the list every RefreshInterval.
internal sealed class HostTenantListRefresher<TAccount>(
    IServiceProvider services,
    HostTenantList list,
    TimeProvider time
) : BackgroundService, IHostedLifecycleService
    where TAccount : DbContext
{
    public Task StartingAsync(CancellationToken cancellationToken) =>
        services.GetRequiredService<ITenantDatabaseRouter>()
            is HostTenantRouter<TAccount>
        && services.GetRequiredService<ITenantScope>() is HostTenantScope
            ? Task.CompletedTask
            : throw new InvalidOperationException(
                "Another registration replaced the ITenantDatabaseRouter or the ITenantScope of AddTasselliTenantDatabaseSource. Remove it."
            );

    public Task StartedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(list.RefreshInterval, time);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                // Its own limit ends it, so a stop does not wait for it.
                await list.TryReadAsync().WaitAsync(stoppingToken);
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }
}
