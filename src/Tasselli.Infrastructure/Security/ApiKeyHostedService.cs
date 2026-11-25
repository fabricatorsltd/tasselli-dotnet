using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Fabricators.Infrastructure.Security;

/// <summary>
/// Owns API-key snapshot hydration, periodic refresh, and last-used persistence.
/// Initial hydration completes before the host starts accepting traffic.
/// </summary>
internal sealed class ApiKeyHostedService(
    ApiKeyMaintenance maintenance,
    ApiKeyProviderOptions options,
    TimeProvider timeProvider,
    ILogger<ApiKeyHostedService> logger) : BackgroundService
{
    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await maintenance.InitializeAsync(cancellationToken);
        await base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using PeriodicTimer timer = new(options.RefreshInterval, timeProvider);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                await RefreshAsync(stoppingToken);
                await FlushUsageAsync(stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken);
        await FlushUsageAsync(cancellationToken);
    }

    private async Task RefreshAsync(CancellationToken cancellationToken)
    {
        try
        {
            await maintenance.RefreshAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "API-key snapshot refresh failed; bounded stale data remains in effect.");
        }
    }

    private async Task FlushUsageAsync(CancellationToken cancellationToken)
    {
        try
        {
            await maintenance.FlushUsageAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "API-key last-used persistence failed; observations were requeued.");
        }
    }
}
