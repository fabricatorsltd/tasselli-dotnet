using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.Registry;

// Loads the decoy registry before the host serves requests and refreshes it
// every RefreshInterval. Start fails when the first load fails (a missing
// row, an unknown key id or a tampered shard); a later refresh failure
// keeps the previous snapshot, is counted by the catalog and logged here
// without any registry content.
internal sealed class DecoyRegistryRefresher(
    DecoyCatalog catalog,
    IOptions<DecoyOptions> options,
    TimeProvider clock,
    ILogger<DecoyRegistryRefresher> logger
) : BackgroundService
{
    private static readonly TimeSpan MinimumInterval = TimeSpan.FromSeconds(1);

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await catalog.InitializeAsync(cancellationToken);
        await base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        TimeSpan interval = options.Value.RefreshInterval;
        using var timer = new PeriodicTimer(
            interval < MinimumInterval ? MinimumInterval : interval,
            clock
        );
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    await catalog.RefreshAsync(stoppingToken);
                }
                catch (Exception exception)
                    when (!stoppingToken.IsCancellationRequested)
                {
                    logger.LogWarning(
                        "The decoy registry refresh failed ({Failure}); the previous snapshot stays in use.",
                        exception.GetType().Name
                    );
                }
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested) { }
    }
}
