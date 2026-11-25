using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Fabricators.Detection.Drill;

// Deletes drill signals, markers and deliveries older than an hour, left by a
// run that crashed before its own cleanup (design 9). It does nothing
// outside the drill's environment gate. A run also sweeps once at its start.
internal sealed class DrillJanitor(
    IDrillStore store,
    DrillGateState gate,
    TimeProvider clock,
    ILogger<DrillJanitor> logger
) : BackgroundService
{
    internal static readonly TimeSpan Interval = TimeSpan.FromMinutes(10);
    internal static readonly TimeSpan MaximumAge = TimeSpan.FromHours(1);

    public override string ToString() => "[drill janitor]";

    internal async Task<int> SweepOnceAsync(
        CancellationToken cancellationToken = default
    ) =>
        gate.IsOpen
            ? await store.DeleteStaleAsync(
                clock.GetUtcNow() - MaximumAge,
                cancellationToken
            )
            : 0;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval, clock);
        try
        {
            do
            {
                try
                {
                    await SweepOnceAsync(stoppingToken);
                }
                catch (Exception exception)
                    when (!stoppingToken.IsCancellationRequested)
                {
                    logger.LogWarning(
                        "The drill janitor could not purge ({Failure}).",
                        exception.GetType().Name
                    );
                }
            } while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested) { }
    }
}
