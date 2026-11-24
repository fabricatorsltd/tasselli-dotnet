using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Fabricators.Detection.Decoys;

// Creates the product rows of planned decoy accounts once their planned
// time passed. Every node runs it; the claim in the registry lets one node
// create each decoy. Failures are logged by type only, never with decoy
// values.
internal sealed class DecoyProvisioningJob(
    DecoyProvisioner provisioner,
    TimeProvider clock,
    ILogger<DecoyProvisioningJob> logger
) : BackgroundService
{
    // How late after its planned time a decoy may appear.
    public static readonly TimeSpan Poll = TimeSpan.FromSeconds(15);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Poll, clock);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    await provisioner.RunDueAsync(stoppingToken);
                }
                catch (Exception exception)
                    when (!stoppingToken.IsCancellationRequested)
                {
                    logger.LogWarning(
                        "The decoy provisioning pass failed ({Failure}).",
                        exception.GetType().Name
                    );
                }
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested) { }
    }
}
