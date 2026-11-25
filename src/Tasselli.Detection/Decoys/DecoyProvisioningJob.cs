using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.Decoys;

// Creates the product rows of planned decoys. It sleeps until the earliest
// planned time the registry holds, so an account is created at the time
// inside its id, and looks again every half RefreshInterval for plans
// other nodes wrote (a plan is always at least one RefreshInterval ahead,
// so it is seen before it is due). Every node runs it; the claim in the
// registry lets one node create each decoy. Failures are logged by type
// only, never with decoy values.
internal sealed class DecoyProvisioningJob(
    DecoyProvisioner provisioner,
    IOptions<DecoyOptions> options,
    TimeProvider clock,
    ILogger<DecoyProvisioningJob> logger
) : BackgroundService
{
    private static readonly TimeSpan AfterFailure = TimeSpan.FromSeconds(1);

    // Until ClaimLead before the earliest planned time (the claim then waits
    // for the time itself), at most half a RefreshInterval; a
    // planned time already past (a decoy that failed this pass) waits a
    // second so a failure never spins.
    internal TimeSpan Wait()
    {
        TimeSpan rescan = options.Value.RefreshInterval / 2;
        if (provisioner.NextDue() is not { } due)
        {
            return rescan;
        }
        TimeSpan until = due - DecoyProvisioner.ClaimLead - clock.GetUtcNow();
        return until <= TimeSpan.Zero ? AfterFailure
            : until < rescan ? until
            : rescan;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                await Task.Delay(Wait(), clock, stoppingToken);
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
