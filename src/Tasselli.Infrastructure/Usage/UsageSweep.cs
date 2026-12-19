using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Usage;

namespace Tasselli.Infrastructure.Usage;

// Deletes expired rows and the rows of opted-out subjects, then rebuilds the
// ranks of rows computed with another half-life. Runs on every instance,
// every SweepInterval with a random offset of up to a quarter interval. Two
// instances that sweep at once delete each row once; the database decides
// which.
internal sealed class UsageSweep(
    IServiceScopeFactory scopes,
    IOptions<UsageOptions> options,
    TimeProvider clock,
    ILogger<UsageSweep> logger
) : BackgroundService
{
    internal const int MaximumBatches = 10;

    internal async Task<UsageSweepResult> SweepOnceAsync(
        CancellationToken cancellationToken
    )
    {
        UsageOptions settings = options.Value;
        AsyncServiceScope scope = scopes.CreateAsyncScope();
        await using (scope.ConfigureAwait(false))
        {
            IUsageStore store =
                scope.ServiceProvider.GetRequiredService<IUsageStore>();
            UsageSweepResult result = await store
                .SweepAsync(
                    clock.GetUtcNow() - settings.Retention,
                    MaximumBatches,
                    cancellationToken
                )
                .ConfigureAwait(false);
            UsageTelemetry.Expiries.Add(result.Expired + result.OptedOut);
            await store
                .RebuildRanksAsync(
                    UsageFrecency.HalfLifeSeconds(settings.HalfLife),
                    MaximumBatches,
                    cancellationToken
                )
                .ConfigureAwait(false);
            return result;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            TimeSpan interval = options.Value.SweepInterval;
            var offset = TimeSpan.FromTicks(
                System.Security.Cryptography.RandomNumberGenerator.GetInt32(
                    (int)
                        Math.Min(
                            interval.Ticks / 4 / TimeSpan.TicksPerMillisecond,
                            int.MaxValue
                        ) + 1
                ) * TimeSpan.TicksPerMillisecond
            );
            try
            {
                await Task.Delay(interval + offset, clock, stoppingToken)
                    .ConfigureAwait(false);
                await SweepOnceAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
                when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception error)
            {
                UsageTelemetry.SweepFailures.Add(1);
                UsageTelemetry.PartFailed(
                    logger,
                    "sweep",
                    error.GetType().Name
                );
            }
        }
    }
}
