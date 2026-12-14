using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Presence;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Infrastructure.Presence;

// Deletes expired entries on every instance, every SweepInterval with a
// random offset of up to a quarter interval, and notifies each (resource key,
// group) pair whose delete removed rows. Two instances that sweep at once
// delete each row once; the database decides which.
internal sealed class PresenceSweep(
    IServiceScopeFactory scopes,
    PresenceNotifier notifier,
    IOptions<PresenceOptions> options,
    TimeProvider clock,
    ILogger<PresenceSweep> logger
) : BackgroundService
{
    internal const int MaximumPairs = 256;

    internal async Task<int> SweepOnceAsync(CancellationToken cancellationToken)
    {
        IReadOnlyList<PresenceGroupKey> pairs;
        AsyncServiceScope scope = scopes.CreateAsyncScope();
        await using (scope.ConfigureAwait(false))
        {
            pairs = await scope
                .ServiceProvider.GetRequiredService<IPresenceStore>()
                .SweepAsync(clock.GetUtcNow(), MaximumPairs, cancellationToken)
                .ConfigureAwait(false);
        }
        PresenceTelemetry.Expiries.Add(pairs.Count);
        await notifier
            .SendAsync(pairs, cancellationToken)
            .ConfigureAwait(false);
        return pairs.Count;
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
                PresenceTelemetry.SweepFailures.Add(1);
                PresenceTelemetry.PartFailed(
                    logger,
                    "sweep",
                    error.GetType().Name
                );
            }
        }
    }
}

// Removes the entries of ended sessions from the shared store, so the
// instance that commits a revocation removes them for all. It closes no hub
// connection, so the realtime start check ignores it.
internal sealed class PresenceSessionEndChannel(
    IServiceScopeFactory scopes,
    PresenceNotifier notifier,
    ILogger<PresenceSessionEndChannel> logger
) : ISessionEndCleanup
{
    public async Task PublishAsync(
        SessionEnd end,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(end);
        IReadOnlyList<PresenceGroupKey> pairs;
        try
        {
            AsyncServiceScope scope = scopes.CreateAsyncScope();
            await using (scope.ConfigureAwait(false))
            {
                pairs = await scope
                    .ServiceProvider.GetRequiredService<IPresenceStore>()
                    .RemoveSessionAsync(
                        end.Subject,
                        end.SessionId,
                        end.SessionId is null ? end.KeepSessionId : null,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
        }
        catch (Exception error)
            when (!cancellationToken.IsCancellationRequested)
        {
            PresenceTelemetry.PartFailed(
                logger,
                "session end",
                error.GetType().Name
            );
            throw;
        }
        PresenceTelemetry.SessionRemovals.Add(pairs.Count);
        await notifier
            .SendAsync(pairs, cancellationToken)
            .ConfigureAwait(false);
    }
}
