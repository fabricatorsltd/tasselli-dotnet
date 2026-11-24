using Fabricators.Detection.Signals;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.EntityFrameworkCore;

// Purges expired detection rows (design 7.2 step 5), each table in bounded
// batches: ids first, oldest expiry first, then one delete per batch, so a
// large backlog never becomes one long statement. Signals and markers go by
// ExpiresBucket. Finished deliveries (Delivered or Failed) carry the alert
// source in their sealed body and are reachable for erasure only through
// their alert's marker, so they go one day after their creation bucket, which
// is always before the marker (a marker lives at least a day past its
// creation hour). A finished row's due time is its creation bucket, so the
// (State, DueUtcTicks) index serves the read. Cancellation stops between
// batches and keeps what was deleted.
internal sealed class SignalRetentionService<TContext>(
    IDbContextFactory<TContext> factory,
    IOptions<DetectionOptions> options,
    TimeProvider clock,
    ILogger<SignalRetentionService<TContext>> logger
) : BackgroundService
    where TContext : DbContext
{
    internal static readonly TimeSpan Interval = TimeSpan.FromMinutes(10);

    // How long a finished delivery row is kept.
    internal static readonly TimeSpan FinishedRetention = TimeSpan.FromDays(1);

    private static readonly AlertDeliveryState[] Unfinished =
    [
        AlertDeliveryState.Pending,
        AlertDeliveryState.Leased,
    ];

    private static readonly AlertDeliveryState[] Finished =
    [
        AlertDeliveryState.Delivered,
        AlertDeliveryState.Failed,
    ];

    /// <summary>Rows each delete statement removes at most.</summary>
    internal int BatchSize { get; init; } = 500;

    /// <summary>Purges once and returns the rows deleted. The loop calls it; tests call it directly.</summary>
    internal async Task<int> PurgeOnceAsync(
        CancellationToken cancellationToken = default
    )
    {
        long now = clock.GetUtcNow().UtcTicks;
        long deliveredBefore = now - FinishedRetention.Ticks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        int deleted = 0;

        IQueryable<SecuritySignalRecord> signals = context
            .Set<SecuritySignalRecord>()
            .Where(row => row.ExpiresBucket <= now);
        deleted += await PurgeAsync(
            signals.OrderBy(row => row.ExpiresBucket).ThenBy(row => row.Id),
            row => row.Id,
            ids => signals.Where(row => ids.Contains(row.Id)),
            cancellationToken
        );

        IQueryable<SecurityAlertMarkerRecord> markers = context
            .Set<SecurityAlertMarkerRecord>()
            .Where(row => row.ExpiresBucket <= now);
        deleted += await PurgeAsync(
            markers.OrderBy(row => row.ExpiresBucket).ThenBy(row => row.Key),
            row => row.Key,
            keys => markers.Where(row => keys.Contains(row.Key)),
            cancellationToken
        );

        IQueryable<SecurityAlertDeliveryRecord> deliveries = context
            .Set<SecurityAlertDeliveryRecord>()
            .Where(row =>
                Finished.Contains(row.State)
                && row.DueUtcTicks <= deliveredBefore
            );
        deleted += await PurgeAsync(
            deliveries.OrderBy(row => row.DueUtcTicks).ThenBy(row => row.Id),
            row => row.Id,
            ids => deliveries.Where(row => ids.Contains(row.Id)),
            cancellationToken
        );

        // A row no dispatcher took up before its age limit would outlive its
        // marker; the dispatcher fails such rows itself when it runs.
        long unfinishedBefore =
            now - (options.Value.MaxDeliveryAge + AlertKeys.Window).Ticks;
        IQueryable<SecurityAlertDeliveryRecord> stale = context
            .Set<SecurityAlertDeliveryRecord>()
            .Where(row =>
                Unfinished.Contains(row.State)
                && row.CreatedBucket <= unfinishedBefore
            );
        deleted += await PurgeAsync(
            stale.OrderBy(row => row.CreatedBucket).ThenBy(row => row.Id),
            row => row.Id,
            ids => stale.Where(row => ids.Contains(row.Id)),
            cancellationToken
        );
        return deleted;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using PeriodicTimer timer = new(Interval, clock);
        try
        {
            do
            {
                try
                {
                    await PurgeOnceAsync(stoppingToken);
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !stoppingToken.IsCancellationRequested
                    )
                {
                    logger.LogError(
                        "Detection retention purge failed with {ErrorType}.",
                        error.GetType().Name
                    );
                }
            } while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }

    private async Task<int> PurgeAsync<TRow, TKey>(
        IOrderedQueryable<TRow> ordered,
        System.Linq.Expressions.Expression<Func<TRow, TKey>> key,
        Func<TKey[], IQueryable<TRow>> byKeys,
        CancellationToken cancellationToken
    )
        where TRow : class
    {
        int total = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            TKey[] keys = await ordered
                .Select(key)
                .Take(BatchSize)
                .ToArrayAsync(cancellationToken);
            if (keys.Length == 0)
            {
                return total;
            }
            total += await byKeys(keys).ExecuteDeleteAsync(cancellationToken);
            if (keys.Length < BatchSize)
            {
                return total;
            }
        }
    }
}
