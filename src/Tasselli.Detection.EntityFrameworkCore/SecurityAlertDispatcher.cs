using System.Linq.Expressions;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;

namespace Tasselli.Detection.EntityFrameworkCore;

// Why a delivery row last failed, stored as int in LastFailure.
internal enum AlertFailureClass
{
    None = 0,

    // The sink asked for a retry, or the call timed out.
    Retry = 1,

    // The sink threw anything else.
    Permanent = 2,

    // The row outlived MaxDeliveryAge.
    Expired = 3,

    // No registered sink has the row's name; retried, a rolling deploy may
    // still bring it.
    NoSink = 4,

    // The sealed alert did not unseal, decode or match its row.
    Unreadable = 5,
}

// Delivers security_alert_deliveries rows to their sinks. The claim copies
// the mail outbox: one ExecuteUpdate per row whose predicate re-checks the
// state, so a concurrent dispatcher gets 0 rows and every later mark is keyed
// by the lease token. Delivery is at least once: a lease that expires while a
// sink still works lets another dispatcher send the alert again. Each row's
// lease is renewed right before its sink call, so a row that waited in a
// batch is never sent on a lease another node may already have taken over.
// Every sink has a loop of its own, so one that hangs delays its own rows
// only, and the more severe alerts of what is due go first.
// Set HostOptions.ShutdownTimeout to at least the sink timeout (60 seconds)
// plus 30 seconds for the marks.
internal sealed class SecurityAlertDispatcher<TContext>(
    IDbContextFactory<TContext> factory,
    IEnumerable<ISecurityAlertSink> sinks,
    IDetectionCrypto crypto,
    IAlertPlaintextCodec codec,
    IOptions<DetectionOptions> options,
    TimeProvider clock,
    ILogger<SecurityAlertDispatcher<TContext>> logger,
    AlertDispatchWake? wake = null
) : BackgroundService
    where TContext : DbContext
{
    internal const int BatchSize = 20;

    // The places of a batch for the oldest pending rows, and as many for the
    // oldest expired leases, whatever their severity.
    internal const int OldestPlaces = 3;
    internal const int Parallelism = 4;
    internal static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(1);

    // The wait doubles while a pass finds nothing to claim, up to this, and
    // stops at the next retry or lease expiry, but is never shorter than the
    // poll interval.
    internal static readonly TimeSpan IdleCeiling = TimeSpan.FromSeconds(15);
    internal static readonly TimeSpan Lease = TimeSpan.FromMinutes(3);
    internal static readonly TimeSpan FirstBackoff = TimeSpan.FromSeconds(1);
    internal static readonly TimeSpan MaxBackoff = TimeSpan.FromMinutes(15);

    // A destination cannot park a delivery for longer than this.
    internal static readonly TimeSpan MaxRetryAfter = TimeSpan.FromHours(1);

    private const int MarkAttempts = 3;

    // Lease must exceed SinkTimeout plus MarkTimeout with a margin.
    private static readonly TimeSpan MarkTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan SinkTimeout = TimeSpan.FromSeconds(60);

    private readonly Dictionary<string, ISecurityAlertSink> _sinks = Index(
        sinks
    );
    private readonly AlertDispatchWake _wake = wake ?? new AlertDispatchWake();

    /// <summary>
    /// Claims and delivers one batch of every lane and returns the number of
    /// rows claimed. Tests call it; each hosted loop runs its own lane.
    /// </summary>
    internal async Task<int> DispatchOnceAsync(
        CancellationToken stoppingToken = default
    )
    {
        int claimed = 0;
        foreach (
            Expression<Func<SecurityAlertDeliveryRecord, bool>> lane in Lanes()
        )
        {
            claimed += await DispatchAsync(lane, stoppingToken);
        }
        return claimed;
    }

    internal static TimeSpan Backoff(int attempts)
    {
        // Attempts counts the claim that is being answered, so 1 means the
        // first try failed.
        int exponent = Math.Clamp(attempts - 1, 0, 30);
        double ticks = FirstBackoff.Ticks * Math.Pow(2, exponent);
        return ticks >= MaxBackoff.Ticks
            ? MaxBackoff
            : TimeSpan.FromTicks((long)ticks);
    }

    // One autocommit statement per row, keyed by the primary key; the
    // predicate re-checks the state, so a concurrent claimer gets 0 rows.
    internal static Task<int> ClaimRowAsync(
        DbSet<SecurityAlertDeliveryRecord> set,
        Guid id,
        long now,
        Guid token,
        long until,
        CancellationToken cancellationToken
    ) =>
        set.Where(row =>
                row.Id == id
                && (
                    row.State == AlertDeliveryState.Pending
                        && row.DueUtcTicks <= now
                    || row.State == AlertDeliveryState.Leased
                        && row.LeaseExpiresUtcTicks <= now
                )
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            row => row.State,
                            AlertDeliveryState.Leased
                        )
                        .SetProperty(row => row.LeaseToken, token)
                        .SetProperty(row => row.LeaseExpiresUtcTicks, until)
                        .SetProperty(
                            row => row.Attempts,
                            row => row.Attempts + 1
                        ),
                cancellationToken
            );

    // The earliest pending retry or lease expiry after the given time.
    internal static Task<long?> NextDueAsync(
        IQueryable<SecurityAlertDeliveryRecord> set,
        long after,
        CancellationToken cancellationToken
    ) =>
        set.AsNoTracking()
            .Where(row =>
                row.State == AlertDeliveryState.Pending
                && row.DueUtcTicks > after
            )
            .Select(row => (long?)row.DueUtcTicks)
            .Concat(
                set.AsNoTracking()
                    .Where(row =>
                        row.State == AlertDeliveryState.Leased
                        && row.LeaseExpiresUtcTicks > after
                    )
                    .Select(row => row.LeaseExpiresUtcTicks)
            )
            .MinAsync(cancellationToken);

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        Task.WhenAll(
            Lanes()
                .Select(
                    (lane, index) =>
                        RunAsync(
                            lane,
                            index == 0 ? _wake : _wake.Branch(),
                            stoppingToken
                        )
                )
        );

    private async Task<int> DispatchAsync(
        Expression<Func<SecurityAlertDeliveryRecord, bool>> lane,
        CancellationToken stoppingToken
    )
    {
        DetectionOptions settings = options.Value;
        SecurityAlertDeliveryRecord[] rows = await ClaimAsync(
            lane,
            stoppingToken
        );
        await Parallel.ForEachAsync(
            rows,
            new ParallelOptions { MaxDegreeOfParallelism = Parallelism },
            async (row, _) => await ProcessAsync(row, settings, stoppingToken)
        );
        return rows.Length;
    }

    // The rows of each sink. The first lane also has the rows whose sink is
    // not registered here.
    private Expression<Func<SecurityAlertDeliveryRecord, bool>>[] Lanes()
    {
        string[] others = [.. _sinks.Keys.Skip(1)];
        return others.Length == 0
            ? [row => true]
            :
            [
                row => !others.Contains(row.Sink),
                .. others.Select(name =>
                    (Expression<Func<SecurityAlertDeliveryRecord, bool>>)(
                        row => row.Sink == name
                    )
                ),
            ];
    }

    private async Task RunAsync(
        Expression<Func<SecurityAlertDeliveryRecord, bool>> lane,
        AlertDispatchWake wake,
        CancellationToken stoppingToken
    )
    {
        TimeSpan idle = PollInterval;
        try
        {
            while (true)
            {
                TimeSpan wait = PollInterval;
                try
                {
                    int claimed = 0;
                    int pass;
                    long passed;
                    do
                    {
                        passed = Now();
                        pass = await DispatchAsync(lane, stoppingToken);
                        claimed += pass;
                    } while (
                        pass == BatchSize
                        && !stoppingToken.IsCancellationRequested
                    );
                    if (claimed > 0)
                    {
                        idle = PollInterval;
                    }
                    else
                    {
                        wait = await IdleWaitAsync(
                            lane,
                            idle,
                            passed,
                            stoppingToken
                        );
                        idle = TimeSpan.FromTicks(
                            Math.Min(idle.Ticks * 2, IdleCeiling.Ticks)
                        );
                    }
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !stoppingToken.IsCancellationRequested
                    )
                {
                    logger.LogError(
                        "Alert dispatch failed with {ErrorType}.",
                        error.GetType().Name
                    );
                    idle = PollInterval;
                }
                if (await wake.WaitAsync(wait, clock, stoppingToken))
                {
                    idle = PollInterval;
                }
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }

    // The wait after an idle pass: the current idle interval, cut to the
    // earliest pending retry or lease expiry when that comes sooner. A row
    // that was due when the pass started could not be claimed, so it does not
    // shorten the wait. The first idle wait is the poll interval and reads
    // nothing.
    private async Task<TimeSpan> IdleWaitAsync(
        Expression<Func<SecurityAlertDeliveryRecord, bool>> lane,
        TimeSpan idle,
        long passed,
        CancellationToken cancellationToken
    )
    {
        if (idle <= PollInterval)
        {
            return idle;
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        long? next = await NextDueAsync(
            context.Set<SecurityAlertDeliveryRecord>().Where(lane),
            passed,
            cancellationToken
        );
        return next is not { } due
            ? idle
            : TimeSpan.FromTicks(
                Math.Clamp(due - Now(), PollInterval.Ticks, idle.Ticks)
            );
    }

    private static Dictionary<string, ISecurityAlertSink> Index(
        IEnumerable<ISecurityAlertSink> sinks
    )
    {
        Dictionary<string, ISecurityAlertSink> map = new(
            StringComparer.Ordinal
        );
        foreach (ISecurityAlertSink sink in sinks)
        {
            map.TryAdd(sink.Name, sink);
        }
        return map;
    }

    // Time since the end of the creation bucket: the exact creation time is
    // not stored, and an alert is never failed early.
    private static TimeSpan Age(
        SecurityAlertDeliveryRecord row,
        long now,
        DetectionOptions settings
    ) =>
        TimeSpan.FromTicks(
            Math.Max(0, now - row.CreatedBucket - settings.BucketSize.Ticks)
        );

    // Restarts the lease for the whole sink call and its marks; only the
    // current holder of an unexpired lease succeeds.
    private async Task<bool> RenewAsync(
        SecurityAlertDeliveryRecord row,
        Guid token
    )
    {
        // One attempt, with the times read inside it: a retry would spend
        // the lease it is renewing.
        int changed = await MarkAsync(
            (set, mark) =>
            {
                long now = Now();
                long until = now + Lease.Ticks;
                return set.Where(item =>
                        item.Id == row.Id
                        && item.LeaseToken == token
                        && item.State == AlertDeliveryState.Leased
                        && item.LeaseExpiresUtcTicks > now
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                item => item.LeaseExpiresUtcTicks,
                                (long?)until
                            ),
                        mark
                    );
            },
            1
        );
        return changed == 1;
    }

    private long Now() => clock.GetUtcNow().UtcTicks;

    private async Task<SecurityAlertDeliveryRecord[]> ClaimAsync(
        Expression<Func<SecurityAlertDeliveryRecord, bool>> lane,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        DbSet<SecurityAlertDeliveryRecord> set =
            context.Set<SecurityAlertDeliveryRecord>();
        int take = 3 * BatchSize;
        Candidate[] pending = await set.AsNoTracking()
            .Where(lane)
            .Where(row =>
                row.State == AlertDeliveryState.Pending
                && row.DueUtcTicks <= now
            )
            .OrderBy(row => row.DueUtcTicks)
            .ThenBy(row => row.Id)
            .Take(take)
            .Select(row => new Candidate(row.Id, row.Sealed))
            .ToArrayAsync(cancellationToken);
        // Behind a long queue the newest rows are candidates too.
        Candidate[] newest =
            pending.Length < take
                ? []
                : await set.AsNoTracking()
                    .Where(lane)
                    .Where(row =>
                        row.State == AlertDeliveryState.Pending
                        && row.DueUtcTicks <= now
                    )
                    .OrderByDescending(row => row.DueUtcTicks)
                    .ThenByDescending(row => row.Id)
                    .Take(take)
                    .Select(row => new Candidate(row.Id, row.Sealed))
                    .ToArrayAsync(cancellationToken);
        Candidate[] expired = await set.AsNoTracking()
            .Where(lane)
            .Where(row =>
                row.State == AlertDeliveryState.Leased
                && row.LeaseExpiresUtcTicks <= now
            )
            .OrderBy(row => row.LeaseExpiresUtcTicks)
            .ThenBy(row => row.Id)
            .Take(take)
            .Select(row => new Candidate(row.Id, row.Sealed))
            .ToArrayAsync(cancellationToken);
        Guid[] oldest =
        [
            .. pending.Take(OldestPlaces).Select(row => row.Id),
            .. expired.Take(OldestPlaces).Select(row => row.Id),
        ];
        Candidate[] due =
        [
            .. pending.Concat(newest).Concat(expired).DistinctBy(row => row.Id),
        ];
        RandomNumberGenerator.Shuffle(due.AsSpan());
        // The severity is sealed, so it orders the rows read here and not the
        // query; within one severity two nodes still take different rows.
        List<Guid> ranked =
        [
            .. due.OrderByDescending(Severity).Select(row => row.Id),
        ];
        // The oldest are claimed first, so none waits forever behind more
        // severe ones; the rows won are then sent by severity.
        IEnumerable<Guid> candidates = oldest.Concat(ranked).Distinct();
        var token = Guid.NewGuid();
        long until = now + Lease.Ticks;
        int won = 0;
        foreach (Guid id in candidates)
        {
            if (won >= BatchSize)
            {
                break;
            }
            try
            {
                won += await ClaimRowAsync(
                    set,
                    id,
                    now,
                    token,
                    until,
                    cancellationToken
                );
            }
            catch (Exception error)
                when (StoreFailure.Is(error)
                    || error is RetryLimitExceededException
                )
            {
                // A lock conflict or deadlock loses this claim only.
            }
        }
        return won == 0
            ? []
            :
            [
                .. (
                    await set.AsNoTracking()
                        .Where(row =>
                            row.LeaseToken == token
                            && row.State == AlertDeliveryState.Leased
                        )
                        .ToArrayAsync(cancellationToken)
                ).OrderBy(row => ranked.IndexOf(row.Id)),
            ];
    }

    // Lowest for a row that does not open: ProcessAsync fails it.
    private SecuritySeverity Severity(Candidate row)
    {
        try
        {
            return codec
                .Decode(
                    crypto.Unseal(
                        DetectionTableNames.Deliveries,
                        row.Id,
                        row.Sealed
                    )
                )
                .Severity;
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return SecuritySeverity.Info;
        }
    }

    private async Task ProcessAsync(
        SecurityAlertDeliveryRecord row,
        DetectionOptions settings,
        CancellationToken stoppingToken
    )
    {
        if (row.LeaseToken is not { } token)
        {
            return;
        }
        if (Age(row, Now(), settings) >= settings.MaxDeliveryAge)
        {
            await FinishAsync(
                row,
                token,
                AlertDeliveryState.Failed,
                AlertFailureClass.Expired,
                null,
                "expired",
                null
            );
            return;
        }
        SecurityAlert alert;
        try
        {
            alert = codec.Decode(
                crypto.Unseal(
                    DetectionTableNames.Deliveries,
                    row.Id,
                    row.Sealed
                )
            );
            if (alert is null || alert.Id != row.AlertId)
            {
                throw new CryptographicException("Alert does not match row.");
            }
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            logger.LogError(
                "Alert delivery row could not be read ({ErrorType}).",
                error.GetType().Name
            );
            await FinishAsync(
                row,
                token,
                AlertDeliveryState.Failed,
                AlertFailureClass.Unreadable,
                null,
                "unreadable",
                null
            );
            return;
        }
        if (!_sinks.TryGetValue(row.Sink, out ISecurityAlertSink? sink))
        {
            await RetryAsync(
                row,
                token,
                settings,
                AlertFailureClass.NoSink,
                null,
                null,
                "no_sink"
            );
            return;
        }
        if (!await RenewAsync(row, token))
        {
            Count(row.Sink, "lease_lost");
            return;
        }
        // Host shutdown never cancels a delivery that started: the sink has
        // its own timeout and a cancelled delivery would be sent again.
        using var timeout = new CancellationTokenSource(SinkTimeout, clock);
        try
        {
            await sink.DeliverAsync(alert, timeout.Token);
        }
        catch (AlertDeliveryRetryException retry)
        {
            await RetryAsync(
                row,
                token,
                settings,
                AlertFailureClass.Retry,
                retry.RetryAfter,
                retry.StatusCode,
                "retry"
            );
            return;
        }
        catch (OperationCanceledException)
            when (timeout.IsCancellationRequested)
        {
            await RetryAsync(
                row,
                token,
                settings,
                AlertFailureClass.Retry,
                null,
                null,
                "retry"
            );
            return;
        }
        catch (Exception error)
        {
            logger.LogWarning(
                "Alert sink failed permanently with {ErrorType}.",
                error.GetType().Name
            );
            await FinishAsync(
                row,
                token,
                AlertDeliveryState.Failed,
                AlertFailureClass.Permanent,
                null,
                "failed",
                null
            );
            return;
        }
        double? lag = Lag(alert);
        await FinishAsync(
            row,
            token,
            AlertDeliveryState.Delivered,
            AlertFailureClass.None,
            null,
            "delivered",
            lag
        );
    }

    // Seconds from the alert's reference instant to now: the first sighting
    // of a fresh alert, the window end of an update.
    private double Lag(SecurityAlert alert)
    {
        DateTimeOffset reference = alert.Update
            ? alert.LastSeenAt
            : alert.FirstSeenAt;
        return Math.Max(0, (clock.GetUtcNow() - reference).TotalSeconds);
    }

    private async Task RetryAsync(
        SecurityAlertDeliveryRecord row,
        Guid token,
        DetectionOptions settings,
        AlertFailureClass failure,
        TimeSpan? retryAfter,
        int? statusCode,
        string outcome
    )
    {
        TimeSpan delay = Backoff(row.Attempts);
        if (retryAfter is { } asked && asked > delay)
        {
            delay = asked > MaxRetryAfter ? MaxRetryAfter : asked;
        }
        long now = Now();
        long due = now + delay.Ticks;
        // A retry that would start after the age limit is the end.
        if (Age(row, due, settings) >= settings.MaxDeliveryAge)
        {
            await FinishAsync(
                row,
                token,
                AlertDeliveryState.Failed,
                failure,
                statusCode,
                "failed",
                null
            );
            return;
        }
        int changed = await MarkAsync(
            (set, mark) =>
                set.Where(item =>
                        item.Id == row.Id
                        && item.LeaseToken == token
                        && item.State == AlertDeliveryState.Leased
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    item => item.State,
                                    AlertDeliveryState.Pending
                                )
                                .SetProperty(item => item.DueUtcTicks, due)
                                .SetProperty(
                                    item => item.LeaseToken,
                                    (Guid?)null
                                )
                                .SetProperty(
                                    item => item.LeaseExpiresUtcTicks,
                                    (long?)null
                                )
                                .SetProperty(
                                    item => item.LastStatusCode,
                                    statusCode
                                )
                                .SetProperty(
                                    item => item.LastFailure,
                                    (int?)failure
                                ),
                        mark
                    )
        );
        Count(row.Sink, changed == 0 ? "lease_lost" : outcome);
    }

    // Completion: exact due and lease times are reset so a finished row
    // keeps only buckets (design 10.1).
    private async Task FinishAsync(
        SecurityAlertDeliveryRecord row,
        Guid token,
        AlertDeliveryState state,
        AlertFailureClass failure,
        int? statusCode,
        string outcome,
        double? lag
    )
    {
        long completed = crypto.Bucket(clock.GetUtcNow());
        long created = row.CreatedBucket;
        int changed = await MarkAsync(
            (set, mark) =>
                set.Where(item =>
                        item.Id == row.Id
                        && item.LeaseToken == token
                        && item.State == AlertDeliveryState.Leased
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(item => item.State, state)
                                .SetProperty(item => item.DueUtcTicks, created)
                                .SetProperty(
                                    item => item.LeaseToken,
                                    (Guid?)null
                                )
                                .SetProperty(
                                    item => item.LeaseExpiresUtcTicks,
                                    (long?)null
                                )
                                .SetProperty(
                                    item => item.LastStatusCode,
                                    statusCode
                                )
                                .SetProperty(
                                    item => item.LastFailure,
                                    failure == AlertFailureClass.None
                                        ? null
                                        : (int?)failure
                                )
                                .SetProperty(
                                    item => item.CompletedBucket,
                                    (long?)completed
                                ),
                        mark
                    )
        );
        Count(row.Sink, changed == 0 ? "lease_lost" : outcome);
        if (changed > 0 && lag is { } seconds)
        {
            DetectionTelemetry.DeliveryLag.Record(seconds);
        }
    }

    // A mark runs on its own token, not the host's: the sink may already have
    // delivered. A database error is retried a few times, then logged; the
    // lease expires and the row is delivered again.
    private async Task<int> MarkAsync(
        Func<
            DbSet<SecurityAlertDeliveryRecord>,
            CancellationToken,
            Task<int>
        > mark,
        int attempts = MarkAttempts
    )
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                using var timeout = new CancellationTokenSource(MarkTimeout);
                await using TContext context =
                    await factory.CreateDbContextAsync(timeout.Token);
                return await mark(
                    context.Set<SecurityAlertDeliveryRecord>(),
                    timeout.Token
                );
            }
            catch (Exception error)
                when (StoreFailure.Is(error)
                    || error is TimeoutException or OperationCanceledException
                )
            {
                if (attempt >= attempts)
                {
                    logger.LogError(
                        "Alert delivery mark failed with {ErrorType}.",
                        error.GetType().Name
                    );
                    return 0;
                }
                await Task.Delay(TimeSpan.FromMilliseconds(100 * attempt));
            }
        }
    }

    private static void Count(string sink, string outcome) =>
        DetectionTelemetry.Deliveries.Add(
            1,
            new KeyValuePair<string, object?>("sink", sink),
            new KeyValuePair<string, object?>("outcome", outcome)
        );

    private sealed record Candidate(Guid Id, byte[] Sealed)
    {
        public override string ToString() => "[delivery candidate]";
    }
}
