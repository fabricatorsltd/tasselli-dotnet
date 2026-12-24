using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

/// <summary>How AddTasselliWebhookQueueMetrics samples the webhook queue.</summary>
public sealed class WebhookQueueMetricsOptions
{
    /// <summary>How often each database is read; 10 seconds to 1 hour, default 1 minute. A read that takes longer than a third of it fails, and a sample older than three times it is no longer reported.</summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>The most rows a sample counts per database and state, and the most subscriptions it reads per database; 100 to 1,000,000, default 10,000. A sample that stops at it means "at least" and counts as limited.</summary>
    public int CountLimit { get; set; } = 10_000;

    /// <summary>Redacted.</summary>
    public override string ToString() => "[webhook queue metrics options]";

    internal bool IsValid() =>
        Interval >= TimeSpan.FromSeconds(10)
        && Interval <= TimeSpan.FromHours(1)
        && CountLimit is >= 100 and <= 1_000_000;
}

// Samples the webhook queue of every database of the router and reports the
// last samples as gauges, so a metric reader never waits for a database. It
// needs the router only, not the dispatcher. A failed sample is counted and
// logged by the passes, and the last good one is reported until it is stale.
internal sealed class WebhookQueueSampler : BackgroundService
{
    // The series reported also when they are zero. Only a disabled
    // subscription has a reason.
    private static readonly (string State, string? Reason)[] KnownStates =
    [
        .. Enum.GetValues<WebhookSubscriptionState>()
            .Where(state => state != WebhookSubscriptionState.Disabled)
            .Select(state => (WebhookTelemetry.Name(state), (string?)null)),
        .. Enum.GetValues<WebhookDisableReason>()
            .Select(reason =>
                StateOf(WebhookSubscriptionState.Disabled, reason)
            ),
    ];

    private readonly ConcurrentDictionary<short, Sample> _samples = new();
    private readonly ConcurrentDictionary<short, bool> _unmapped = new();
    private readonly ITenantDatabaseRouter _router;
    private readonly WebhookQueueMetricsOptions _options;
    private readonly TimeProvider _clock;
    private readonly ILogger<WebhookQueueSampler> _logger;
    private readonly Counter<long> _outcomes;

    // Its own meter, not the static one: the gauges end with the host.
    internal Meter Meter { get; } = new("Tasselli.Webhooks");

    internal TenantDatabasePasses Passes { get; }

    public WebhookQueueSampler(
        ITenantDatabaseRouter router,
        IOptions<WebhookQueueMetricsOptions> options,
        TimeProvider clock,
        ILogger<WebhookQueueSampler> logger
    )
    {
        _router = router;
        _options = options.Value;
        _clock = clock;
        _logger = logger;
        Passes = new TenantDatabasePasses(
            router,
            new TenantDatabasePassesOptions
            {
                MinimumInterval = _options.Interval,
                IdleInterval = _options.Interval,
                FailureDelay = _options.Interval,
            },
            SampleAsync,
            logger,
            clock
        );
        _outcomes = Meter.CreateCounter<long>(
            "tasselli.webhooks.queue.samples",
            description: "Samples of the webhook queue, one per database and interval, by outcome: complete, limited or failed."
        );
        Meter.CreateObservableGauge(
            "tasselli.webhooks.queue.deliveries",
            Deliveries,
            description: "Webhook deliveries that have not ended, by state: due, later or leased."
        );
        Meter.CreateObservableGauge(
            "tasselli.webhooks.queue.deliveries.oldest_age",
            () => Oldest(sample => sample.DueAge),
            "s",
            "How long the oldest due webhook delivery has been due; 0 when none is."
        );
        Meter.CreateObservableGauge(
            "tasselli.webhooks.queue.messages",
            Messages,
            description: "Webhook messages not fanned out to the subscriptions yet."
        );
        Meter.CreateObservableGauge(
            "tasselli.webhooks.queue.messages.oldest_age",
            () => Oldest(sample => sample.MessageAge),
            "s",
            "Age of the oldest webhook message not fanned out yet; 0 when there is none."
        );
        Meter.CreateObservableGauge(
            "tasselli.webhooks.subscriptions",
            Subscriptions,
            description: "Webhook subscriptions, by state: enabled, unverified or disabled, and by reason when disabled."
        );
    }

    public override void Dispose()
    {
        Meter.Dispose();
        base.Dispose();
    }

    // One sample of one database. Always answers false: the passes then wait
    // for the interval.
    internal async ValueTask<bool> SampleAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        try
        {
            using var budget = new CancellationTokenSource(
                _options.Interval / 3,
                _clock
            );
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken,
                budget.Token
            );
            await using DbContext context = await _router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                linked.Token
            );
            if (
                context.Model.FindEntityType(typeof(WebhookMessageRecord))
                is null
            )
            {
                if (_unmapped.TryAdd(database.Index, true))
                {
                    _logger.LogWarning(
                        "Database {Index} does not map the webhook tables; the webhook queue metrics skip it.",
                        database.Index
                    );
                }
                return false;
            }
            Sample sample = await ReadAsync(context, linked.Token);
            _samples[database.Index] = sample;
            Count(sample.Limited ? "limited" : "complete");
            return false;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            Count("failed");
            throw;
        }
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        Passes.RunAsync(stoppingToken);

    // Every count is one ordered range of an index, cut at the limit, and
    // reads no delivery or message that ended.
    private async Task<Sample> ReadAsync(
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        DateTimeOffset at = _clock.GetUtcNow();
        long now = at.UtcTicks;
        IQueryable<WebhookDeliveryRecord> deliveries =
            context.Set<WebhookDeliveryRecord>();
        // The two ranges a dispatcher claims from, read apart: together they
        // are no single range of the index.
        IQueryable<WebhookDeliveryRecord>[] ranges =
        [
            deliveries.Where(row =>
                row.State == WebhookDeliveryState.Pending
                && row.DueUtcTicks <= now
            ),
            deliveries.Where(row =>
                row.State == WebhookDeliveryState.Leased
                && row.LeaseExpiresUtcTicks <= now
            ),
        ];
        long due = 0;
        long held = 0;
        bool cut = false;
        long? oldestDue = null;
        foreach (IQueryable<WebhookDeliveryRecord> range in ranges)
        {
            int reached = await CountAsync(range, row => row.DueUtcTicks);
            if (reached == 0)
            {
                continue;
            }
            // What the dispatcher would claim. The rest waits for a paused
            // subscription, or for the maintenance to end it: a dead endpoint
            // must not look like a stuck queue. The filter comes before the
            // limit, so held rows never hide a due one behind them.
            IQueryable<WebhookDeliveryRecord> claimable =
                WebhookWorker.Claimable(range, context, now);
            int claimed = await CountAsync(claimable, row => row.DueUtcTicks);
            due += claimed;
            held += Math.Max(0, reached - claimed);
            // Then more rows may be held than the difference shows.
            cut |= reached >= _options.CountLimit;
            if (claimed > 0)
            {
                // A delivery that a pause held is due since the pause ended.
                // Those are read apart, so that the others stay one ordered
                // range of the index.
                IQueryable<WebhookSubscriptionRecord> subscriptions =
                    context.Set<WebhookSubscriptionRecord>();
                oldestDue = Earlier(
                    oldestDue,
                    await FirstAsync(
                        claimable
                            .Where(row =>
                                !subscriptions.Any(subscription =>
                                    subscription.Id == row.SubscriptionId
                                    && subscription.PausedUntilUtcTicks
                                        > row.DueUtcTicks
                                )
                            )
                            .Select(row => row.DueUtcTicks)
                    )
                );
                oldestDue = Earlier(
                    oldestDue,
                    await (
                        from row in claimable
                        join subscription in subscriptions
                            on row.SubscriptionId equals subscription.Id
                        where subscription.PausedUntilUtcTicks > row.DueUtcTicks
                        orderby row.DueUtcTicks
                        select subscription.PausedUntilUtcTicks
                    )
                        .Take(_options.CountLimit)
                        .MinAsync(cancellationToken)
                );
            }
        }
        long later = await CountAsync(
            deliveries.Where(row =>
                row.State == WebhookDeliveryState.Pending
                && row.DueUtcTicks > now
            ),
            row => row.DueUtcTicks
        );
        long leased = await CountAsync(
            deliveries.Where(row =>
                row.State == WebhookDeliveryState.Leased
                && row.LeaseExpiresUtcTicks > now
            ),
            row => row.DueUtcTicks
        );
        long messages = 0;
        long? oldestMessage = null;
        foreach (
            WebhookMessageState state in new[]
            {
                WebhookMessageState.Pending,
                WebhookMessageState.FanningOut,
            }
        )
        {
            IQueryable<WebhookMessageRecord> waiting = context
                .Set<WebhookMessageRecord>()
                .Where(row => row.State == state);
            int count = await CountAsync(waiting, row => row.CreatedUtcTicks);
            messages += count;
            if (count > 0)
            {
                oldestMessage = Earlier(
                    oldestMessage,
                    await FirstAsync(waiting.Select(row => row.CreatedUtcTicks))
                );
            }
        }
        // No index holds the state, so this reads the table, up to the limit.
        var groups = await context
            .Set<WebhookSubscriptionRecord>()
            .OrderBy(row => row.Id)
            .Take(_options.CountLimit)
            .GroupBy(row => new { row.State, row.DisabledReason })
            .Select(group => new
            {
                group.Key.State,
                group.Key.DisabledReason,
                Count = group.Count(),
            })
            .ToArrayAsync(cancellationToken);
        long limit = _options.CountLimit;
        return new Sample(
            at,
            Math.Min(due, limit),
            Math.Min(later + held, limit),
            leased,
            Age(oldestDue),
            Math.Min(messages, limit),
            Age(oldestMessage),
            [
                .. groups.Select(group =>
                    (
                        StateOf(group.State, group.DisabledReason),
                        (long)group.Count
                    )
                ),
            ],
            cut
                || due >= limit
                || later + held >= limit
                || leased >= limit
                || messages >= limit
                || groups.Sum(group => (long)group.Count) >= limit
        );

        Task<int> CountAsync<T>(
            IQueryable<T> rows,
            Expression<Func<T, long>> order
        ) =>
            rows.OrderBy(order)
                .Take(_options.CountLimit)
                .CountAsync(cancellationToken);

        Task<long?> FirstAsync(IQueryable<long> ticks) =>
            ticks
                .OrderBy(value => value)
                .Select(value => (long?)value)
                .FirstOrDefaultAsync(cancellationToken);

        double Age(long? ticks) =>
            ticks is { } value
                ? TimeSpan.FromTicks(Math.Max(0, now - value)).TotalSeconds
                : 0;
    }

    private static long? Earlier(long? left, long? right) =>
        left is null || right < left ? right : left;

    private static (string State, string? Reason) StateOf(
        WebhookSubscriptionState state,
        WebhookDisableReason? reason
    ) =>
        (
            WebhookTelemetry.Name(state),
            state != WebhookSubscriptionState.Disabled ? null
            : reason is { } known ? WebhookTelemetry.Name(known)
            : WebhookTelemetry.Unknown
        );

    private void Count(string outcome) =>
        WebhookTelemetry.Count(_outcomes, "outcome", outcome);

    // The samples young enough to report. Without one a gauge reports
    // nothing: an old value would look like a healthy queue.
    private Sample[] Fresh()
    {
        DateTimeOffset now = _clock.GetUtcNow();
        return
        [
            .. _samples.Values.Where(sample =>
                (now - sample.At).Duration() <= _options.Interval * 3
            ),
        ];
    }

    private IEnumerable<Measurement<long>> Deliveries()
    {
        Sample[] fresh = Fresh();
        return fresh.Length == 0
            ? []
            :
            [
                Of("due", fresh.Sum(sample => sample.Due)),
                Of("later", fresh.Sum(sample => sample.Later)),
                Of("leased", fresh.Sum(sample => sample.Leased)),
            ];

        static Measurement<long> Of(string state, long value) =>
            new(value, new KeyValuePair<string, object?>("state", state));
    }

    private IEnumerable<Measurement<long>> Messages()
    {
        Sample[] fresh = Fresh();
        return fresh.Length == 0
            ? []
            : [new(fresh.Sum(sample => sample.Messages))];
    }

    private IEnumerable<Measurement<double>> Oldest(Func<Sample, double> age)
    {
        Sample[] fresh = Fresh();
        return fresh.Length == 0 ? [] : [new(fresh.Max(age))];
    }

    private IEnumerable<Measurement<long>> Subscriptions()
    {
        Sample[] fresh = Fresh();
        if (fresh.Length == 0)
        {
            return [];
        }
        Dictionary<(string State, string? Reason), long> totals =
            KnownStates.ToDictionary(key => key, _ => 0L);
        foreach (
            (
                (string State, string? Reason) key,
                long count
            ) in fresh.SelectMany(sample => sample.Subscriptions)
        )
        {
            totals[key] = totals.GetValueOrDefault(key) + count;
        }
        return totals.Select(item =>
            item.Key.Reason is { } reason
                ? new Measurement<long>(
                    item.Value,
                    new("state", item.Key.State),
                    new("reason", reason)
                )
                : new Measurement<long>(
                    item.Value,
                    new KeyValuePair<string, object?>("state", item.Key.State)
                )
        );
    }

    private sealed record Sample(
        DateTimeOffset At,
        long Due,
        long Later,
        long Leased,
        double DueAge,
        long Messages,
        double MessageAge,
        ((string State, string? Reason) Key, long Count)[] Subscriptions,
        bool Limited
    );
}
