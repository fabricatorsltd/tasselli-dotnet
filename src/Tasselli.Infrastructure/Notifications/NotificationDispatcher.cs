using System.Diagnostics;
using System.Globalization;
using System.Linq.Expressions;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

// Delivers notifications, one pass per database of the router. A pass sends
// one batch of realtime notices, runs one page of one mail fan-out, sends the
// digests that are due and, every MaintenanceInterval, the retention purge.
// With a type that allows push it also runs one page of a push fan-out, and
// passes of their own send the pushes. Every state change of a delivery
// is a conditional ExecuteUpdate keyed by its id (and lease token), so
// dispatchers on several nodes can share a database; none goes through a
// tracked save, which would trigger the work hint for the database itself.
internal sealed partial class NotificationDispatcher : BackgroundService
{
    internal const int PageSize = 200;
    internal const int MaxAttempts = 6;
    internal const int ImmediateBatch = 50;

    private static readonly TimeSpan RealtimeRetention = TimeSpan.FromDays(1);
    private static readonly TimeSpan DigestRetention = TimeSpan.FromDays(30);
    private static readonly TimeSpan PushRetention = TimeSpan.FromDays(1);

    private readonly Lock _gate = new();
    private readonly Dictionary<
        (short Index, NotificationDeliveryChannel Channel, FanOutLane Lane),
        Lease
    > _held = [];
    private readonly Dictionary<short, List<RemovalWalk>> _walks = [];
    private readonly Dictionary<short, long> _maintenanceDue = [];
    private readonly Dictionary<short, long> _readPurgeDue = [];
    private readonly ITenantDatabaseRouter _router;
    private readonly NotificationTypeRegistry _registry;
    private readonly string[] _urgentTypes;
    private readonly IServiceScopeFactory _scopes;
    private readonly NotificationDispatcherOptions _options;
    private readonly NotificationOptions _notifications;
    private readonly MailTemplateLocales _locales;
    private readonly TimeProvider _clock;
    private readonly ILogger<NotificationDispatcher> _logger;

    internal TenantDatabasePasses Passes { get; }

    // Null while no type allows push, so that such a host runs nothing more.
    // Apart from Passes: a device store or a provider that hangs never holds
    // realtime and mail.
    internal TenantDatabasePasses? PushFanOuts { get; }

    internal TenantDatabasePasses? PushPasses { get; }

    // Null while no type is PushUrgent. Apart from PushPasses: an urgent push
    // waits behind no ordinary one.
    internal TenantDatabasePasses? PushUrgents { get; }

    // Null also with PushRemovalWindow at zero. Apart from PushPasses: a
    // removal never takes the place of a push.
    internal TenantDatabasePasses? PushRemovals { get; }

    public NotificationDispatcher(
        ITenantDatabaseRouter router,
        NotificationTypeRegistry registry,
        IServiceScopeFactory scopes,
        IOptions<NotificationDispatcherOptions> options,
        IOptions<NotificationOptions> notifications,
        TimeProvider clock,
        ILogger<NotificationDispatcher> logger
    )
    {
        _router = router;
        _registry = registry;
        _urgentTypes =
        [
            .. registry
                .Types.Where(type => type.PushUrgent)
                .Select(type => type.Key),
        ];
        _scopes = scopes;
        _options = options.Value;
        _notifications = notifications.Value;
        _locales = _notifications.TryLocales()
            ?? throw new InvalidOperationException(
                "Invalid notification locales."
            );
        _clock = clock;
        _logger = logger;
        Passes = new TenantDatabasePasses(
            router,
            new TenantDatabasePassesOptions
            {
                Parallelism = _options.Parallelism,
                MinimumInterval = _options.PollInterval,
                IdleInterval = _options.IdleInterval,
                DispatchOnly = true,
                // A publication can have a push to fan out too.
                Hinted = index => PushFanOuts?.Hint(index),
            },
            PassAsync,
            logger,
            clock
        );
        if (_registry.Types.Any(type => type.Allows(InboxChannel.Push)))
        {
            PushFanOuts = PushLoop(FanOutPushesAsync);
            PushPasses = PushLoop(SendPushesAsync);
            if (_urgentTypes.Length > 0)
            {
                PushUrgents = PushLoop(SendUrgentPushesAsync);
            }
            if (_options.PushRemovalWindow > TimeSpan.Zero)
            {
                PushRemovals = PushLoop(SendRemovalsAsync);
            }
        }
    }

    /// <summary>
    /// Fails start when a type allows mail and the mail ports are missing, or
    /// when a type that is not mandatory allows mail and no unsubscribe origin
    /// is set, or when a type allows push and its ports or its table are
    /// missing.
    /// </summary>
    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        if (_registry.Types.Any(type => type.Allows(InboxChannel.Mail)))
        {
            await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
            if (
                scope.ServiceProvider.GetService<IMailOutbox>() is null
                || scope.ServiceProvider.GetService<IInboxAccess>() is null
                || scope.ServiceProvider.GetService<IInboxRecipientDirectory>()
                    is null
            )
            {
                throw new InvalidOperationException(
                    "A notification type allows mail: the dispatcher needs IMailOutbox, IInboxAccess and IInboxRecipientDirectory."
                );
            }
        }
        if (
            _options.UnsubscribeBase() is null
            && _registry.Types.Any(type =>
                !type.Mandatory && type.Allows(InboxChannel.Mail)
            )
        )
        {
            throw new InvalidOperationException(
                "A notification type that is not mandatory allows mail: the dispatcher needs PublicUnsubscribeOrigin or PublicOrigin for the unsubscribe URL."
            );
        }
        if (PushPasses is not null)
        {
            await CheckPushAsync(cancellationToken);
        }
        await base.StartAsync(cancellationToken);
    }

    // Found work only when something was delivered or written: the passes
    // rerun such a database at once.
    internal async ValueTask<bool> PassAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        bool found = await SendRealtimeAsync(database, cancellationToken) > 0;
        found |= await FanOutAsync(database, cancellationToken);
        found |= await SendDigestsAsync(database, cancellationToken) > 0;
        if (TakeMaintenance(database.Index))
        {
            try
            {
                await MaintainAsync(database, cancellationToken);
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                _logger.LogError(
                    "Notification retention of database {Index} failed with {ErrorType}.",
                    database.Index,
                    error.GetType().Name
                );
            }
        }
        return found;
    }

    // Claims up to BatchSize Pending realtime rows, each with its own
    // statement from Pending to Done (or Dropped when older than the
    // backlog; that of a withdrawal goes to Leased while removals are on, and
    // their loop ends it), then sends the claimed ones. A send that fails is
    // counted; the row stays Done, so a notice is sent at most once. Returns the
    // rows moved out of Pending (Done or Dropped), sent or not, so a stale
    // backlog drains without backing off.
    internal async Task<int> SendRealtimeAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        long oldest = now - _options.RealtimeBacklog.Ticks;
        var claimed = new List<InboxNotice>();
        int moved = 0;
        await using (
            DbContext context = await _router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            )
        )
        {
            bool removals =
                PushRemovals is not null && NotificationModel.MapsPush(context);
            DbSet<NotificationDeliveryRecord> deliveries =
                context.Set<NotificationDeliveryRecord>();
            var rows = await deliveries
                .AsNoTracking()
                .Where(row =>
                    row.Channel == NotificationDeliveryChannel.Realtime
                    && row.State == NotificationDeliveryState.Pending
                    && row.DueUtcTicks <= now
                )
                // Joined before the limit, so a row whose notification is
                // gone never holds a place in the batch.
                .Join(
                    context.Set<NotificationRecord>().AsNoTracking(),
                    delivery => delivery.NotificationId,
                    notification => notification.Id,
                    (delivery, notification) =>
                        new
                        {
                            delivery.Id,
                            delivery.DueUtcTicks,
                            notification.Scope,
                            notification.AudienceKind,
                            notification.AudienceKey,
                            // Only the notice of a withdrawal is due after
                            // the creation.
                            Withdrawal = delivery.DueUtcTicks
                                > notification.CreatedUtcTicks
                                && notification.ExpiresUtcTicks
                                    <= notification.CreatedUtcTicks,
                        }
                )
                .OrderBy(row => row.DueUtcTicks)
                .ThenBy(row => row.Id)
                .Take(_options.BatchSize)
                .ToArrayAsync(cancellationToken);
            foreach (var row in rows)
            {
                bool drop = row.DueUtcTicks < oldest;
                // The row of a withdrawal goes on to the removals, which ask for
                // those of its pushes and end it. So they hold no notice, and a
                // notice that is too old takes none of them along.
                bool asks = row.Withdrawal && removals;
                NotificationDeliveryState state =
                    asks ? NotificationDeliveryState.Leased
                    : drop ? NotificationDeliveryState.Dropped
                    : NotificationDeliveryState.Done;
                // DueUtcTicks becomes the finish instant the retention reads;
                // until then it is the age of the withdrawal.
                long due = asks ? row.DueUtcTicks : now;
                long? leased = asks ? now : null;
                int changed = await deliveries
                    .Where(item =>
                        item.Id == row.Id
                        && item.State == NotificationDeliveryState.Pending
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(item => item.State, state)
                                .SetProperty(item => item.DueUtcTicks, due)
                                .SetProperty(
                                    item => item.LeaseExpiresUtcTicks,
                                    leased
                                ),
                        cancellationToken
                    );
                if (changed == 0)
                {
                    continue;
                }
                moved++;
                if (row.Withdrawal)
                {
                    NotificationTelemetry.Withdrawn.Add(1);
                }
                if (asks)
                {
                    PushRemovals!.Hint(database.Index);
                }
                if (drop)
                {
                    NotificationTelemetry.RealtimeDropped.Add(1);
                    continue;
                }
                claimed.Add(
                    new(
                        row.Scope,
                        row.AudienceKind,
                        row.AudienceKey,
                        RandomValue()
                    )
                );
            }
        }
        if (claimed.Count == 0)
        {
            return moved;
        }
        await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
        IInboxRealtimeChannel? channel =
            scope.ServiceProvider.GetService<IInboxRealtimeChannel>();
        if (channel is null)
        {
            NotificationTelemetry.RealtimeUnsent.Add(claimed.Count);
            return moved;
        }
        using Activity? activity = NotificationActivities.Source.StartActivity(
            NotificationActivities.RealtimeDelivery
        );
        activity?.SetTag("tasselli.notifications.claimed", claimed.Count);
        int sent = 0;
        int failed = 0;
        foreach (InboxNotice notice in claimed)
        {
            if (failed > 0)
            {
                // After a timeout the rest of the batch is counted, not
                // sent, so a hanging channel cannot hold the pass (and a
                // fan-out lease) for the whole batch.
                NotificationTelemetry.RealtimeFailed.Add(
                    1,
                    new KeyValuePair<string, object?>("error", "Skipped")
                );
                continue;
            }
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken
            );
            timeout.CancelAfter(_options.PublishTimeout);
            try
            {
                // WaitAsync bounds a channel that ignores its token.
                await channel
                    .SendAsync(notice, timeout.Token)
                    .WaitAsync(_options.PublishTimeout, cancellationToken);
                NotificationTelemetry.RealtimeSent.Add(1);
                sent++;
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                NotificationTelemetry.RealtimeFailed.Add(
                    1,
                    new KeyValuePair<string, object?>(
                        "error",
                        error.GetType().Name
                    )
                );
                if (error is OperationCanceledException or TimeoutException)
                {
                    failed++;
                }
                _logger.LogWarning(
                    "A realtime notice of database {Index} failed with {ErrorType}.",
                    database.Index,
                    error.GetType().Name
                );
            }
        }
        activity?.SetTag("tasselli.notifications.sent", sent);
        return moved;
    }

    // Runs one page of the fan-out of the channel this database holds, or of one it
    // claims. A failure is logged and the lease left to expire, so the
    // fan-out is retried up to MaxAttempts and the database keeps passing.
    // A page of a mandatory notification goes before it, in the same pass:
    // a large group never holds back a security notice, and no number of
    // those stops the group. A page of an urgent push goes before both.
    internal async Task<bool> FanOutAsync(
        TenantDatabase database,
        CancellationToken cancellationToken,
        NotificationDeliveryChannel channel = NotificationDeliveryChannel.Mail
    )
    {
        bool found =
            channel == NotificationDeliveryChannel.Push
            && _urgentTypes.Length > 0
            && await FanOutStepAsync(
                database,
                channel,
                FanOutLane.Urgent,
                cancellationToken
            );
        found |= await FanOutStepAsync(
            database,
            channel,
            FanOutLane.Mandatory,
            cancellationToken
        );
        return await FanOutStepAsync(
                database,
                channel,
                FanOutLane.Any,
                cancellationToken
            ) || found;
    }

    // Retention of one database: expired notifications with everything that
    // hangs from them, finished realtime rows after a day, finished digests
    // after 30 days, expired unsubscribe targets and, once a day, read rows
    // covered by a read-all watermark.
    internal async Task MaintainAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        int batch = _options.PurgeBatchSize;
        await using DbContext context = await _router.OpenAsync(
            database,
            TenantDatabaseAccess.Application,
            cancellationToken
        );
        bool push = NotificationModel.MapsPush(context);
        IQueryable<NotificationRecord> notifications =
            context.Set<NotificationRecord>();
        IQueryable<NotificationRecord> ended = Ended(context, now);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            long[] edge = await ended
                .Where(row => row.ExpiresUtcTicks <= now)
                .OrderBy(row => row.ExpiresUtcTicks)
                .Skip(batch - 1)
                .Select(row => row.ExpiresUtcTicks)
                .Take(1)
                .ToArrayAsync(cancellationToken);
            if (
                edge.Length == 0
                && !await ended.AnyAsync(
                    row => row.ExpiresUtcTicks <= now,
                    cancellationToken
                )
            )
            {
                // Nothing expired: the child deletes would match nothing.
                break;
            }
            long until = edge.Length == 0 ? now : edge[0];
            IQueryable<NotificationRecord> expired = ended.Where(row =>
                row.ExpiresUtcTicks <= until
            );
            IQueryable<NotificationDeliveryRecord> deliveries = context
                .Set<NotificationDeliveryRecord>()
                .Where(row =>
                    expired.Any(item => item.Id == row.NotificationId)
                );
            await context
                .Set<NotificationRecipientRecord>()
                .Where(row => deliveries.Any(item => item.Id == row.DeliveryId))
                .ExecuteDeleteAsync(cancellationToken);
            if (push)
            {
                await context
                    .Set<NotificationPushRecord>()
                    .Where(row =>
                        deliveries.Any(item => item.Id == row.DeliveryId)
                    )
                    .ExecuteDeleteAsync(cancellationToken);
            }
            await deliveries.ExecuteDeleteAsync(cancellationToken);
            await context
                .Set<NotificationTextRecord>()
                .Where(row =>
                    expired.Any(item => item.Id == row.NotificationId)
                )
                .ExecuteDeleteAsync(cancellationToken);
            await context
                .Set<NotificationMentionRecord>()
                .Where(row =>
                    expired.Any(item => item.Id == row.NotificationId)
                )
                .ExecuteDeleteAsync(cancellationToken);
            await context
                .Set<NotificationReadRecord>()
                .Where(row =>
                    expired.Any(item => item.Id == row.NotificationId)
                )
                .ExecuteDeleteAsync(cancellationToken);
            int deleted = await expired.ExecuteDeleteAsync(cancellationToken);
            if (deleted > 0)
            {
                NotificationTelemetry.Purged.Add(
                    deleted,
                    new KeyValuePair<string, object?>("table", "notifications")
                );
            }
            if (edge.Length == 0 || deleted == 0)
            {
                break;
            }
        }
        await MailStoreParts.DeleteBeforeAsync(
            context
                .Set<NotificationDeliveryRecord>()
                .Where(row =>
                    row.Channel == NotificationDeliveryChannel.Realtime
                    && (
                        row.State == NotificationDeliveryState.Done
                        || row.State == NotificationDeliveryState.Dropped
                    )
                ),
            row => row.DueUtcTicks,
            now - RealtimeRetention.Ticks,
            batch,
            cancellationToken
        );
        await MailStoreParts.DeleteBeforeAsync(
            context
                .Set<NotificationDigestRecord>()
                .Where(row =>
                    row.State == NotificationDigestState.Done
                    || row.State == NotificationDigestState.Skipped
                    || row.State == NotificationDigestState.Failed
                ),
            row => row.DueUtcTicks,
            now - DigestRetention.Ticks,
            batch,
            cancellationToken
        );
        await MailStoreParts.DeleteBeforeAsync(
            context.Set<NotificationUnsubscribeTargetRecord>(),
            row => row.ExpiresUtcTicks,
            now + 1,
            batch,
            cancellationToken
        );
        if (push)
        {
            // Sent ones still name the subject, so they go as soon as they
            // cannot be taken off the device any more.
            await MailStoreParts.DeleteBeforeAsync(
                context
                    .Set<NotificationPushRecord>()
                    .Where(row =>
                        row.State == NotificationPushState.Sent
                        && row.SubjectUserId != null
                    ),
                row => row.ExpiresUtcTicks,
                now + 1,
                batch,
                cancellationToken
            );
            // The fan-out of a delivery ends with the same instant, so none
            // writes the push of a deleted row again.
            await MailStoreParts.DeleteBeforeAsync(
                context.Set<NotificationPushRecord>(),
                row => row.ExpiresUtcTicks,
                now - PushRetention.Ticks,
                batch,
                cancellationToken
            );
        }
        if (!ReadPurgeDue(database.Index, now))
        {
            return;
        }
        IQueryable<NotificationReadMarkRecord> marks =
            context.Set<NotificationReadMarkRecord>();
        await MailStoreParts.DeleteBeforeAsync(
            context
                .Set<NotificationReadRecord>()
                // No watermark says what the subject removed.
                .Where(read =>
                    read.ReadUtcTicks != NotificationReadRecord.Removed
                )
                .Where(read =>
                    notifications.Any(row =>
                        row.Id == read.NotificationId
                        && marks.Any(mark =>
                            mark.SubjectKey == read.SubjectKey
                            && mark.Scope == row.Scope
                            && (
                                row.CreatedUtcTicks < mark.ReadBeforeUtcTicks
                                || row.CreatedUtcTicks
                                    == mark.ReadBeforeUtcTicks
                                    && row.Id <= mark.ReadBeforeId
                            )
                        )
                    )
                ),
            row => row.ReadUtcTicks,
            long.MaxValue,
            batch,
            cancellationToken
        );
        lock (_gate)
        {
            _readPurgeDue[database.Index] = now + TimeSpan.FromDays(1).Ticks;
        }
    }

    // Steps 2.1 and 2.2 of the fan-out for one page: the subjects the
    // product lets see the audience now, their directory entries, their
    // stored preferences and digest settings, and the mode of each. Ports
    // are called before any transaction opens.
    internal async Task<IReadOnlyList<RecipientPlan>> PlanAsync(
        IServiceProvider services,
        DbContext context,
        NotificationRecord notification,
        NotificationType type,
        AuthenticationSubject? audienceSubject,
        IReadOnlyList<AuthenticationSubject> subjects,
        string? snapshotAddress,
        CancellationToken cancellationToken
    )
    {
        if (subjects.Count == 0)
        {
            return [];
        }
        IInboxRecipientDirectory directory =
            services.GetRequiredService<IInboxRecipientDirectory>();
        AuthenticationSubject[] allowed = await VisibleAsync(
            services,
            notification,
            audienceSubject,
            subjects,
            cancellationToken
        );
        if (allowed.Length == 0)
        {
            return [];
        }
        Dictionary<AuthenticationSubject, InboxRecipient> found = [];
        foreach (
            InboxRecipient recipient in await directory.ResolveAsync(
                notification.Scope,
                allowed,
                cancellationToken
            )
        )
        {
            found.TryAdd(recipient.Subject, recipient);
        }
        string[] keys = [.. allowed.Select(NotificationSubjects.Key)];
        string scope = notification.Scope;
        Dictionary<string, InboxSetting> stored = await StoredSettingsAsync(
            context,
            notification,
            type,
            InboxChannel.Mail,
            keys,
            cancellationToken
        );
        string[] digestKeys =
        [
            .. keys.Where(key =>
                !type.Mandatory
                && (
                    stored.TryGetValue(key, out InboxSetting chosen)
                        ? chosen
                        : type.Default(InboxChannel.Mail)
                )
                    is InboxSetting.Daily
                        or InboxSetting.Weekly
            ),
        ];
        Dictionary<string, InboxDigestSettings> digests =
            digestKeys.Length == 0
                ? []
                : NotificationScopes
                    .AllOwn(
                        await context
                            .Set<NotificationDigestSettingRecord>()
                            .AsNoTracking()
                            .Where(row => row.Scope == scope)
                            .Where(
                                EfNotificationInbox.In<
                                    NotificationDigestSettingRecord,
                                    string
                                >(row => row.SubjectKey, digestKeys)
                            )
                            .ToArrayAsync(cancellationToken),
                        row => row.Scope,
                        scope
                    )
                    .ToDictionary(
                        row => row.SubjectKey,
                        row => new InboxDigestSettings(
                            row.Enabled,
                            row.Hour,
                            row.Weekday
                        )
                    );
        DateTimeOffset now = _clock.GetUtcNow();
        var plans = new List<RecipientPlan>();
        for (int index = 0; index < allowed.Length; index++)
        {
            string key = keys[index];
            found.TryGetValue(allowed[index], out InboxRecipient? recipient);
            // A Tasselli notice goes only to the address it was published
            // with; without one it is skipped, never sent to a newer address.
            string? address = NotificationKeys.IsReservedType(notification.Type)
                ? snapshotAddress
                : recipient?.Address;
            if (type.Mandatory)
            {
                plans.Add(
                    new(allowed[index], key, recipient, address, null, null)
                );
                continue;
            }
            InboxSetting setting = stored.TryGetValue(
                key,
                out InboxSetting chosen
            )
                ? chosen
                : type.Default(InboxChannel.Mail);
            switch (setting)
            {
                case InboxSetting.Immediate:
                    plans.Add(
                        new(allowed[index], key, recipient, address, null, null)
                    );
                    break;
                case InboxSetting.Daily or InboxSetting.Weekly:
                    InboxDigestSettings digest = digests.TryGetValue(
                        key,
                        out InboxDigestSettings? kept
                    )
                        ? kept
                        : InboxDigestSettings.Default;
                    if (digest.Enabled)
                    {
                        var rule = new DigestRule(
                            Zone(recipient?.TimeZone),
                            setting,
                            digest
                        );
                        plans.Add(
                            new(
                                allowed[index],
                                key,
                                recipient,
                                address,
                                rule.Next(now),
                                rule
                            )
                        );
                    }
                    break;
                default:
                    break;
            }
        }
        return plans;
    }

    // The next digest instant after now in the recipient's zone: the next
    // occurrence of the hour (Daily) or of the hour on the ISO weekday
    // (Weekly). A local time in a DST gap moves to the next valid minute; an
    // ambiguous one takes its first occurrence.
    internal static DigestSlot DigestPeriod(
        TimeZoneInfo zone,
        InboxSetting setting,
        InboxDigestSettings settings,
        DateTimeOffset now
    )
    {
        DateTime local = TimeZoneInfo.ConvertTime(now, zone).DateTime;
        DateTime day = local.Date;
        if (setting == InboxSetting.Weekly)
        {
            int today = ((int)day.DayOfWeek + 6) % 7 + 1;
            day = day.AddDays((settings.Weekday - today + 7) % 7);
        }
        int step = setting == InboxSetting.Weekly ? 7 : 1;
        while (true)
        {
            DateTimeOffset due = ToInstant(day.AddHours(settings.Hour), zone);
            if (due > now)
            {
                return new(
                    due,
                    setting == InboxSetting.Weekly
                        ? "w:"
                            + ISOWeek
                                .GetYear(day)
                                .ToString("D4", CultureInfo.InvariantCulture)
                            + "-W"
                            + ISOWeek
                                .GetWeekOfYear(day)
                                .ToString("D2", CultureInfo.InvariantCulture)
                        : "d:"
                            + day.ToString(
                                "yyyy-MM-dd",
                                CultureInfo.InvariantCulture
                            )
                );
            }
            day = day.AddDays(step);
        }
    }

    // An IANA (or system) zone id; UTC when unknown or invalid.
    internal static TimeZoneInfo Zone(string? id) =>
        id is { Length: > 0 and <= 64 }
        && TimeZoneInfo.TryFindSystemTimeZoneById(id, out TimeZoneInfo? zone)
            ? zone
            : TimeZoneInfo.Utc;

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        PushPasses is null
            ? Passes.RunAsync(stoppingToken)
            : Task.WhenAll(
                Passes.RunAsync(stoppingToken),
                PushFanOuts!.RunAsync(stoppingToken),
                PushPasses.RunAsync(stoppingToken),
                PushUrgents?.RunAsync(stoppingToken) ?? Task.CompletedTask,
                PushRemovals?.RunAsync(stoppingToken) ?? Task.CompletedTask
            );

    // The subjects of a page that the product lets see the audience now.
    private static async Task<AuthenticationSubject[]> VisibleAsync(
        IServiceProvider services,
        NotificationRecord notification,
        AuthenticationSubject? audienceSubject,
        IReadOnlyList<AuthenticationSubject> subjects,
        CancellationToken cancellationToken
    )
    {
        InboxAudience audience = audienceSubject is not null
            ? InboxAudience.ForSubject(audienceSubject)
            : InboxAudience.ForGroup(notification.AudienceKey);
        IReadOnlySet<AuthenticationSubject> visible = await services
            .GetRequiredService<IInboxAccess>()
            .VisibleToAsync(
                notification.Scope,
                audience,
                new DateTimeOffset(notification.CreatedUtcTicks, TimeSpan.Zero),
                subjects,
                cancellationToken
            );
        return [.. subjects.Where(visible.Contains).Distinct()];
    }

    // The stored settings of these subjects for the type on one channel. A
    // mandatory type ignores them.
    private static async Task<
        Dictionary<string, InboxSetting>
    > StoredSettingsAsync(
        DbContext context,
        NotificationRecord notification,
        NotificationType type,
        InboxChannel channel,
        string[] keys,
        CancellationToken cancellationToken
    )
    {
        if (type.Mandatory)
        {
            return [];
        }
        string scope = notification.Scope;
        string typeKey = notification.Type;
        return NotificationScopes
            .AllOwn(
                await context
                    .Set<NotificationPreferenceRecord>()
                    .AsNoTracking()
                    .Where(row =>
                        row.Scope == scope
                        && row.Type == typeKey
                        && row.Channel == channel
                    )
                    .Where(
                        EfNotificationInbox.In<
                            NotificationPreferenceRecord,
                            string
                        >(row => row.SubjectKey, keys)
                    )
                    .Select(row => new
                    {
                        row.SubjectKey,
                        row.Setting,
                        row.Scope,
                    })
                    .ToArrayAsync(cancellationToken),
                row => row.Scope,
                scope
            )
            .ToDictionary(row => row.SubjectKey, row => row.Setting);
    }

    private static DateTimeOffset ToInstant(DateTime local, TimeZoneInfo zone)
    {
        var wall = DateTime.SpecifyKind(local, DateTimeKind.Unspecified);
        while (zone.IsInvalidTime(wall))
        {
            wall = wall.AddMinutes(1);
        }
        TimeSpan offset = zone.IsAmbiguousTime(wall)
            ? zone.GetAmbiguousTimeOffsets(wall).Max()
            : zone.GetUtcOffset(wall);
        return new DateTimeOffset(wall, offset).ToUniversalTime();
    }

    private static long RandomValue() =>
        BitConverter.ToInt64(RandomNumberGenerator.GetBytes(8));

    private static Expression<Func<NotificationDeliveryRecord, bool>> Claimable(
        NotificationDeliveryChannel channel,
        long now
    ) =>
        row =>
            row.Channel == channel
            && (
                row.State == NotificationDeliveryState.Pending
                    && row.DueUtcTicks <= now
                || row.State == NotificationDeliveryState.Leased
                    && row.LeaseExpiresUtcTicks <= now
            );

    private TenantDatabasePasses PushLoop(
        Func<TenantDatabase, CancellationToken, ValueTask<bool>> pass
    ) =>
        new(
            _router,
            new TenantDatabasePassesOptions
            {
                Parallelism = _options.Parallelism,
                MinimumInterval = _options.PollInterval,
                IdleInterval = _options.IdleInterval,
                DispatchOnly = true,
            },
            pass,
            _logger,
            _clock
        );

    private long Now() => _clock.GetUtcNow().UtcTicks;

    // The read rows a watermark covers have no index to find them, so the
    // purge walks the table; once a day per database is enough, since a
    // covered row only costs space and is hidden by the watermark. The day
    // starts when a purge succeeds, so the next maintenance retries a failure.
    private bool ReadPurgeDue(short index, long now)
    {
        lock (_gate)
        {
            return !_readPurgeDue.TryGetValue(index, out long due)
                || now >= due;
        }
    }

    private bool TakeMaintenance(short index)
    {
        long now = Now();
        lock (_gate)
        {
            if (_maintenanceDue.TryGetValue(index, out long due) && now < due)
            {
                return false;
            }
            _maintenanceDue[index] = now + _options.MaintenanceInterval.Ticks;
            return true;
        }
    }

    private async Task<bool> FanOutStepAsync(
        TenantDatabase database,
        NotificationDeliveryChannel channel,
        FanOutLane lane,
        CancellationToken cancellationToken
    )
    {
        bool push = channel == NotificationDeliveryChannel.Push;
        Lease? lease;
        lock (_gate)
        {
            _held.Remove((database.Index, channel, lane), out lease);
        }
        // Started once a lease is held, so an idle pass leaves no span.
        Activity? activity = null;
        try
        {
            await using DbContext context = await _router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            );
            lease ??= await ClaimAsync(
                context,
                channel,
                lane,
                cancellationToken
            );
            if (lease is null)
            {
                return false;
            }
            activity = NotificationActivities.Source.StartActivity(
                push
                    ? NotificationActivities.PushFanOut
                    : NotificationActivities.MailFanOut
            );
            await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
            (bool found, bool keep) = await PageAsync(
                scope.ServiceProvider,
                context,
                database.Index,
                lease,
                cancellationToken
            );
            if (keep)
            {
                lock (_gate)
                {
                    _held[(database.Index, channel, lane)] = lease;
                }
            }
            activity?.SetTag("tasselli.notifications.found", found);
            return found;
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            NotificationActivities.Fail(activity, error);
            (
                push
                    ? NotificationTelemetry.PushErrors
                    : NotificationTelemetry.FanOutErrors
            ).Add(
                1,
                new KeyValuePair<string, object?>("error", error.GetType().Name)
            );
            _logger.LogError(
                "A notification {Channel} fan-out of database {Index} failed with {ErrorType}; it is retried after its lease.",
                Name(channel),
                database.Index,
                error.GetType().Name
            );
            return false;
        }
        finally
        {
            activity?.Dispose();
        }
    }

    private async Task<Lease?> ClaimAsync(
        DbContext context,
        NotificationDeliveryChannel channel,
        FanOutLane lane,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        DbSet<NotificationDeliveryRecord> set =
            context.Set<NotificationDeliveryRecord>();
        IQueryable<NotificationDeliveryRecord> due = set.AsNoTracking()
            .Where(Claimable(channel, now));
        if (lane == FanOutLane.Urgent)
        {
            IQueryable<NotificationRecord> urgent = context
                .Set<NotificationRecord>()
                .Where(
                    EfNotificationInbox.In<NotificationRecord, string>(
                        item => item.Type,
                        _urgentTypes
                    )
                );
            due = due.Where(row =>
                urgent.Any(item => item.Id == row.NotificationId)
            );
        }
        if (lane == FanOutLane.Mandatory)
        {
            due = due.Where(row =>
                context
                    .Set<NotificationRecord>()
                    .Any(item =>
                        item.Id == row.NotificationId && item.Mandatory
                    )
            );
        }
        Guid[] candidates = await due.OrderBy(row => row.DueUtcTicks)
            .ThenBy(row => row.Id)
            .Select(row => row.Id)
            .Take(8)
            .ToArrayAsync(cancellationToken);
        foreach (Guid id in candidates)
        {
            var token = Guid.NewGuid();
            long until = now + _options.Lease.Ticks;
            int claimed = await set.Where(row => row.Id == id)
                .Where(Claimable(channel, now))
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                row => row.State,
                                NotificationDeliveryState.Leased
                            )
                            .SetProperty(row => row.LeaseToken, token)
                            .SetProperty(row => row.LeaseExpiresUtcTicks, until)
                            .SetProperty(
                                row => row.Attempts,
                                row => row.Attempts + 1
                            ),
                    cancellationToken
                );
            if (claimed == 1)
            {
                return new(id, token, channel);
            }
        }
        return null;
    }

    // One page: expand, plan, write the recipient rows (transaction B),
    // enqueue the Immediate ones in batches, then advance the cursor. The
    // cursor moves only after the page's mails are enqueued, so a retry
    // expands the same page again, finds its recipient rows and reuses their
    // ids, the mail deduplication keys. Returns whether work was done and
    // whether the lease is kept for the next page.
    private async Task<(bool Found, bool Keep)> PageAsync(
        IServiceProvider services,
        DbContext context,
        short index,
        Lease lease,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        // One joined read; the notification is null when it was deleted.
        var read = await (
            from candidate in context
                .Set<NotificationDeliveryRecord>()
                .AsNoTracking()
            where
                candidate.Id == lease.Id
                && candidate.LeaseToken == lease.Token
                && candidate.State == NotificationDeliveryState.Leased
            join source in context.Set<NotificationRecord>().AsNoTracking()
                on candidate.NotificationId equals source.Id
                into sources
            from source in sources.DefaultIfEmpty()
            select new { Delivery = candidate, Notification = source }
        ).FirstOrDefaultAsync(cancellationToken);
        NotificationDeliveryRecord? delivery = read?.Delivery;
        NotificationRecord? notification = read?.Notification;
        bool push = lease.Channel == NotificationDeliveryChannel.Push;
        if (delivery is null)
        {
            LeaseLost(lease);
            return (false, false);
        }
        if (delivery.Attempts > MaxAttempts)
        {
            return (
                await FinishAsync(
                    context,
                    lease,
                    NotificationDeliveryState.Failed,
                    "Notifications.Attempts",
                    cancellationToken
                ),
                false
            );
        }
        if (
            !push
            && notification is not null
            && NotificationWithdrawal.IsWithdrawn(notification)
        )
        {
            return (
                await EndWithdrawnMailAsync(
                    services,
                    context,
                    lease,
                    notification.Id,
                    cancellationToken
                ),
                false
            );
        }
        NotificationType? type = notification is null
            ? null
            : _registry.Find(notification.Type);
        if (push && type?.Allows(InboxChannel.Push) == false)
        {
            // Published before the host took the push from the type.
            type = null;
        }
        if (
            notification is null
            || notification.ExpiresUtcTicks <= now
            || type is null
        )
        {
            return (
                await FinishAsync(
                    context,
                    lease,
                    NotificationDeliveryState.Dropped,
                    type is null && notification is not null
                        ? "Notifications.UnknownType"
                        : null,
                    cancellationToken
                ),
                false
            );
        }
        if (push && PushDeadline(notification) <= now)
        {
            bool dropped = await FinishAsync(
                context,
                lease,
                NotificationDeliveryState.Dropped,
                null,
                cancellationToken
            );
            if (dropped)
            {
                NotificationTelemetry.PushDropped.Add(
                    1,
                    Tag("stage", "fan_out")
                );
            }
            return (dropped, false);
        }
        var cursor = FanOutCursor.Parse(delivery.Cursor);
        if (cursor.Exhausted)
        {
            return (
                await CompleteAsync(context, lease, cancellationToken),
                false
            );
        }
        // The ports of a page of pushes share one PushTimeout.
        using var ports = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        if (push)
        {
            ports.CancelAfter(_options.PushTimeout);
        }
        IReadOnlyList<AuthenticationSubject> subjects;
        string next;
        if (cursor.Subject is { } single)
        {
            subjects = [single];
            next = FanOutCursor.Done;
        }
        else if (notification.AudienceKind == InboxAudienceKind.Group)
        {
            Task<InboxGroupPage> expansion = services
                .GetRequiredService<IInboxAccess>()
                .ExpandAsync(
                    notification.Scope,
                    notification.AudienceKey,
                    cursor.Group,
                    PageSize,
                    ports.Token
                )
                .AsTask();
            InboxGroupPage page = await (
                push ? expansion.WaitAsync(ports.Token) : expansion
            );
            // A page carries at least one member, so a group within
            // MaxGroupRecipients ends within as many pages; more means a
            // cursor that never ends.
            if (
                ++lease.Pages > _notifications.MaxGroupRecipients + 1
                || page.Subjects.IsDefault
                || page.Subjects.Length > PageSize
                || FanOutCursor.ForGroup(page.NextCursor) is not { } advanced
            )
            {
                return (
                    await FinishAsync(
                        context,
                        lease,
                        NotificationDeliveryState.Failed,
                        "Notifications.Expansion",
                        cancellationToken
                    ),
                    false
                );
            }
            subjects = [.. page.Subjects.Where(NotificationSubjects.IsSubject)];
            next = advanced;
        }
        else
        {
            // A subject delivery without its subject (written before the
            // writer stored it) cannot be resolved.
            return (
                await FinishAsync(
                    context,
                    lease,
                    NotificationDeliveryState.Failed,
                    "Notifications.Expansion",
                    cancellationToken
                ),
                false
            );
        }
        if (notification.ActorKey is { } actor)
        {
            subjects =
            [
                .. subjects.Where(subject =>
                    NotificationSubjects.Key(subject) != actor
                ),
            ];
        }
        // Rows an earlier attempt wrote for this same page do not count, or
        // a retry would cut the page and skip its recipients.
        IQueryable<NotificationRecipientRecord> prior = context
            .Set<NotificationRecipientRecord>()
            .Where(row => row.DeliveryId == lease.Id);
        // A single-subject delivery only ever has its own rows, and an empty
        // page needs no room.
        int reached = 0;
        if (cursor.Subject is null && subjects.Count > 0)
        {
            Expression<Func<NotificationRecipientRecord, bool>> inPage =
                EfNotificationInbox.In<NotificationRecipientRecord, string>(
                    row => row.SubjectKey,
                    [.. subjects.Select(NotificationSubjects.Key)]
                );
            reached = push
                ? await ReachedByPushAsync(
                    context,
                    lease,
                    subjects,
                    cancellationToken
                )
                : await prior
                    .Where(
                        Expression.Lambda<
                            Func<NotificationRecipientRecord, bool>
                        >(Expression.Not(inPage.Body), inPage.Parameters)
                    )
                    .CountAsync(cancellationToken);
        }
        int room = Math.Max(0, _notifications.MaxGroupRecipients - reached);
        if (subjects.Count > room)
        {
            // MaxGroupRecipients ends the expansion.
            subjects = [.. subjects.Take(room)];
            next = FanOutCursor.Done;
            (
                push
                    ? NotificationTelemetry.PushRecipientCaps
                    : NotificationTelemetry.RecipientCaps
            ).Add(1);
        }
        if (push)
        {
            return await PushPageAsync(
                services,
                context,
                index,
                lease,
                notification,
                type,
                cursor.Subject,
                subjects,
                next,
                ports.Token,
                cancellationToken
            );
        }
        IReadOnlyList<RecipientPlan> plans = await PlanAsync(
            services,
            context,
            notification,
            type,
            cursor.Subject,
            subjects,
            delivery.SnapshotAddress,
            cancellationToken
        );
        // Transaction A: the digest rows the page attaches to.
        Dictionary<string, Guid> digests = await PrepareDigestsAsync(
            context,
            lease,
            notification.Scope,
            plans,
            cancellationToken
        );
        Dictionary<string, NotificationRecipientRecord>? rows =
            await WriteRecipientsAsync(
                context,
                lease,
                plans,
                digests,
                cancellationToken
            );
        if (rows is not null)
        {
            rows = await RollOverAsync(
                context,
                lease,
                notification.Scope,
                plans,
                rows,
                cancellationToken
            );
        }
        if (rows is null)
        {
            NotificationTelemetry.LeasesLost.Add(1);
            return (false, false);
        }
        int written = rows.Count;
        (int enqueued, bool held, bool withdrawn) = await EnqueueAsync(
            services,
            context,
            index,
            lease,
            notification,
            type,
            plans,
            rows,
            cancellationToken
        );
        if (held && withdrawn)
        {
            return (
                await EndWithdrawnMailAsync(
                    services,
                    context,
                    lease,
                    notification.Id,
                    cancellationToken
                ),
                false
            );
        }
        if (!held || !await RenewAsync(context, lease, next, cancellationToken))
        {
            NotificationTelemetry.LeasesLost.Add(1);
            return (enqueued > 0, false);
        }
        if (next == FanOutCursor.Done)
        {
            await CompleteAsync(context, lease, cancellationToken);
            return (true, false);
        }
        return (written > 0 || enqueued > 0 || next != delivery.Cursor, true);
    }

    // Transaction B: the guarded renewal first, so on PostgreSQL and SQL
    // Server its row lock holds off a concurrent claim until the commit;
    // then the digest attaches in ascending subject key order, so two
    // fan-outs lock digest rows in the same order; then the recipient rows
    // the page does not have yet. A digest subject whose row was claimed or
    // finished since transaction A gets a row without a digest, which
    // RollOverAsync attaches to a later period. Returns the page's rows by
    // subject key, or null when the lease was lost.
    private async Task<Dictionary<
        string,
        NotificationRecipientRecord
    >?> WriteRecipientsAsync(
        DbContext context,
        Lease lease,
        IReadOnlyList<RecipientPlan> plans,
        Dictionary<string, Guid> digests,
        CancellationToken cancellationToken
    )
    {
        // Through the execution strategy, so a host with retry on failure
        // can open the transaction; every try starts from a clean tracker.
        return await context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                context.ChangeTracker.Clear();
                // A failed save ends the attempt; nothing resumes it.
                bool automatic = context.Database.AutoSavepointsEnabled;
                context.Database.AutoSavepointsEnabled = false;
                try
                {
                    return await WriteRecipientsOnceAsync(
                        context,
                        lease,
                        plans,
                        digests,
                        cancellationToken
                    );
                }
                finally
                {
                    context.Database.AutoSavepointsEnabled = automatic;
                }
            });
    }

    private async Task<Dictionary<
        string,
        NotificationRecipientRecord
    >?> WriteRecipientsOnceAsync(
        DbContext context,
        Lease lease,
        IReadOnlyList<RecipientPlan> plans,
        Dictionary<string, Guid> digests,
        CancellationToken cancellationToken
    )
    {
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync(cancellationToken);
        if (!await RenewAsync(context, lease, null, cancellationToken))
        {
            await transaction.RollbackAsync(cancellationToken);
            return null;
        }
        var rows = new Dictionary<string, NotificationRecipientRecord>(
            StringComparer.Ordinal
        );
        if (plans.Count > 0)
        {
            foreach (
                NotificationRecipientRecord row in await context
                    .Set<NotificationRecipientRecord>()
                    .AsNoTracking()
                    .Where(row => row.DeliveryId == lease.Id)
                    .Where(
                        EfNotificationInbox.In<
                            NotificationRecipientRecord,
                            string
                        >(
                            row => row.SubjectKey,
                            [.. plans.Select(plan => plan.Key)]
                        )
                    )
                    .ToArrayAsync(cancellationToken)
            )
            {
                rows[row.SubjectKey] = row;
            }
            DateTimeOffset now = _clock.GetUtcNow();
            foreach (
                RecipientPlan plan in plans.OrderBy(
                    plan => plan.Key,
                    StringComparer.Ordinal
                )
            )
            {
                rows.TryGetValue(
                    plan.Key,
                    out NotificationRecipientRecord? existing
                );
                if (existing is not null && !Unattached(existing))
                {
                    continue;
                }
                Guid? attached =
                    plan.Digest is not null
                    && digests.TryGetValue(plan.Key, out Guid digestId)
                    && await AttachAsync(context, digestId, cancellationToken)
                        ? digestId
                        : null;
                if (existing is not null)
                {
                    // Written by an attempt that stopped before its
                    // roll-over finished.
                    if (attached is not null)
                    {
                        await SetDigestAsync(
                            context,
                            existing,
                            attached.Value,
                            cancellationToken
                        );
                    }
                    continue;
                }
                var row = new NotificationRecipientRecord
                {
                    Id = Guid.CreateVersion7(now),
                    DeliveryId = lease.Id,
                    SubjectKey = plan.Key,
                    Mode = plan.Digest is null
                        ? NotificationRecipientMode.Immediate
                        : NotificationRecipientMode.Digest,
                    State = NotificationRecipientState.Pending,
                    DigestId = attached,
                };
                context.Set<NotificationRecipientRecord>().Add(row);
                rows[plan.Key] = row;
            }
            await context.SaveChangesAsync(cancellationToken);
        }
        await transaction.CommitAsync(cancellationToken);
        context.ChangeTracker.Clear();
        return rows;
    }

    // Step 3: the page's Pending Immediate recipients in batches, each batch
    // after a guarded renewal and, for a type that is not mandatory, after
    // its unsubscribe targets are written. A mail the outbox already holds
    // (same deduplication key) counts as sent. It stops when the notification
    // is withdrawn meanwhile.
    private async Task<(int Enqueued, bool Held, bool Withdrawn)> EnqueueAsync(
        IServiceProvider services,
        DbContext context,
        short index,
        Lease lease,
        NotificationRecord notification,
        NotificationType type,
        IReadOnlyList<RecipientPlan> plans,
        Dictionary<string, NotificationRecipientRecord> rows,
        CancellationToken cancellationToken
    )
    {
        RecipientPlan[] pending =
        [
            // The stored mode decides: a row written Immediate by an earlier
            // attempt is mailed even if the setting changed since.
            .. plans.Where(plan =>
                rows[plan.Key].State == NotificationRecipientState.Pending
                && rows[plan.Key].Mode == NotificationRecipientMode.Immediate
            ),
        ];
        if (pending.Length == 0)
        {
            return (0, true, false);
        }
        IMailOutbox outbox = services.GetRequiredService<IMailOutbox>();
        Guid notificationId = notification.Id;
        Dictionary<string, NotificationTextRecord> texts = (
            await context
                .Set<NotificationTextRecord>()
                .AsNoTracking()
                .Where(row => row.NotificationId == notificationId)
                .ToArrayAsync(cancellationToken)
        ).ToDictionary(row => row.Locale, StringComparer.Ordinal);
        // The mails keep the id of the publication, or none without its
        // column, and never the trace of this worker.
        var origin = new MailTraceOrigin(
            QueuedTraceId.IsMapped<NotificationRecord>(context)
                ? await context
                    .Set<NotificationRecord>()
                    .Where(row => row.Id == notificationId)
                    .Select(row =>
                        EF.Property<string?>(row, QueuedTraceId.Column)
                    )
                    .FirstOrDefaultAsync(cancellationToken)
                : null
        );
        int enqueued = 0;
        foreach (RecipientPlan[] batch in pending.Chunk(ImmediateBatch))
        {
            if (!await RenewAsync(context, lease, null, cancellationToken))
            {
                return (enqueued, false, false);
            }
            if (
                await WithdrawnAsync(context, notificationId, cancellationToken)
            )
            {
                return (enqueued, true, true);
            }
            Dictionary<string, Guid>? targets = type.Mandatory
                ? null
                : await EnsureTargetsAsync(
                    context,
                    notification.Scope,
                    NotificationUnsubscribeKind.Type,
                    notification.Type,
                    [
                        .. batch
                            .Where(plan => plan.Address is not null)
                            .Select(plan => plan.Key),
                    ],
                    cancellationToken
                );
            var ready =
                new List<(
                    NotificationRecipientRecord Row,
                    MailOutboxItem Item
                )>();
            var skipped = new List<Guid>();
            foreach (RecipientPlan plan in batch)
            {
                NotificationRecipientRecord row = rows[plan.Key];
                if (
                    plan.Address is null
                    || MailItem(notification, texts, plan, row.Id, origin)
                        is not { } item
                )
                {
                    skipped.Add(row.Id);
                    continue;
                }
                if (targets is not null)
                {
                    item = item with
                    {
                        ListUnsubscribe = ListUnsubscribe(
                            index,
                            targets[plan.Key]
                        ),
                    };
                }
                ready.Add((row, item));
            }
            // The EF outbox and writer take the chunk in one transaction. It
            // may live in another database than the notification rows, so
            // the marks below are separate statements, and the "tn:" key
            // covers a crash between the two.
            IReadOnlyList<MailEnqueueResult?>? results = null;
            if (
                outbox is IBatchMailOutbox { Batches: true } bulk
                && ready.Count > 0
            )
            {
                try
                {
                    results = await bulk.EnqueueManyAndSaveAsync(
                        [.. ready.Select(entry => entry.Item)],
                        cancellationToken
                    );
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !cancellationToken.IsCancellationRequested
                    )
                {
                    // A concurrent enqueue of a marker, or one item that
                    // cannot be written: each recipient settles its own key
                    // below, also when the failed commit did land.
                    _logger.LogWarning(
                        "A mail outbox batch failed with {ErrorType}; its recipients are enqueued one by one.",
                        error.GetType().Name
                    );
                }
            }
            for (int position = 0; position < ready.Count; position++)
            {
                (NotificationRecipientRecord row, MailOutboxItem item) = ready[
                    position
                ];
                MailEnqueueResult? result;
                if (results is not null)
                {
                    result = results[position];
                }
                else
                {
                    try
                    {
                        result = await outbox.EnqueueAndSaveAsync(
                            item,
                            cancellationToken
                        );
                    }
                    catch (ArgumentException)
                    {
                        result = null;
                    }
                }
                if (result is null)
                {
                    // An address or item the outbox refuses.
                    _logger.LogWarning(
                        "The mail outbox refused a notification mail; the recipient is skipped."
                    );
                    skipped.Add(row.Id);
                    continue;
                }
                await MarkAsync(
                    context,
                    row.Id,
                    NotificationRecipientState.Done,
                    result.ItemId == Guid.Empty ? null : result.ItemId,
                    cancellationToken
                );
                enqueued++;
                NotificationTelemetry.MailEnqueued.Add(1);
            }
            if (skipped.Count > 0)
            {
                await MarkSkippedAsync(context, skipped, cancellationToken);
                NotificationTelemetry.MailSkipped.Add(skipped.Count);
            }
        }
        return (
            enqueued,
            true,
            await WithdrawnAsync(context, notificationId, cancellationToken)
        );
    }

    private MailOutboxItem? MailItem(
        NotificationRecord notification,
        Dictionary<string, NotificationTextRecord> texts,
        RecipientPlan plan,
        Guid recipientId,
        MailTraceOrigin origin
    )
    {
        if (PickText(texts, plan.Recipient?.Locale) is not { } text)
        {
            return null;
        }
        JsonElement model = JsonSerializer.SerializeToElement(
            new Dictionary<string, string?>
            {
                ["Title"] = text.Title,
                ["Text"] = text.Text,
                ["Link"] = MailLink(notification.Link),
                ["Tone"] = ToneName(notification.Tone),
                ["ProductName"] = _options.ProductName,
            }
        );
        return new MailOutboxItem(
            NotificationMailTemplates.AppId,
            notification.Mandatory && _options.MandatoryTemplateKey is { } key
                ? key
                : NotificationMailTemplates.NotificationKey,
            plan.Address!,
            model
        )
        {
            Locale = text.Locale,
            DeduplicationKey = "tn:" + recipientId.ToString("N"),
            Origin = origin,
            Subject = plan.Subject,
        };
    }

    // The stored text in the first locale of the fallback chain, else any.
    private NotificationTextRecord? PickText(
        Dictionary<string, NotificationTextRecord> texts,
        string? locale
    )
    {
        foreach (string candidate in _locales.Chain(locale))
        {
            if (texts.TryGetValue(candidate, out NotificationTextRecord? text))
            {
                return text;
            }
        }
        return texts
            .Values.OrderBy(row => row.Locale, StringComparer.Ordinal)
            .FirstOrDefault();
    }

    // A relative link made absolute with PublicOrigin, or left out.
    private string? MailLink(string? link) =>
        link switch
        {
            null => null,
            ['/', ..] => _options.PublicOrigin is { } origin
                ? origin + link
                : null,
            _ => link,
        };

    private static string ToneName(InboxTone tone) =>
        tone switch
        {
            InboxTone.Success => "success",
            InboxTone.Warning => "warning",
            InboxTone.Error => "error",
            _ => "info",
        };

    private static Task<int> MarkAsync(
        DbContext context,
        Guid id,
        NotificationRecipientState state,
        Guid? mailItemId,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<NotificationRecipientRecord>()
            .Where(row =>
                row.Id == id && row.State == NotificationRecipientState.Pending
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.State, state)
                        .SetProperty(row => row.MailItemId, mailItemId),
                cancellationToken
            );

    // The recipients that need no mail, in one guarded statement.
    private static async Task MarkSkippedAsync(
        DbContext context,
        List<Guid> ids,
        CancellationToken cancellationToken
    )
    {
        foreach (Guid[] chunk in ids.Chunk(ImmediateBatch))
        {
            await context
                .Set<NotificationRecipientRecord>()
                .Where(row => row.State == NotificationRecipientState.Pending)
                .Where(
                    EfNotificationInbox.In<NotificationRecipientRecord, Guid>(
                        row => row.Id,
                        chunk
                    )
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                row => row.State,
                                NotificationRecipientState.Skipped
                            )
                            .SetProperty(row => row.MailItemId, (Guid?)null),
                    cancellationToken
                );
        }
    }

    // Extends the lease while the token still holds it; with a cursor, also
    // stores the next fan-out position.
    private async Task<bool> RenewAsync(
        DbContext context,
        Lease lease,
        string? cursor,
        CancellationToken cancellationToken
    )
    {
        long until = Now() + _options.Lease.Ticks;
        IQueryable<NotificationDeliveryRecord> held = context
            .Set<NotificationDeliveryRecord>()
            .Where(row =>
                row.Id == lease.Id
                && row.LeaseToken == lease.Token
                && row.State == NotificationDeliveryState.Leased
            );
        int renewed = cursor is null
            ? await held.ExecuteUpdateAsync(
                update =>
                    update.SetProperty(row => row.LeaseExpiresUtcTicks, until),
                cancellationToken
            )
            : await held.ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.LeaseExpiresUtcTicks, until)
                        .SetProperty(row => row.Cursor, cursor),
                cancellationToken
            );
        return renewed == 1;
    }

    // Step 4: Immediate recipients a retry could not reach again (the group
    // changed between attempts), and digest recipients it left without a
    // digest, are skipped, then the delivery is Done.
    private async Task<bool> CompleteAsync(
        DbContext context,
        Lease lease,
        CancellationToken cancellationToken
    )
    {
        if (lease.Channel == NotificationDeliveryChannel.Push)
        {
            return await FinishAsync(
                context,
                lease,
                NotificationDeliveryState.Done,
                null,
                cancellationToken
            );
        }
        await context
            .Set<NotificationRecipientRecord>()
            .Where(row =>
                row.DeliveryId == lease.Id
                && row.State == NotificationRecipientState.Pending
                && (
                    row.Mode == NotificationRecipientMode.Immediate
                    || row.DigestId == null
                )
            )
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(
                        row => row.State,
                        NotificationRecipientState.Skipped
                    ),
                cancellationToken
            );
        return await FinishAsync(
            context,
            lease,
            NotificationDeliveryState.Done,
            null,
            cancellationToken
        );
    }

    // Ends the delivery under its lease; the address snapshot of a security
    // notification and the cursor, which may name the subject, are cleared
    // in the same statement.
    private async Task<bool> FinishAsync(
        DbContext context,
        Lease lease,
        NotificationDeliveryState state,
        string? error,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        int finished = await context
            .Set<NotificationDeliveryRecord>()
            .Where(row =>
                row.Id == lease.Id
                && row.LeaseToken == lease.Token
                && row.State == NotificationDeliveryState.Leased
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.State, state)
                        .SetProperty(row => row.LeaseToken, (Guid?)null)
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            (long?)null
                        )
                        .SetProperty(row => row.SnapshotAddress, (string?)null)
                        .SetProperty(row => row.Cursor, (string?)null)
                        .SetProperty(row => row.LastError, error)
                        .SetProperty(row => row.DueUtcTicks, now),
                cancellationToken
            );
        if (finished == 1 && state == NotificationDeliveryState.Failed)
        {
            (
                lease.Channel == NotificationDeliveryChannel.Push
                    ? NotificationTelemetry.PushFailed
                    : NotificationTelemetry.FanOutFailed
            ).Add(1, new KeyValuePair<string, object?>("error", error));
            _logger.LogWarning(
                "A notification {Channel} fan-out failed with {ErrorCode}.",
                Name(lease.Channel),
                error
            );
        }
        return finished == 1;
    }

    // Which deliveries a step of the fan-out claims. Any is the rest of them,
    // and those of the other two that are due first.
    internal enum FanOutLane
    {
        Any,
        Mandatory,
        Urgent,
    }

    // Pages counts the expansion pages run under this lease.
    internal sealed record Lease(
        Guid Id,
        Guid Token,
        NotificationDeliveryChannel Channel = NotificationDeliveryChannel.Mail
    )
    {
        public int Pages { get; set; }
    }

    /// <summary>One subject of a page: Digest and Rule are null for an Immediate mail.</summary>
    internal sealed record RecipientPlan(
        AuthenticationSubject Subject,
        string Key,
        InboxRecipient? Recipient,
        string? Address,
        DigestSlot? Digest,
        DigestRule? Rule
    );

    internal sealed record DigestSlot(DateTimeOffset Due, string PeriodKey);

    // What the period of a digest subject is computed from, so a roll-over
    // can take the period after a given one.
    internal sealed record DigestRule(
        TimeZoneInfo Zone,
        InboxSetting Setting,
        InboxDigestSettings Settings
    )
    {
        public DigestSlot Next(DateTimeOffset after) =>
            DigestPeriod(Zone, Setting, Settings, after);
    }
}

// The fan-out position stored in the Cursor of a mail or push delivery: null starts a
// group expansion, "g:" and the product's cursor continues it, "s:" with the
// authority and user id names the subject of a Subject audience (the
// notification row holds only its key), "e" is exhausted.
internal readonly record struct FanOutCursor(
    bool Exhausted,
    string? Group,
    AuthenticationSubject? Subject
)
{
    public const string Done = "e";

    private const string GroupPrefix = "g:";
    private const string SubjectPrefix = "s:";

    public static string ForSubject(AuthenticationSubject subject) =>
        SubjectPrefix + subject.Authority + "\n" + subject.UserId.ToString("D");

    // Null when the product's cursor does not fit the column.
    public static string? ForGroup(string? next) =>
        next is null ? Done
        : next.Length == 0
        || next.Length > NotificationModel.CursorLength - GroupPrefix.Length
            ? null
        : GroupPrefix + next;

    public static FanOutCursor Parse(string? value)
    {
        if (value is null)
        {
            return default;
        }
        if (value == Done)
        {
            return new(true, null, null);
        }
        if (value.StartsWith(GroupPrefix, StringComparison.Ordinal))
        {
            return new(false, value[GroupPrefix.Length..], null);
        }
        if (value.StartsWith(SubjectPrefix, StringComparison.Ordinal))
        {
            int split = value.LastIndexOf('\n');
            if (
                split > SubjectPrefix.Length
                && Guid.TryParseExact(value[(split + 1)..], "D", out Guid user)
            )
            {
                return new(
                    false,
                    null,
                    new(value[SubjectPrefix.Length..split], user)
                );
            }
        }
        return new(true, null, null);
    }
}
