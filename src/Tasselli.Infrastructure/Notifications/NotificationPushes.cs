using System.Diagnostics;
using System.Linq.Expressions;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

// The push of the dispatcher, in two loops of its own, so that a device store
// or a provider that hangs never holds realtime, mail, digests or retention. A
// page of PushFanOuts writes one row for each device; the passes of PushPasses
// claim the rows that are due, send them at the same time and keep the state of
// each, so a device that failed is tried again and the others are not. A crash
// between a send and its mark repeats that push, with the same collapse id.
internal sealed partial class NotificationDispatcher
{
    // Sent at the same time. A row is claimed only for a free place, so its
    // lease covers its own send and nothing else.
    internal const int PushPlaces = 20;

    // Of these places, those for the newest pushes never tried: behind many
    // older ones of a provider that hangs, a new one still leaves.
    internal const int PushFreshPlaces = 5;

    // How long a free place waits for others, to claim several at once.
    private static readonly TimeSpan PushGather = TimeSpan.FromMilliseconds(50);

    // 15 seconds, then three times as long each time: about half an hour for
    // MaxAttempts.
    private static readonly TimeSpan PushBackoff = TimeSpan.FromSeconds(15);

    // One page of the push fan-out.
    internal async ValueTask<bool> FanOutPushesAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    ) =>
        await FanOutAsync(
            database,
            cancellationToken,
            NotificationDeliveryChannel.Push
        );

    // Sends the pushes that are due. Returns whether there was one, so that the
    // passes go on at once.
    internal ValueTask<bool> SendPushesAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    ) =>
        SendPushesAsync(
            database,
            NotificationPushState.Pending,
            cancellationToken
        );

    // The same with the urgent ones, which have all the places of a loop of
    // their own.
    internal ValueTask<bool> SendUrgentPushesAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    ) =>
        SendPushesAsync(
            database,
            NotificationPushState.PendingUrgent,
            cancellationToken
        );

    internal static string DeviceHash(string device) =>
        Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(device))
        );

    private static string Name(NotificationDeliveryChannel channel) =>
        channel == NotificationDeliveryChannel.Push ? "push" : "mail";

    private static KeyValuePair<string, object?> Tag(
        string name,
        string value
    ) => new(name, value);

    private static void LeaseLost(Lease lease) =>
        (
            lease.Channel == NotificationDeliveryChannel.Push
                ? NotificationTelemetry.PushLeasesLost
                : NotificationTelemetry.LeasesLost
        ).Add(1);

    private static Expression<Func<NotificationPushRecord, bool>> PendingPush(
        NotificationPushState waiting,
        long now
    ) => row => row.State == waiting && row.DueUtcTicks <= now;

    private static NotificationPushState Waiting(NotificationType? type) =>
        type?.PushUrgent == true
            ? NotificationPushState.PendingUrgent
            : NotificationPushState.Pending;

    private static Expression<Func<NotificationPushRecord, bool>> EndedPush(
        long now
    ) =>
        row =>
            row.State == NotificationPushState.Leased
            && row.LeaseExpiresUtcTicks <= now;

    // The people outside this page who have a push of the delivery.
    private static Task<int> ReachedByPushAsync(
        DbContext context,
        Lease lease,
        IReadOnlyList<AuthenticationSubject> subjects,
        CancellationToken cancellationToken
    )
    {
        Expression<Func<NotificationPushRecord, bool>> inPage =
            EfNotificationInbox.In<NotificationPushRecord, string>(
                row => row.SubjectKey,
                [.. subjects.Select(NotificationSubjects.Key)]
            );
        return context
            .Set<NotificationPushRecord>()
            .Where(row => row.DeliveryId == lease.Id)
            .Where(
                Expression.Lambda<Func<NotificationPushRecord, bool>>(
                    Expression.Not(inPage.Body),
                    inPage.Parameters
                )
            )
            .Select(row => row.SubjectKey)
            .Distinct()
            .CountAsync(cancellationToken);
    }

    private async ValueTask<bool> SendPushesAsync(
        TenantDatabase database,
        NotificationPushState waiting,
        CancellationToken cancellationToken
    )
    {
        // Started once a push is claimed, so an idle pass leaves no span.
        Activity? activity = null;
        try
        {
            await using DbContext context = await _router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            );
            var token = Guid.NewGuid();
            List<PushClaim> claimed = await ClaimPushesAsync(
                context,
                token,
                waiting,
                PushPlaces - PushFreshPlaces,
                PushFreshPlaces,
                // What a dead process left can be anything, so it takes no
                // place of the urgent ones.
                waiting == NotificationPushState.Pending,
                cancellationToken
            );
            if (claimed.Count == 0)
            {
                return false;
            }
            activity = NotificationActivities.Source.StartActivity(
                NotificationActivities.PushDelivery
            );
            (int total, int sent) = await SendClaimedAsync(
                context,
                database,
                token,
                waiting,
                claimed,
                cancellationToken
            );
            activity?.SetTag("tasselli.notifications.claimed", total);
            activity?.SetTag("tasselli.notifications.sent", sent);
            return true;
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            NotificationActivities.Fail(activity, error);
            // The passes log it and leave the database alone for a while.
            NotificationTelemetry.PushErrors.Add(
                1,
                Tag("error", error.GetType().Name)
            );
            throw;
        }
        finally
        {
            activity?.Dispose();
        }
    }

    // What a push of the type shows: null leaves the text out.
    private (string Title, string? Text)? PushText(
        NotificationType type,
        IEnumerable<NotificationTextRecord> stored,
        string? locale
    )
    {
        if (type.PushTexts.Length > 0)
        {
            // The start check asked for the default locale, which ends the
            // chain.
            InboxPublicationText shown = _locales
                .Chain(locale)
                .Select(candidate =>
                    type.PushTexts.FirstOrDefault(item =>
                        _locales.Canonical(item.Locale) == candidate
                    )
                )
                .First(item => item is not null)!;
            return (shown.Title, shown.Text.Length == 0 ? null : shown.Text);
        }
        return
            PickText(
                stored.ToDictionary(row => row.Locale, StringComparer.Ordinal),
                locale
            )
                is { } text
            ? (text.Title, type.PushTitleOnly ? null : text.Text)
            : null;
    }

    // The instant from which a push of the notification is worthless.
    private long PushDeadline(NotificationRecord notification) =>
        Math.Min(
            notification.CreatedUtcTicks + _options.PushMaxAge.Ticks,
            notification.ExpiresUtcTicks
        );

    // The ports, the table and the locales of the fixed texts. A database that
    // does not open now is left to the passes, which try again: it must not
    // keep the others from working.
    private async Task CheckPushAsync(CancellationToken cancellationToken)
    {
        await using (AsyncServiceScope scope = _scopes.CreateAsyncScope())
        {
            IServiceProvider services = scope.ServiceProvider;
            if (
                services.GetService<IInboxPushDevices>() is null
                || services.GetService<IInboxPushSender>() is null
                || services.GetService<IInboxAccess>() is null
                || services.GetService<IInboxRecipientDirectory>() is null
            )
            {
                throw new InvalidOperationException(
                    "A notification type allows push: the dispatcher needs IInboxPushDevices, IInboxPushSender, IInboxAccess and IInboxRecipientDirectory."
                );
            }
        }
        NotificationType? wrong = _registry.Types.FirstOrDefault(type =>
            type.PushTexts.Length > 0 && !ArePushTexts(type)
        );
        if (wrong is not null)
        {
            throw new InvalidOperationException(
                "The push texts of notification type "
                    + wrong.Key
                    + " need one text with a title in the default locale and at most one in each other locale of NotificationOptions.Locales."
            );
        }
        // The account database and one of the tenants, which share a context
        // type.
        TenantDatabase? tenant = null;
        await foreach (
            TenantDatabase database in _router.AllAsync(cancellationToken)
        )
        {
            if (
                !database.LeftOut
                && database.Index != _router.AccountDatabase.Index
            )
            {
                tenant = database;
                break;
            }
        }
        foreach (
            TenantDatabase database in new[]
            {
                _router.AccountDatabase,
                tenant,
            }.OfType<TenantDatabase>()
        )
        {
            bool mapped;
            try
            {
                mapped = await _router.RunAsync(
                    database,
                    async (item, token) =>
                    {
                        await using DbContext context = await _router.OpenAsync(
                            item,
                            TenantDatabaseAccess.Application,
                            token
                        );
                        return NotificationModel.MapsPush(context);
                    },
                    cancellationToken
                );
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                _logger.LogWarning(
                    "The push table of database {Index} is not checked at start: {ErrorType}.",
                    database.Index,
                    error.GetType().Name
                );
                continue;
            }
            if (!mapped)
            {
                throw new InvalidOperationException(
                    "A notification type allows push: call ApplyTasselliNotificationPush in the model of every database that holds notifications, and generate the migration."
                );
            }
        }
    }

    private bool ArePushTexts(NotificationType type)
    {
        string?[] locales =
        [
            .. type.PushTexts.Select(item =>
                item is { Title: { } title, Text: not null }
                && title.Length <= NotificationKeys.MaximumTitleLength
                && item.Text.Length <= NotificationKeys.MaximumTextLength
                && !string.IsNullOrWhiteSpace(title)
                    ? _locales.Canonical(item.Locale)
                    : null
            ),
        ];
        return !locales.Contains(null)
            && locales.Contains(_locales.Default)
            && locales.Distinct().Count() == locales.Length;
    }

    // One page: who wants the push and has a device, then the rows and the
    // next cursor in one transaction. Ports are called before it.
    private async Task<(bool Found, bool Keep)> PushPageAsync(
        IServiceProvider services,
        DbContext context,
        short index,
        Lease lease,
        NotificationRecord notification,
        NotificationType type,
        AuthenticationSubject? audienceSubject,
        IReadOnlyList<AuthenticationSubject> subjects,
        string next,
        CancellationToken ports,
        CancellationToken cancellationToken
    )
    {
        List<NotificationPushRecord> rows = await PlanPushesAsync(
            services,
            context,
            lease,
            notification,
            type,
            audienceSubject,
            subjects,
            ports,
            cancellationToken
        );
        bool held = await context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(() =>
                WritePushesAsync(context, lease, rows, next, cancellationToken)
            );
        if (!held)
        {
            LeaseLost(lease);
            return (false, false);
        }
        if (rows.Count > 0)
        {
            (type.PushUrgent ? PushUrgents : PushPasses)!.Hint(index);
        }
        if (next != FanOutCursor.Done)
        {
            return (true, true);
        }
        await CompleteAsync(context, lease, cancellationToken);
        return (true, false);
    }

    // ports ends with the time of the page: WaitAsync also leaves a port that
    // ignores its token.
    private async Task<List<NotificationPushRecord>> PlanPushesAsync(
        IServiceProvider services,
        DbContext context,
        Lease lease,
        NotificationRecord notification,
        NotificationType type,
        AuthenticationSubject? audienceSubject,
        IReadOnlyList<AuthenticationSubject> subjects,
        CancellationToken ports,
        CancellationToken cancellationToken
    )
    {
        AuthenticationSubject[] allowed =
            subjects.Count == 0
                ? []
                : await VisibleAsync(
                        services,
                        notification,
                        audienceSubject,
                        subjects,
                        ports
                    )
                    .WaitAsync(ports);
        if (allowed.Length == 0)
        {
            return [];
        }
        Dictionary<string, InboxSetting> stored = await StoredSettingsAsync(
            context,
            notification,
            type,
            InboxChannel.Push,
            [.. allowed.Select(NotificationSubjects.Key)],
            cancellationToken
        );
        AuthenticationSubject[] wanted =
        [
            .. allowed.Where(subject =>
                stored.GetValueOrDefault(
                    NotificationSubjects.Key(subject),
                    type.Default(InboxChannel.Push)
                ) != InboxSetting.Off
            ),
        ];
        if (wanted.Length == 0)
        {
            return [];
        }
        IReadOnlyList<InboxPushDevice> found = await services
            .GetRequiredService<IInboxPushDevices>()
            .FindAsync(notification.Scope, wanted, ports)
            .AsTask()
            .WaitAsync(ports);
        HashSet<AuthenticationSubject> asked = [.. wanted];
        (AuthenticationSubject Subject, string Hash)[] devices =
        [
            .. found
                .Where(item =>
                    item is { Device.Length: > 0 }
                    && asked.Contains(item.Subject)
                )
                .Select(item => (item.Subject, DeviceHash(item.Device)))
                .Distinct(),
        ];
        if (devices.Length == 0)
        {
            return [];
        }
        // Only the language is asked for: a person without a mail address
        // gets a push.
        var locales = new Dictionary<AuthenticationSubject, string?>();
        foreach (
            InboxRecipient recipient in await services
                .GetRequiredService<IInboxRecipientDirectory>()
                .ResolveAsync(
                    notification.Scope,
                    [.. devices.Select(item => item.Subject).Distinct()],
                    ports
                )
                .AsTask()
                .WaitAsync(ports)
        )
        {
            locales.TryAdd(
                recipient.Subject,
                recipient.Locale
                    is { Length: <= MailTemplateLocales.MaximumLocaleLength }
                    ? recipient.Locale
                    : null
            );
        }
        DateTimeOffset now = _clock.GetUtcNow();
        long deadline = PushDeadline(notification);
        return
        [
            .. devices.Select(item => new NotificationPushRecord
            {
                Id = Guid.CreateVersion7(now),
                DeliveryId = lease.Id,
                NotificationId = notification.Id,
                SubjectKey = NotificationSubjects.Key(item.Subject),
                SubjectAuthority = item.Subject.Authority,
                SubjectUserId = item.Subject.UserId,
                DeviceHash = item.Hash,
                Locale = locales.GetValueOrDefault(item.Subject),
                State = Waiting(type),
                DueUtcTicks = now.UtcTicks,
                ExpiresUtcTicks = deadline,
            }),
        ];
    }

    // The guarded renewal first, so its row lock holds off a concurrent claim
    // until the commit. Rows an earlier attempt or page wrote stay as they
    // are. False when the lease was lost.
    private async Task<bool> WritePushesAsync(
        DbContext context,
        Lease lease,
        List<NotificationPushRecord> rows,
        string next,
        CancellationToken cancellationToken
    )
    {
        context.ChangeTracker.Clear();
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync(cancellationToken);
        if (!await RenewAsync(context, lease, next, cancellationToken))
        {
            await transaction.RollbackAsync(cancellationToken);
            return false;
        }
        if (rows.Count > 0)
        {
            HashSet<(string, string)> known = (
                await context
                    .Set<NotificationPushRecord>()
                    .AsNoTracking()
                    .Where(row => row.DeliveryId == lease.Id)
                    .Where(
                        EfNotificationInbox.In<NotificationPushRecord, string>(
                            row => row.SubjectKey,
                            [.. rows.Select(row => row.SubjectKey).Distinct()]
                        )
                    )
                    .Select(row => new { row.SubjectKey, row.DeviceHash })
                    .ToArrayAsync(cancellationToken)
            )
                .Select(row => (row.SubjectKey, row.DeviceHash))
                .ToHashSet();
            context
                .Set<NotificationPushRecord>()
                .AddRange(
                    rows.Where(row =>
                        !known.Contains((row.SubjectKey, row.DeviceHash))
                    )
                );
            await context.SaveChangesAsync(cancellationToken);
        }
        await transaction.CommitAsync(cancellationToken);
        context.ChangeTracker.Clear();
        return true;
    }

    // Claims rows for the free places: what a dead process left first, then the
    // pushes that wait longest, then for the fresh places the newest ones never
    // tried. Each search follows an index in its order and stops at its count,
    // except the last one: it passes over the retries that are due, which the
    // index does not tell apart.
    private async Task<List<PushClaim>> ClaimPushesAsync(
        DbContext context,
        Guid token,
        NotificationPushState waiting,
        int places,
        int fresh,
        bool ended,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        IQueryable<NotificationPushRecord> set = context
            .Set<NotificationPushRecord>()
            .AsNoTracking();
        IQueryable<NotificationPushRecord> pending = set.Where(
            PendingPush(waiting, now)
        );
        var claimed = new List<PushClaim>();
        if (ended)
        {
            await TakeAsync(
                set.Where(EndedPush(now))
                    .OrderBy(row => row.LeaseExpiresUtcTicks),
                EndedPush(now),
                places,
                false,
                true
            );
            places -= claimed.Count;
        }
        bool all =
            places > 0
            && await TakeAsync(
                pending.OrderBy(row => row.DueUtcTicks).ThenBy(row => row.Id),
                PendingPush(waiting, now),
                places,
                false
            ) < places;
        if (!all && fresh > 0)
        {
            await TakeAsync(
                pending
                    .Where(row => row.Attempts == 0)
                    .OrderByDescending(row => row.DueUtcTicks)
                    .ThenByDescending(row => row.Id),
                PendingPush(waiting, now),
                fresh,
                true
            );
        }
        return claimed;

        // One guarded statement for each row, as for every other claim. Returns
        // how many the search found.
        async Task<int> TakeAsync(
            IQueryable<NotificationPushRecord> rows,
            Expression<Func<NotificationPushRecord, bool>> still,
            int count,
            bool isFresh,
            bool isUnknown = false
        )
        {
            Guid[] candidates = await rows.Select(row => row.Id)
                .Take(count)
                .ToArrayAsync(cancellationToken);
            foreach (Guid id in candidates)
            {
                long until = Now() + _options.Lease.Ticks;
                int changed = await set.Where(row => row.Id == id)
                    .Where(still)
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.State,
                                    NotificationPushState.Leased
                                )
                                .SetProperty(row => row.LeaseToken, token)
                                .SetProperty(
                                    row => row.LeaseExpiresUtcTicks,
                                    until
                                )
                                .SetProperty(
                                    row => row.Attempts,
                                    row => row.Attempts + 1
                                ),
                        cancellationToken
                    );
                if (changed == 1)
                {
                    claimed.Add(new(id, isFresh, isUnknown));
                }
            }
            return candidates.Length;
        }
    }

    // Sends the claimed rows at the same time, marks each one as soon as it ends
    // and claims others for the free places, so that one that hangs holds its
    // own place only. New claims stop after PushTimeout, which gives the other
    // databases their turn; what runs then still ends. Only this loop uses the
    // context. Returns how many were claimed and sent.
    private async Task<(int Claimed, int Sent)> SendClaimedAsync(
        DbContext context,
        TenantDatabase database,
        Guid token,
        NotificationPushState waiting,
        List<PushClaim> claimed,
        CancellationToken cancellationToken
    )
    {
        short index = database.Index;
        long until = Now() + _options.PushTimeout.Ticks;
        int total = claimed.Count;
        int sent = 0;
        ExceptionDispatchInfo? failure = null;
        // Rows are claimed some at a time, so that one question covers several
        // people: when half of the places are free, a moment after one got free,
        // or at each tick.
        Task? gathered = null;
        var tick = Task.Delay(_options.PollInterval, cancellationToken);
        var running = new Dictionary<Task<PushEnd?>, bool>();
        var gone = new HashSet<(string Scope, InboxPushDevice Device)>();
        while (true)
        {
            // What runs is marked also when the database fails or the host
            // stops, or a push that left is repeated.
            try
            {
                await StartPushesAsync(
                    context,
                    index,
                    token,
                    claimed,
                    running,
                    cancellationToken
                );
            }
            catch (Exception error)
            {
                failure = ExceptionDispatchInfo.Capture(error);
            }
            claimed = [];
            if (running.Count > 0)
            {
                Task ended = Task.WhenAny(running.Keys);
                // Others can fall due while the rest hangs.
                await (
                    running.Count < PushPlaces && IsOpen()
                        ? Task.WhenAny(ended, tick, gathered ?? tick)
                        : ended
                );
            }
            foreach (
                Task<PushEnd?> task in running
                    .Keys.Where(task => task.IsCompleted)
                    .ToArray()
            )
            {
                running.Remove(task);
                gathered ??= Task.Delay(PushGather, cancellationToken);
                // Null when the host stops: the lease ends and the push is
                // tried again.
                if (
                    await task is { } end
                    && await TryMarkPushAsync(context, index, token, end)
                )
                {
                    sent += end.State == NotificationPushState.Sent ? 1 : 0;
                    if (
                        end is
                        {
                            State: NotificationPushState.Gone,
                            Device: { } device
                        }
                    )
                    {
                        gone.Add((end.Job.Notification!.Scope, device));
                    }
                }
            }
            if (
                (
                    running.Count <= PushPlaces / 2
                    || gathered is { IsCompleted: true }
                    || tick.IsCompleted
                ) && IsOpen()
            )
            {
                tick = Task.Delay(_options.PollInterval, cancellationToken);
                gathered = null;
                int fresh = running.Values.Count(item => item);
                try
                {
                    claimed = await ClaimPushesAsync(
                        context,
                        token,
                        waiting,
                        PushPlaces - PushFreshPlaces - (running.Count - fresh),
                        PushFreshPlaces - fresh,
                        false,
                        cancellationToken
                    );
                    total += claimed.Count;
                }
                catch (Exception error)
                {
                    failure = ExceptionDispatchInfo.Capture(error);
                }
            }
            if (running.Count == 0 && claimed.Count == 0)
            {
                break;
            }
        }
        // Some at a time, for the connections of the host. A device that is left
        // out is answered Gone again by its next push.
        long forgetUntil = Now() + _options.PushTimeout.Ticks;
        foreach (
            (string Scope, InboxPushDevice Device)[] some in gone.Chunk(
                PushPlaces
            )
        )
        {
            if (Now() >= forgetUntil)
            {
                break;
            }
            await Task.WhenAll(
                some.Select(item =>
                    ForgetAsync(
                        index,
                        item.Scope,
                        item.Device,
                        cancellationToken
                    )
                )
            );
        }
        failure?.Throw();
        return (total, sent);

        bool IsOpen() =>
            failure is null
            && !cancellationToken.IsCancellationRequested
            && Now() < until
            && _router.AcceptsDispatch(database);
    }

    private async Task StartPushesAsync(
        DbContext context,
        short index,
        Guid token,
        List<PushClaim> claimed,
        Dictionary<Task<PushEnd?>, bool> running,
        CancellationToken cancellationToken
    )
    {
        if (claimed.Count == 0)
        {
            return;
        }
        List<PushJob> jobs = await LoadPushesAsync(
            context,
            token,
            claimed,
            cancellationToken
        );
        // One question for each notification, about all its people claimed now.
        var visible = jobs.Where(job => Ending(job) is null)
            .GroupBy(job => job.Row.NotificationId)
            .ToDictionary(
                group => group.Key,
                group => VisiblePushesAsync([.. group], cancellationToken)
            );
        HashSet<Guid> fresh =
        [
            .. claimed.Where(item => item.Fresh).Select(item => item.Id),
        ];
        foreach (PushJob job in jobs)
        {
            running.Add(
                RunPushAsync(
                    index,
                    job,
                    visible.GetValueOrDefault(job.Row.NotificationId),
                    cancellationToken
                ),
                fresh.Contains(job.Row.Id)
            );
        }
    }

    private async Task<bool> TryMarkPushAsync(
        DbContext context,
        short index,
        Guid token,
        PushEnd end
    )
    {
        try
        {
            if (await MarkPushAsync(context, index, token, end))
            {
                return true;
            }
            NotificationTelemetry.PushLeasesLost.Add(1);
        }
        catch (Exception error)
        {
            PushError(index, error);
        }
        return false;
    }

    // Read after the claim, so that what the person did before it counts.
    private async Task<List<PushJob>> LoadPushesAsync(
        DbContext context,
        Guid token,
        List<PushClaim> claimed,
        CancellationToken cancellationToken
    )
    {
        IQueryable<NotificationReadRecord> reads =
            context.Set<NotificationReadRecord>();
        IQueryable<NotificationReadMarkRecord> marks =
            context.Set<NotificationReadMarkRecord>();
        var rows = await (
            from push in context
                .Set<NotificationPushRecord>()
                .AsNoTracking()
                .Where(
                    EfNotificationInbox.In<NotificationPushRecord, Guid>(
                        row => row.Id,
                        [.. claimed.Select(item => item.Id)]
                    )
                )
            where
                push.LeaseToken == token
                && push.State == NotificationPushState.Leased
            join source in context.Set<NotificationRecord>().AsNoTracking()
                on push.NotificationId equals source.Id
                into sources
            from notification in sources.DefaultIfEmpty()
            select new
            {
                Push = push,
                Notification = notification,
                Read = reads.Any(read =>
                    read.SubjectKey == push.SubjectKey
                    && read.NotificationId == push.NotificationId
                )
                    || marks.Any(mark =>
                        mark.SubjectKey == push.SubjectKey
                        && mark.Scope == notification.Scope
                        && (
                            notification.CreatedUtcTicks
                                < mark.ReadBeforeUtcTicks
                            || notification.CreatedUtcTicks
                                == mark.ReadBeforeUtcTicks
                                && notification.Id <= mark.ReadBeforeId
                        )
                    ),
            }
        ).ToArrayAsync(cancellationToken);
        if (rows.Length == 0)
        {
            return [];
        }
        ILookup<Guid, NotificationTextRecord> texts = (
            await context
                .Set<NotificationTextRecord>()
                .AsNoTracking()
                .Where(
                    EfNotificationInbox.In<NotificationTextRecord, Guid>(
                        row => row.NotificationId,
                        [
                            .. rows.Select(row => row.Push.NotificationId)
                                .Distinct(),
                        ]
                    )
                )
                .ToArrayAsync(cancellationToken)
        ).ToLookup(row => row.NotificationId);
        Dictionary<(string, string, string), InboxSetting> settings = (
            await context
                .Set<NotificationPreferenceRecord>()
                .AsNoTracking()
                .Where(row => row.Channel == InboxChannel.Push)
                .Where(
                    EfNotificationInbox.In<
                        NotificationPreferenceRecord,
                        string
                    >(
                        row => row.SubjectKey,
                        [.. rows.Select(row => row.Push.SubjectKey).Distinct()]
                    )
                )
                .ToArrayAsync(cancellationToken)
        ).ToDictionary(
            row => (row.SubjectKey, row.Scope, row.Type),
            row => row.Setting
        );
        HashSet<Guid> unknown =
        [
            .. claimed.Where(item => item.Unknown).Select(item => item.Id),
        ];
        return
        [
            .. rows.Select(row =>
            {
                NotificationRecord? notification = row.Notification;
                NotificationType? type = notification is null
                    ? null
                    : _registry.Find(notification.Type);
                return new PushJob(
                    row.Push,
                    notification,
                    type,
                    row.Read,
                    type is { Mandatory: false }
                        && settings.GetValueOrDefault(
                            (
                                row.Push.SubjectKey,
                                notification!.Scope,
                                notification.Type
                            ),
                            type.Default(InboxChannel.Push)
                        ) == InboxSetting.Off,
                    type is null
                        ? null
                        : PushText(
                            type,
                            texts[row.Push.NotificationId],
                            row.Push.Locale
                        ),
                    unknown.Contains(row.Push.Id)
                );
            }),
        ];
    }

    // How a claimed push ends when nothing is left to send; null when it is to
    // be sent, and then the job has its notification, its text and its subject.
    private PushEnd? Ending(PushJob job)
    {
        NotificationPushRecord row = job.Row;
        if (row.Attempts > MaxAttempts)
        {
            return new(job, NotificationPushState.Failed);
        }
        if (
            job.Notification is null
            || job.Type?.Allows(InboxChannel.Push) != true
            || job.Text is null
            || row.SubjectAuthority is null
            || row.SubjectUserId is null
        )
        {
            return new(job, NotificationPushState.Skipped, "type");
        }
        if (NotificationWithdrawal.IsWithdrawn(job.Notification))
        {
            return new(job, NotificationPushState.Skipped, "withdrawn");
        }
        if (job.Read || job.Off)
        {
            return new(
                job,
                NotificationPushState.Skipped,
                job.Read ? "read" : "off"
            );
        }
        return row.ExpiresUtcTicks <= Now()
            ? new(job, NotificationPushState.Dropped)
            : null;
    }

    // Who of these people may see their notification now: the rows can be old,
    // and a right that ended since must not show the text. A failure reaches
    // the pushes that wait for the answer, which are tried again.
    private async Task<
        IReadOnlyCollection<AuthenticationSubject>
    > VisiblePushesAsync(PushJob[] jobs, CancellationToken cancellationToken)
    {
        NotificationRecord notification = jobs[0].Notification!;
        AuthenticationSubject[] subjects =
        [
            .. jobs.Select(job => job.Subject).Distinct(),
        ];
        await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        timeout.CancelAfter(_options.PushTimeout);
        return await VisibleAsync(
            scope.ServiceProvider,
            notification,
            notification.AudienceKind == InboxAudienceKind.Subject
                ? subjects[0]
                : null,
            subjects,
            timeout.Token
        );
    }

    // How one claimed push ends: without a send when nothing is left to send,
    // else with the answer of the sender. It never throws; null means that the
    // host stops. The wait for the visibility and the send share one timeout,
    // so together they end before the lease.
    private async Task<PushEnd?> RunPushAsync(
        short index,
        PushJob job,
        Task<IReadOnlyCollection<AuthenticationSubject>>? visible,
        CancellationToken cancellationToken
    )
    {
        if (Ending(job) is { } ending)
        {
            return ending;
        }
        NotificationPushRecord row = job.Row;
        NotificationRecord notification = job.Notification!;
        (string title, string? shown) = job.Text!.Value;
        try
        {
            await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken
            );
            timeout.CancelAfter(_options.PushTimeout);
            // WaitAsync bounds a port that ignores its token.
            return await AskSenderAsync(
                    scope.ServiceProvider,
                    job,
                    visible!,
                    device =>
                        new(
                            notification.Scope,
                            device,
                            notification.Id,
                            notification.Type,
                            title
                        )
                        {
                            Text = shown,
                            Urgent = job.Type!.PushUrgent,
                            Link = notification.Link,
                            ExpiresAt = new(row.ExpiresUtcTicks, TimeSpan.Zero),
                        },
                    timeout.Token
                )
                .WaitAsync(_options.PushTimeout, cancellationToken);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            return null;
        }
        catch (Exception error)
        {
            PushError(index, error);
            return Again(job, null);
        }
    }

    private async Task<PushEnd?> AskSenderAsync(
        IServiceProvider services,
        PushJob job,
        Task<IReadOnlyCollection<AuthenticationSubject>> visible,
        Func<string, InboxPush> push,
        CancellationToken cancellationToken
    )
    {
        AuthenticationSubject subject = job.Subject;
        if (!(await visible).Contains(subject))
        {
            return new(job, NotificationPushState.Skipped, "hidden");
        }
        InboxPushDevice? device = await DeviceAsync(
            services,
            job.Notification!.Scope,
            subject,
            job.Row.DeviceHash,
            cancellationToken
        );
        if (device is null)
        {
            return new(job, NotificationPushState.Skipped, "device");
        }
        // The questions above can take longer than what was left.
        if (job.Row.ExpiresUtcTicks <= Now())
        {
            return new(job, NotificationPushState.Dropped);
        }
        InboxPushResult result = await services
            .GetRequiredService<IInboxPushSender>()
            .SendAsync(push(device.Device), cancellationToken);
        return result.Outcome switch
        {
            InboxPushOutcome.Sent => new(job, NotificationPushState.Sent),
            InboxPushOutcome.Gone => new(job, NotificationPushState.Gone)
            {
                Device = device,
            },
            InboxPushOutcome.Retry => Again(job, result.RetryAfter),
            _ => new(job, NotificationPushState.Refused),
        };
    }

    // Asked again before each send: null when the person has it no more.
    private static async Task<InboxPushDevice?> DeviceAsync(
        IServiceProvider services,
        string scope,
        AuthenticationSubject subject,
        string hash,
        CancellationToken cancellationToken
    ) =>
        (
            await services
                .GetRequiredService<IInboxPushDevices>()
                .FindAsync(scope, [subject], cancellationToken)
        ).FirstOrDefault(item =>
            item is { Device.Length: > 0 }
            && item.Subject == subject
            && DeviceHash(item.Device) == hash
        );

    private PushEnd Again(PushJob job, TimeSpan? retryAfter)
    {
        (NotificationPushState state, long due) = Next(
            job.Row,
            retryAfter,
            Waiting(job.Type)
        );
        return new(job, state) { DueUtcTicks = due };
    }

    // Waits again with the later of the backoff and the wait the sender asks
    // for, unless the attempts or the time are over.
    private (NotificationPushState State, long DueUtcTicks) Next(
        NotificationPushRecord row,
        TimeSpan? retryAfter,
        NotificationPushState waiting
    )
    {
        if (row.Attempts >= MaxAttempts)
        {
            return (NotificationPushState.Failed, 0);
        }
        TimeSpan wait = PushBackoff * Math.Pow(3, row.Attempts - 1);
        if (retryAfter > wait)
        {
            wait = retryAfter.Value;
        }
        long now = Now();
        return wait.Ticks >= row.ExpiresUtcTicks - now
            ? (NotificationPushState.Dropped, 0)
            : (waiting, now + wait.Ticks);
    }

    // False when another dispatcher holds the row, or it is gone. A push that
    // left, or can have left, may have to be taken off the device: its mark
    // passes over a row with a request, and then the second one makes it wait
    // for its removal. A request is never taken back, so none falls between.
    private async Task<bool> MarkPushAsync(
        DbContext context,
        short index,
        Guid token,
        PushEnd end
    )
    {
        Guid id = end.Job.Row.Id;
        IQueryable<NotificationPushRecord> held = context
            .Set<NotificationPushRecord>()
            .Where(row =>
                row.Id == id
                && row.LeaseToken == token
                && row.State == NotificationPushState.Leased
            );
        bool removable =
            PushRemovals is not null
            && (
                end.State == NotificationPushState.Sent
                || end.Job is { Unknown: true, Notification: not null }
                    && end.State != NotificationPushState.Gone
            );
        bool marked = removable
            ? await MarkRemovableAsync(held, end)
            : await MarkEndAsync(held, end);
        if (removable && !marked)
        {
            marked = await MarkRemovingAsync(held);
            if (marked)
            {
                PushRemovals!.Hint(index);
            }
        }
        if (marked)
        {
            Count(end);
        }
        return marked;
    }

    private async Task<bool> MarkEndAsync(
        IQueryable<NotificationPushRecord> held,
        PushEnd end
    )
    {
        NotificationPushState state = end.State;
        bool again = IsRetry(state);
        long due = again ? end.DueUtcTicks : Now();
        string? authority = again ? end.Job.Row.SubjectAuthority : null;
        Guid? user = again ? end.Job.Row.SubjectUserId : null;
        return await held.ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.State, state)
                        .SetProperty(row => row.DueUtcTicks, due)
                        .SetProperty(row => row.LeaseToken, (Guid?)null)
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            (long?)null
                        )
                        .SetProperty(row => row.SubjectAuthority, authority)
                        .SetProperty(row => row.SubjectUserId, user),
                CancellationToken.None
            ) == 1;
    }

    private static bool IsRetry(NotificationPushState state) =>
        state
            is NotificationPushState.Pending
                or NotificationPushState.PendingUrgent;

    private static void Count(PushEnd end)
    {
        switch (end.State)
        {
            case NotificationPushState.Sent:
                NotificationTelemetry.PushSent.Add(1);
                break;
            case NotificationPushState.Skipped:
                NotificationTelemetry.PushSkipped.Add(
                    1,
                    Tag("reason", end.Reason!)
                );
                break;
            case NotificationPushState.Dropped:
                NotificationTelemetry.PushDropped.Add(1, Tag("stage", "send"));
                break;
            case NotificationPushState.Gone:
                NotificationTelemetry.PushGone.Add(1);
                break;
            case NotificationPushState.Refused:
                NotificationTelemetry.PushRefused.Add(1);
                break;
            case NotificationPushState.Failed:
                NotificationTelemetry.PushFailed.Add(
                    1,
                    Tag("error", "Notifications.Attempts")
                );
                break;
            default:
                NotificationTelemetry.PushRetried.Add(1);
                break;
        }
    }

    // After the mark, so the host hears of it once; a failure is not repeated,
    // since the next push finds the device gone again.
    private async Task ForgetAsync(
        short index,
        string scope,
        InboxPushDevice device,
        CancellationToken cancellationToken
    )
    {
        try
        {
            await using AsyncServiceScope services = _scopes.CreateAsyncScope();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken
            );
            timeout.CancelAfter(_options.PushTimeout);
            await services
                .ServiceProvider.GetRequiredService<IInboxPushDevices>()
                .ForgetAsync(scope, device, timeout.Token)
                .AsTask()
                .WaitAsync(_options.PushTimeout, cancellationToken);
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            PushError(index, error);
        }
    }

    private void PushError(short index, Exception error)
    {
        NotificationTelemetry.PushErrors.Add(
            1,
            Tag("error", error.GetType().Name)
        );
        _logger.LogWarning(
            "A notification push of database {Index} failed with {ErrorType}.",
            index,
            error.GetType().Name
        );
    }

    // A claimed row, and whether it holds one of the fresh places.
    // Unknown: it was taken over, and what became of its last send is not known.
    private readonly record struct PushClaim(Guid Id, bool Fresh, bool Unknown);

    // A claimed row with what its push needs; Text is null when the type or
    // the texts are gone.
    private sealed record PushJob(
        NotificationPushRecord Row,
        NotificationRecord? Notification,
        NotificationType? Type,
        bool Read,
        bool Off,
        (string Title, string? Text)? Text,
        bool Unknown
    )
    {
        // Only for a job that Ending lets through.
        public AuthenticationSubject Subject =>
            new(Row.SubjectAuthority!, Row.SubjectUserId!.Value);

        public override string ToString() => "[push job]";
    }

    // The next state of a claimed row. Pending, or PendingUrgent, is a retry at
    // DueUtcTicks.
    private sealed record PushEnd(
        PushJob Job,
        NotificationPushState State,
        string? Reason = null
    )
    {
        public long DueUtcTicks { get; init; }

        public InboxPushDevice? Device { get; init; }

        public override string ToString() => "[push end]";
    }
}
