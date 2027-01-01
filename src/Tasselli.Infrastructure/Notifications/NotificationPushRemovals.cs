using System.Diagnostics;
using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Notifications;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

// Asks for the removal of the pushes of a notification that was withdrawn or
// that its person removed. One that was sent waits for its removal at once;
// one that is being sent gets a mark, which the end of its send reads in the
// same statement that writes it, so no order of the two loses the removal. One
// not sent yet is skipped by its own send.
internal static class NotificationPushRemoval
{
    // How long a removal is tried, and waits for a phone that is off.
    public static readonly TimeSpan Life = TimeSpan.FromDays(1);

    // For everyone who got it. The unique index leads from the deliveries.
    public static Task<int> RequestAsync(
        DbContext context,
        Guid notificationId,
        long now,
        CancellationToken cancellationToken
    )
    {
        IQueryable<NotificationDeliveryRecord> deliveries = context
            .Set<NotificationDeliveryRecord>()
            .Where(item =>
                item.NotificationId == notificationId
                && item.Channel == NotificationDeliveryChannel.Push
            );
        return RequestAsync(
            context
                .Set<NotificationPushRecord>()
                .Where(row =>
                    deliveries.Any(item => item.Id == row.DeliveryId)
                ),
            now,
            cancellationToken
        );
    }

    // For one person, on every device.
    public static Task<int> RequestAsync(
        DbContext context,
        string subjectKey,
        Guid notificationId,
        long now,
        CancellationToken cancellationToken
    ) =>
        RequestAsync(
            context
                .Set<NotificationPushRecord>()
                .Where(row =>
                    row.SubjectKey == subjectKey
                    && row.NotificationId == notificationId
                ),
            now,
            cancellationToken
        );

    // One that ended holds its notification for a while too, so that none is let
    // go between two statements of a purge, which would leave rows behind.
    // Bounded by the age of the removal, so that one nobody sends holds no
    // notification for ever.
    public static IQueryable<NotificationRecord> WithoutWaiting(
        DbContext context,
        IQueryable<NotificationRecord> notifications,
        long now,
        long recent
    )
    {
        IQueryable<NotificationDeliveryRecord> deliveries =
            context.Set<NotificationDeliveryRecord>();
        IQueryable<NotificationPushRecord> pushes =
            context.Set<NotificationPushRecord>();
        return notifications.Where(row =>
            !deliveries.Any(item =>
                item.NotificationId == row.Id
                && item.Channel == NotificationDeliveryChannel.Push
                && pushes.Any(push =>
                    push.DeliveryId == item.Id
                    && push.RemovalRequested
                    && (
                        push.State == NotificationPushState.Removing
                        || push.State == NotificationPushState.RemovalLeased
                        || push.DueUtcTicks > recent
                    )
                    && push.ExpiresUtcTicks > now
                )
            )
        );
    }

    private static Task<int> RequestAsync(
        IQueryable<NotificationPushRecord> pushes,
        long now,
        CancellationToken cancellationToken
    )
    {
        long expires = now + Life.Ticks;
        return pushes
            .Where(row =>
                row.State == NotificationPushState.Leased
                || row.State == NotificationPushState.Sent
                    && row.SubjectUserId != null
                    && row.ExpiresUtcTicks > now
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.RemovalRequested, true)
                        .SetProperty(
                            row => row.State,
                            row =>
                                row.State == NotificationPushState.Sent
                                    ? NotificationPushState.Removing
                                    : row.State
                        )
                        .SetProperty(
                            row => row.Attempts,
                            row =>
                                row.State == NotificationPushState.Sent
                                    ? 0
                                    : row.Attempts
                        )
                        .SetProperty(
                            row => row.DueUtcTicks,
                            row =>
                                row.State == NotificationPushState.Sent
                                    ? now
                                    : row.DueUtcTicks
                        )
                        .SetProperty(
                            row => row.ExpiresUtcTicks,
                            row =>
                                row.State == NotificationPushState.Sent
                                    ? expires
                                    : row.ExpiresUtcTicks
                        ),
                cancellationToken
            );
    }
}

// Sends the removals, in a loop of its own with its own places, so that they
// never hold a push. They take the steps of a push without the questions about
// what the person may see: a removal shows nothing, and who lost the right or
// turned the push off wants it too.
internal sealed partial class NotificationDispatcher
{
    // Claimed and sent together; the next ones wait for all of them.
    internal const int RemovalPlaces = 10;

    internal async ValueTask<bool> SendRemovalsAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        Activity? activity = null;
        try
        {
            await using DbContext context = await _router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            );
            var token = Guid.NewGuid();
            List<Guid> claimed = await ClaimRemovalsAsync(
                context,
                token,
                cancellationToken
            );
            if (claimed.Count == 0)
            {
                return false;
            }
            activity = NotificationActivities.Source.StartActivity(
                NotificationActivities.PushRemoval
            );
            int sent = await SendClaimedRemovalsAsync(
                context,
                database.Index,
                token,
                claimed,
                cancellationToken
            );
            activity?.SetTag("tasselli.notifications.claimed", claimed.Count);
            activity?.SetTag("tasselli.notifications.sent", sent);
            return true;
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            NotificationActivities.Fail(activity, error);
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

    // For a withdrawn notification. False when it failed, which is counted and
    // logged here: realtime and mail go on.
    private async Task<bool> TryRequestRemovalsAsync(
        DbContext context,
        short index,
        Guid notificationId,
        long now,
        CancellationToken cancellationToken
    )
    {
        if (PushRemovals is null || !NotificationModel.MapsPush(context))
        {
            return true;
        }
        try
        {
            if (
                await NotificationPushRemoval.RequestAsync(
                    context,
                    notificationId,
                    now,
                    cancellationToken
                ) > 0
            )
            {
                PushRemovals.Hint(index);
            }
            return true;
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            PushError(index, error);
            return false;
        }
    }

    // The mark of a push that left. It keeps the subject, which its removal
    // needs, and drops the locale, which it does not.
    private async Task<bool> MarkSentAsync(
        IQueryable<NotificationPushRecord> held,
        long now
    )
    {
        long window = now + _options.PushRemovalWindow.Ticks;
        long removal = now + NotificationPushRemoval.Life.Ticks;
        return await held.ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            row => row.State,
                            row =>
                                row.RemovalRequested
                                    ? NotificationPushState.Removing
                                    : NotificationPushState.Sent
                        )
                        .SetProperty(
                            row => row.ExpiresUtcTicks,
                            row => row.RemovalRequested ? removal : window
                        )
                        // From here on they count the removal.
                        .SetProperty(
                            row => row.Attempts,
                            row => row.RemovalRequested ? 0 : row.Attempts
                        )
                        .SetProperty(row => row.DueUtcTicks, now)
                        .SetProperty(row => row.Locale, (string?)null)
                        .SetProperty(row => row.LeaseToken, (Guid?)null)
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            (long?)null
                        ),
                CancellationToken.None
            ) == 1;
    }

    private async Task<List<Guid>> ClaimRemovalsAsync(
        DbContext context,
        Guid token,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        IQueryable<NotificationPushRecord> set = context
            .Set<NotificationPushRecord>()
            .AsNoTracking();
        Expression<Func<NotificationPushRecord, bool>> ended = row =>
            row.State == NotificationPushState.RemovalLeased
            && row.LeaseExpiresUtcTicks <= now;
        Expression<Func<NotificationPushRecord, bool>> due = row =>
            row.State == NotificationPushState.Removing
            && row.DueUtcTicks <= now;
        var claimed = new List<Guid>();
        await TakeAsync(
            set.Where(ended).OrderBy(row => row.LeaseExpiresUtcTicks),
            ended
        );
        if (claimed.Count < RemovalPlaces)
        {
            await TakeAsync(
                set.Where(due)
                    .OrderBy(row => row.DueUtcTicks)
                    .ThenBy(row => row.Id),
                due
            );
        }
        return claimed;

        async Task TakeAsync(
            IQueryable<NotificationPushRecord> rows,
            Expression<Func<NotificationPushRecord, bool>> still
        )
        {
            foreach (
                Guid id in await rows.Select(row => row.Id)
                    .Take(RemovalPlaces - claimed.Count)
                    .ToArrayAsync(cancellationToken)
            )
            {
                long until = Now() + _options.Lease.Ticks;
                int changed = await set.Where(row => row.Id == id)
                    .Where(still)
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.State,
                                    NotificationPushState.RemovalLeased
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
                    claimed.Add(id);
                }
            }
        }
    }

    private async Task<int> SendClaimedRemovalsAsync(
        DbContext context,
        short index,
        Guid token,
        List<Guid> claimed,
        CancellationToken cancellationToken
    )
    {
        var rows = await (
            from push in context
                .Set<NotificationPushRecord>()
                .AsNoTracking()
                .Where(
                    EfNotificationInbox.In<NotificationPushRecord, Guid>(
                        row => row.Id,
                        claimed
                    )
                )
            where
                push.LeaseToken == token
                && push.State == NotificationPushState.RemovalLeased
            join source in context.Set<NotificationRecord>().AsNoTracking()
                on push.NotificationId equals source.Id
                into sources
            from notification in sources.DefaultIfEmpty()
            select new
            {
                Push = push,
                Scope = (string?)notification.Scope,
                Type = (string?)notification.Type,
            }
        ).ToArrayAsync(cancellationToken);
        int sent = 0;
        var gone = new List<(string Scope, InboxPushDevice Device)>();
        await foreach (
            Task<RemovalEnd?> task in Task.WhenEach(
                rows.Select(row =>
                    RunRemovalAsync(
                        index,
                        new(row.Push, row.Scope, row.Type),
                        cancellationToken
                    )
                )
            )
        )
        {
            // Null when the host stops: the lease ends and it is tried again.
            if (
                await task is not { } end
                || !await TryMarkRemovalAsync(context, index, token, end)
            )
            {
                continue;
            }
            sent += end.State == NotificationPushState.Removed ? 1 : 0;
            if (end.Device is { } device)
            {
                gone.Add((end.Job.Scope!, device));
            }
        }
        await Task.WhenAll(
            gone.Distinct()
                .Select(item =>
                    ForgetAsync(
                        index,
                        item.Scope,
                        item.Device,
                        cancellationToken
                    )
                )
        );
        return sent;
    }

    // It never throws; null means that the host stops.
    private async Task<RemovalEnd?> RunRemovalAsync(
        short index,
        RemovalJob job,
        CancellationToken cancellationToken
    )
    {
        NotificationPushRecord row = job.Row;
        if (row.Attempts > MaxAttempts)
        {
            return new(job, NotificationPushState.Failed);
        }
        if (row.ExpiresUtcTicks <= Now())
        {
            return new(job, NotificationPushState.Dropped);
        }
        if (
            job.Scope is null
            || job.Type is null
            || row.SubjectAuthority is null
            || row.SubjectUserId is null
        )
        {
            return new(job, NotificationPushState.Skipped);
        }
        try
        {
            await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken
            );
            timeout.CancelAfter(_options.PushTimeout);
            return await AskRemovalAsync(
                    scope.ServiceProvider,
                    job,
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
            return AgainRemoval(job, null);
        }
    }

    private async Task<RemovalEnd> AskRemovalAsync(
        IServiceProvider services,
        RemovalJob job,
        CancellationToken cancellationToken
    )
    {
        NotificationPushRecord row = job.Row;
        // A phone the person no longer has gets nothing, as for a push.
        InboxPushDevice? device = await DeviceAsync(
            services,
            job.Scope!,
            new(row.SubjectAuthority!, row.SubjectUserId!.Value),
            row.DeviceHash,
            cancellationToken
        );
        if (device is null)
        {
            return new(job, NotificationPushState.Skipped);
        }
        InboxPushResult result = await services
            .GetRequiredService<IInboxPushSender>()
            .RemoveAsync(
                new(job.Scope!, device.Device, row.NotificationId, job.Type!)
                {
                    ExpiresAt = new(row.ExpiresUtcTicks, TimeSpan.Zero),
                },
                cancellationToken
            );
        return result.Outcome switch
        {
            InboxPushOutcome.Sent => new(job, NotificationPushState.Removed),
            InboxPushOutcome.Gone => new(job, NotificationPushState.Gone)
            {
                Device = device,
            },
            InboxPushOutcome.Retry => AgainRemoval(job, result.RetryAfter),
            _ => new(job, NotificationPushState.Refused),
        };
    }

    private RemovalEnd AgainRemoval(RemovalJob job, TimeSpan? retryAfter)
    {
        (NotificationPushState state, long due) = Next(
            job.Row,
            retryAfter,
            NotificationPushState.Removing
        );
        return new(job, state) { DueUtcTicks = due };
    }

    private async Task<bool> TryMarkRemovalAsync(
        DbContext context,
        short index,
        Guid token,
        RemovalEnd end
    )
    {
        NotificationPushRecord row = end.Job.Row;
        Guid id = row.Id;
        NotificationPushState state = end.State;
        bool again = state == NotificationPushState.Removing;
        long due = again ? end.DueUtcTicks : Now();
        string? authority = again ? row.SubjectAuthority : null;
        Guid? user = again ? row.SubjectUserId : null;
        try
        {
            int marked = await context
                .Set<NotificationPushRecord>()
                .Where(item =>
                    item.Id == id
                    && item.LeaseToken == token
                    && item.State == NotificationPushState.RemovalLeased
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(item => item.State, state)
                            .SetProperty(item => item.DueUtcTicks, due)
                            .SetProperty(item => item.LeaseToken, (Guid?)null)
                            .SetProperty(
                                item => item.LeaseExpiresUtcTicks,
                                (long?)null
                            )
                            .SetProperty(
                                item => item.SubjectAuthority,
                                authority
                            )
                            .SetProperty(item => item.SubjectUserId, user),
                    CancellationToken.None
                );
            if (marked == 1)
            {
                NotificationTelemetry.PushRemovals.Add(
                    1,
                    Tag("outcome", Outcome(state))
                );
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

    private static string Outcome(NotificationPushState state) =>
        state switch
        {
            NotificationPushState.Removed => "sent",
            NotificationPushState.Removing => "retried",
            NotificationPushState.Skipped => "skipped",
            NotificationPushState.Dropped => "dropped",
            NotificationPushState.Gone => "gone",
            NotificationPushState.Refused => "refused",
            _ => "failed",
        };

    // Scope and Type are null when the notification is gone.
    private sealed record RemovalJob(
        NotificationPushRecord Row,
        string? Scope,
        string? Type
    )
    {
        public override string ToString() => "[removal job]";
    }

    // Device is set when it is gone.
    private sealed record RemovalEnd(
        RemovalJob Job,
        NotificationPushState State
    )
    {
        public long DueUtcTicks { get; init; }

        public InboxPushDevice? Device { get; init; }

        public override string ToString() => "[removal end]";
    }
}
