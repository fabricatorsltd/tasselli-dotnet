using System.Diagnostics;
using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Notifications;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

// Asks for the removal of the pushes of a notification that was withdrawn or
// that its person removed. One that was sent waits for its removal at once;
// one that is being sent gets a mark, which the end of its send reads under the
// guard of its own statement, so no order of the two loses the removal. One not
// sent yet is skipped by its own send.
internal static class NotificationPushRemoval
{
    // How long a removal is asked for and tried, and waits for a phone that is
    // off.
    public static readonly TimeSpan Life = TimeSpan.FromDays(1);

    internal const int Page = 200;

    // For one person, on every device. What is asked for leaves the search, so
    // it can stop anywhere and be called again.
    public static async Task<int> RequestAsync(
        DbContext context,
        string subjectKey,
        Guid notificationId,
        long now,
        CancellationToken cancellationToken
    )
    {
        int total = 0;
        while (true)
        {
            Guid[] page = await context
                .Set<NotificationPushRecord>()
                .Where(row =>
                    row.SubjectKey == subjectKey
                    && row.NotificationId == notificationId
                )
                .Where(Open(now))
                .OrderBy(row => row.Id)
                .Select(row => row.Id)
                .Take(Page)
                .ToArrayAsync(cancellationToken);
            total += await RequestAsync(context, page, now, cancellationToken);
            if (page.Length < Page)
            {
                return total;
            }
        }
    }

    // One page of a delivery, in the order of its unique index, which the next
    // page goes on from. Returns where it stopped, or null after the last one.
    public static async Task<Position?> RequestPageAsync(
        DbContext context,
        Guid deliveryId,
        Position? after,
        long now,
        CancellationToken cancellationToken
    )
    {
        IQueryable<NotificationPushRecord> rows = context
            .Set<NotificationPushRecord>()
            .Where(row => row.DeliveryId == deliveryId)
            .Where(Open(now));
        if (after is { } last)
        {
            string subject = last.SubjectKey;
            string device = last.DeviceHash;
            rows = rows.Where(row =>
                row.SubjectKey.CompareTo(subject) >= 0
                && (
                    row.SubjectKey != subject
                    || row.DeviceHash.CompareTo(device) > 0
                )
            );
        }
        var page = await rows.OrderBy(row => row.SubjectKey)
            .ThenBy(row => row.DeviceHash)
            .Select(row => new
            {
                row.Id,
                row.SubjectKey,
                row.DeviceHash,
            })
            .Take(Page)
            .ToArrayAsync(cancellationToken);
        await RequestAsync(
            context,
            [.. page.Select(row => row.Id)],
            now,
            cancellationToken
        );
        return page.Length < Page
            ? null
            : new(page[^1].SubjectKey, page[^1].DeviceHash);
    }

    // One that ended holds its notification for a while too, so that none is let
    // go between two statements of a purge, which would leave rows behind.
    // Bounded by the age of the removal, so that one nobody sends holds no
    // notification for ever. A push with a request that was not marked yet can
    // be past its own end, and is waited for as long as a removal lives.
    public static IQueryable<NotificationRecord> WithoutWaiting(
        DbContext context,
        IQueryable<NotificationRecord> notifications,
        long now,
        long recent
    )
    {
        long unmarked = now - Life.Ticks;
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
                        push.State == NotificationPushState.Leased
                            && push.ExpiresUtcTicks > unmarked
                        || (
                            push.State == NotificationPushState.Removing
                            || push.State == NotificationPushState.RemovalLeased
                            || push.DueUtcTicks > recent
                        )
                            && push.ExpiresUtcTicks > now
                    )
                )
            )
        );
    }

    // What still has to be asked for.
    private static Expression<Func<NotificationPushRecord, bool>> Open(
        long now
    ) =>
        row =>
            row.State == NotificationPushState.Leased && !row.RemovalRequested
            || row.State == NotificationPushState.Sent
                && row.SubjectUserId != null
                && row.ExpiresUtcTicks > now;

    // One statement for each row, by primary key. It never holds two rows, so an
    // erasure or another request for the same devices cannot end in a deadlock
    // with it, and the claims and marks of the pushes wait for one row at most.
    private static async Task<int> RequestAsync(
        DbContext context,
        Guid[] ids,
        long now,
        CancellationToken cancellationToken
    )
    {
        long expires = now + Life.Ticks;
        int total = 0;
        foreach (Guid id in ids)
        {
            total += await context
                .Set<NotificationPushRecord>()
                .Where(row => row.Id == id)
                .Where(Open(now))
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
        return total;
    }

    internal readonly record struct Position(
        string SubjectKey,
        string DeviceHash
    )
    {
        public override string ToString() => "[push position]";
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
            bool asked = await AskWithdrawnAsync(
                context,
                database.Index,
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
                return asked;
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

    // Asks for the removals of the withdrawn notifications, one page of each in
    // a pass, so that a large group holds neither another withdrawal nor the
    // removals that are due. The realtime row of the withdrawal carries the
    // work: once its notice is done with it is Leased until the last page. One
    // that fails goes behind the others and is tried again until the withdrawal
    // is a day old; then the purge takes it. Returns whether a page went well.
    private async Task<bool> AskWithdrawnAsync(
        DbContext context,
        short index,
        CancellationToken cancellationToken
    )
    {
        if (!NotificationWithdrawal.IsMapped(context))
        {
            return false;
        }
        List<RemovalWalk>? walks;
        lock (_gate)
        {
            _walks.Remove(index, out walks);
        }
        walks ??= [];
        try
        {
            await ClaimWalksAsync(context, walks, cancellationToken);
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            PushError(index, error);
        }
        bool found = false;
        var open = new List<RemovalWalk>();
        foreach (RemovalWalk walk in walks)
        {
            try
            {
                if (await WalkAsync(context, walk, cancellationToken))
                {
                    open.Add(walk);
                }
                found = true;
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                PushError(index, error);
                await LetGoAsync(context, index, walk, cancellationToken);
            }
        }
        if (open.Count > 0)
        {
            lock (_gate)
            {
                _walks[index] = open;
            }
        }
        return found;
    }

    private async Task ClaimWalksAsync(
        DbContext context,
        List<RemovalWalk> walks,
        CancellationToken cancellationToken
    )
    {
        if (walks.Count >= RemovalPlaces)
        {
            return;
        }
        long now = Now();
        long oldest = now - NotificationPushRemoval.Life.Ticks;
        IQueryable<NotificationDeliveryRecord> due = context
            .Set<NotificationDeliveryRecord>()
            .Where(row =>
                row.Channel == NotificationDeliveryChannel.Realtime
                && row.State == NotificationDeliveryState.Leased
                && row.LeaseExpiresUtcTicks <= now
                && row.DueUtcTicks > oldest
            );
        var found = await due.OrderBy(row => row.LeaseExpiresUtcTicks)
            .ThenBy(row => row.Id)
            .Select(row => new { row.Id, row.NotificationId })
            .Take(RemovalPlaces - walks.Count)
            .ToArrayAsync(cancellationToken);
        foreach (var item in found)
        {
            var token = Guid.NewGuid();
            long until = Now() + _options.Lease.Ticks;
            if (
                await due.Where(row => row.Id == item.Id)
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(row => row.LeaseToken, token)
                                .SetProperty(
                                    row => row.LeaseExpiresUtcTicks,
                                    until
                                ),
                        cancellationToken
                    ) == 1
            )
            {
                walks.Add(
                    new(
                        new(
                            item.Id,
                            token,
                            NotificationDeliveryChannel.Realtime
                        ),
                        item.NotificationId
                    )
                );
            }
        }
    }

    // One page. Returns whether there can be more. Two that walk the same
    // pushes, after a lost lease, do no harm.
    private async Task<bool> WalkAsync(
        DbContext context,
        RemovalWalk walk,
        CancellationToken cancellationToken
    )
    {
        walk.Pushes ??= await context
            .Set<NotificationDeliveryRecord>()
            .Where(row =>
                row.NotificationId == walk.NotificationId
                && row.Channel == NotificationDeliveryChannel.Push
            )
            .Select(row => (Guid?)row.Id)
            .FirstOrDefaultAsync(cancellationToken);
        walk.After = walk.Pushes is { } pushes
            ? await NotificationPushRemoval.RequestPageAsync(
                context,
                pushes,
                walk.After,
                Now(),
                cancellationToken
            )
            : null;
        bool more = walk.After is not null;
        bool held = more
            ? await RenewAsync(context, walk.Lease, null, cancellationToken)
            : await FinishAsync(
                context,
                walk.Lease,
                NotificationDeliveryState.Done,
                null,
                cancellationToken
            );
        if (!held)
        {
            NotificationTelemetry.PushLeasesLost.Add(1);
        }
        return more && held;
    }

    // Due again after a moment, from the start. When this fails too, its lease
    // ends by itself.
    private async Task LetGoAsync(
        DbContext context,
        short index,
        RemovalWalk walk,
        CancellationToken cancellationToken
    )
    {
        long until = Now() + PushBackoff.Ticks;
        try
        {
            await context
                .Set<NotificationDeliveryRecord>()
                .Where(row =>
                    row.Id == walk.Lease.Id
                    && row.LeaseToken == walk.Lease.Token
                    && row.State == NotificationDeliveryState.Leased
                )
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            until
                        ),
                    cancellationToken
                );
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            PushError(index, error);
        }
    }

    // The mark of a push that left or can have left, while nobody asked for its
    // removal. It keeps the subject, which a removal needs. One that waits for
    // another try stays Leased until then, so that its next claim is a takeover
    // again: that the first send can have arrived is not forgotten.
    private async Task<bool> MarkRemovableAsync(
        IQueryable<NotificationPushRecord> held,
        PushEnd end
    )
    {
        held = held.Where(row => !row.RemovalRequested);
        if (IsRetry(end.State))
        {
            long due = end.DueUtcTicks;
            return await held.ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.LeaseToken, (Guid?)null)
                            .SetProperty(row => row.LeaseExpiresUtcTicks, due),
                    CancellationToken.None
                ) == 1;
        }
        long now = Now();
        return await EndAsync(
            held,
            NotificationPushState.Sent,
            now,
            now + _options.PushRemovalWindow.Ticks
        );
    }

    // The same once somebody asked. From here on the attempts count the
    // removal.
    private async Task<bool> MarkRemovingAsync(
        IQueryable<NotificationPushRecord> held
    )
    {
        long now = Now();
        return await EndAsync(
            held.Where(row => row.RemovalRequested),
            NotificationPushState.Removing,
            now,
            now + NotificationPushRemoval.Life.Ticks
        );
    }

    // Drops the locale, which no removal needs.
    private static async Task<bool> EndAsync(
        IQueryable<NotificationPushRecord> held,
        NotificationPushState state,
        long now,
        long expires
    ) =>
        await held.ExecuteUpdateAsync(
            update =>
                update
                    .SetProperty(row => row.State, state)
                    .SetProperty(row => row.ExpiresUtcTicks, expires)
                    .SetProperty(
                        row => row.Attempts,
                        row =>
                            state == NotificationPushState.Removing
                                ? 0
                                : row.Attempts
                    )
                    .SetProperty(row => row.DueUtcTicks, now)
                    .SetProperty(row => row.Locale, (string?)null)
                    .SetProperty(row => row.LeaseToken, (Guid?)null)
                    .SetProperty(row => row.LeaseExpiresUtcTicks, (long?)null),
            CancellationToken.None
        ) == 1;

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

    // The request for one withdrawal. Pushes is the delivery they hang from, and
    // After where the last page stopped.
    private sealed record RemovalWalk(Lease Lease, Guid NotificationId)
    {
        public Guid? Pushes { get; set; }

        public NotificationPushRemoval.Position? After { get; set; }

        public override string ToString() => "[removal walk]";
    }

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
