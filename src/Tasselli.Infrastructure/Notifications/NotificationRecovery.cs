using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Recovery;

namespace Tasselli.Infrastructure.Notifications;

// Notification mail after a restore: in Production the deliveries and digests
// due by HoldUntil end, in a copy all of them. Rows end with the fields the
// dispatcher leaves. Every push that waits ends, whatever its due time: a
// retry can be due after HoldUntil, and an old push is worth nothing. So does
// every removal that waits; a push that was sent can be taken off its device
// only by a withdrawal or a removal after the restore, and never from a copy.
// The inbox and the realtime notices stay.
internal sealed class NotificationRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    TimeProvider clock
) : IRecoveryStep, IRecoveryTables
{
    public string Name => "tasselli.notifications";

    public RecoveryStage Stage => RecoveryStage.Outgoing;

    public async ValueTask<bool> AppliesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return context.Model.FindEntityType(typeof(NotificationDeliveryRecord))
            is not null;
    }

    public async ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return
        [
            .. new[]
            {
                typeof(NotificationDeliveryRecord),
                typeof(NotificationRecipientRecord),
                typeof(NotificationDigestRecord),
                typeof(NotificationPushRecord),
            }
                .Select(type =>
                    context
                        .Model.FindEntityType(type)
                        ?.GetSchemaQualifiedTableName()
                )
                .OfType<string>(),
        ];
    }

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await open(cancellationToken);
        bool copy = context.Request.Purpose == RecoveryPurpose.Copy;
        // The last instant there is: a host can map the ticks to a date.
        long hold = (
            copy ? DateTimeOffset.MaxValue : context.HoldUntil
        ).UtcTicks;
        long now = clock.GetUtcNow().UtcTicks;
        IQueryable<NotificationDeliveryRecord> deliveries = database
            .Set<NotificationDeliveryRecord>()
            .Where(row =>
                (
                    row.State == NotificationDeliveryState.Pending
                    || row.State == NotificationDeliveryState.Leased
                )
                && (
                    row.Channel == NotificationDeliveryChannel.Mail
                        && row.DueUtcTicks <= hold
                    || row.Channel == NotificationDeliveryChannel.Push
                )
            );
        IQueryable<NotificationDigestRecord> digests = database
            .Set<NotificationDigestRecord>()
            .Where(row =>
                (
                    row.State == NotificationDigestState.Pending
                    || row.State == NotificationDigestState.Leased
                )
                && row.DueUtcTicks <= hold
            );

        // Recipients go first: they are found through the due time of their
        // delivery, which ending the delivery overwrites.
        long recipients = await SkipRecipientsAsync(
            context,
            database,
            deliveries,
            digests,
            copy,
            cancellationToken
        );
        long dropped = await RecoveryWork.PagesAsync(
            context,
            token => deliveries.LongCountAsync(token),
            (size, token) =>
                deliveries
                    .OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(size)
                    .ToArrayAsync(token),
            (ids, token) =>
                deliveries
                    .Where(row => ids.Contains(row.Id))
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.State,
                                    NotificationDeliveryState.Dropped
                                )
                                .SetProperty(row => row.LeaseToken, (Guid?)null)
                                .SetProperty(
                                    row => row.LeaseExpiresUtcTicks,
                                    (long?)null
                                )
                                .SetProperty(
                                    row => row.SnapshotAddress,
                                    (string?)null
                                )
                                .SetProperty(row => row.Cursor, (string?)null)
                                .SetProperty(
                                    row => row.LastError,
                                    (string?)null
                                )
                                .SetProperty(row => row.DueUtcTicks, now),
                        token
                    ),
            cancellationToken
        );
        long skipped = await RecoveryWork.PagesAsync(
            context,
            token => digests.LongCountAsync(token),
            (size, token) =>
                digests
                    .OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(size)
                    .ToArrayAsync(token),
            (ids, token) =>
                digests
                    .Where(row => ids.Contains(row.Id))
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.State,
                                    NotificationDigestState.Skipped
                                )
                                .SetProperty(row => row.LeaseToken, (Guid?)null)
                                .SetProperty(
                                    row => row.LeaseExpiresUtcTicks,
                                    (long?)null
                                )
                                .SetProperty(row => row.MailItemId, (Guid?)null)
                                .SetProperty(
                                    row => row.LastError,
                                    (string?)null
                                )
                                .SetProperty(
                                    row => row.SubjectAuthority,
                                    (string?)null
                                )
                                .SetProperty(
                                    row => row.SubjectUserId,
                                    (Guid?)null
                                ),
                        token
                    ),
            cancellationToken
        );
        // A host without push keeps the report it had.
        return NotificationModel.MapsPush(database)
            ? RecoveryWork.Result(
                context,
                ("dropped", dropped),
                ("digests", skipped),
                ("recipients", recipients),
                (
                    "pushes",
                    await DropPushesAsync(
                        context,
                        database,
                        now,
                        copy,
                        cancellationToken
                    )
                )
            )
            : RecoveryWork.Result(
                context,
                ("dropped", dropped),
                ("digests", skipped),
                ("recipients", recipients)
            );
    }

    private static Task<long> DropPushesAsync(
        RecoveryContext context,
        DbContext database,
        long now,
        bool copy,
        CancellationToken cancellationToken
    )
    {
        IQueryable<NotificationRecord> notifications =
            database.Set<NotificationRecord>();
        IQueryable<NotificationPushRecord> waiting = database
            .Set<NotificationPushRecord>()
            .Where(row =>
                row.State == NotificationPushState.Pending
                || row.State == NotificationPushState.PendingUrgent
                || row.State == NotificationPushState.Leased
                || row.State == NotificationPushState.Removing
                || row.State == NotificationPushState.RemovalLeased
                // Withdrawn before the backup, and not marked yet.
                || row.State == NotificationPushState.Sent
                    && row.SubjectUserId != null
                    && (
                        copy
                        || notifications.Any(item =>
                            item.Id == row.NotificationId
                            && item.ExpiresUtcTicks <= item.CreatedUtcTicks
                        )
                    )
            );
        return RecoveryWork.PagesAsync(
            context,
            token => waiting.LongCountAsync(token),
            (size, token) =>
                waiting
                    .OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(size)
                    .ToArrayAsync(token),
            (ids, token) =>
                waiting
                    .Where(row => ids.Contains(row.Id))
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.State,
                                    row =>
                                        row.State == NotificationPushState.Sent
                                            ? NotificationPushState.Sent
                                            : NotificationPushState.Dropped
                                )
                                .SetProperty(row => row.DueUtcTicks, now)
                                .SetProperty(row => row.LeaseToken, (Guid?)null)
                                .SetProperty(
                                    row => row.LeaseExpiresUtcTicks,
                                    (long?)null
                                )
                                .SetProperty(
                                    row => row.SubjectAuthority,
                                    (string?)null
                                )
                                .SetProperty(
                                    row => row.SubjectUserId,
                                    (Guid?)null
                                ),
                        token
                    ),
            cancellationToken
        );
    }

    // A recipient waits for its digest when it has one, and for its delivery
    // when it has none: a later digest keeps what a dropped delivery gave it.
    private static Task<long> SkipRecipientsAsync(
        RecoveryContext context,
        DbContext database,
        IQueryable<NotificationDeliveryRecord> deliveries,
        IQueryable<NotificationDigestRecord> digests,
        bool copy,
        CancellationToken cancellationToken
    )
    {
        IQueryable<NotificationRecipientRecord> waiting = database
            .Set<NotificationRecipientRecord>()
            .Where(row => row.State == NotificationRecipientState.Pending);
        // A copy ends them all, those no delivery would still reach too.
        if (!copy)
        {
            waiting = waiting.Where(row =>
                row.DigestId == null
                    && deliveries.Any(item => item.Id == row.DeliveryId)
                || row.DigestId != null
                    && digests.Any(item => item.Id == row.DigestId)
            );
        }
        return RecoveryWork.PagesAsync(
            context,
            token => waiting.LongCountAsync(token),
            (size, token) =>
                waiting
                    .OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(size)
                    .ToArrayAsync(token),
            (ids, token) =>
                waiting
                    .Where(row => ids.Contains(row.Id))
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.State,
                                    NotificationRecipientState.Skipped
                                )
                                .SetProperty(
                                    row => row.MailItemId,
                                    (Guid?)null
                                ),
                        token
                    ),
            cancellationToken
        );
    }
}
