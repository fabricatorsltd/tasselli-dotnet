using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;

namespace Tasselli.Infrastructure.Notifications;

// What the dispatcher does for a withdrawn notification, once its withdrawal
// is committed: the fan-out of its mail stops, and the mail that waits in the
// outbox is taken back. The row of the notice to the inboxes then asks for the
// removal of the pushes that were sent. The inbox, the digest and the push
// leave it out by themselves, since it expired.
internal sealed partial class NotificationDispatcher
{
    // How long the purge leaves a withdrawn notification after its last
    // delivery, and any other after its end: a withdrawal that read it
    // meanwhile can still save.
    private static readonly TimeSpan WithdrawnRetention = TimeSpan.FromHours(1);

    // The notifications that the purge may delete once they expired: not a
    // withdrawn one that still has to tell the inboxes or to take back mail, and
    // none while one of its pushes waits to be taken off a device. That these
    // are asked for is waited for as long as a removal lives.
    private static IQueryable<NotificationRecord> Ended(
        DbContext context,
        long now
    )
    {
        IQueryable<NotificationRecord> notifications =
            context.Set<NotificationRecord>();
        if (NotificationModel.MapsPush(context))
        {
            notifications = NotificationPushRemoval.WithoutWaiting(
                context,
                notifications,
                now,
                now - WithdrawnRetention.Ticks
            );
        }
        if (!NotificationWithdrawal.IsMapped(context))
        {
            return notifications;
        }
        long recent = now - WithdrawnRetention.Ticks;
        long asking = now - NotificationPushRemoval.Life.Ticks;
        IQueryable<NotificationDeliveryRecord> deliveries =
            context.Set<NotificationDeliveryRecord>();
        return notifications.Where(row =>
            row.ExpiresUtcTicks > row.CreatedUtcTicks
                && row.ExpiresUtcTicks <= recent
            || row.ExpiresUtcTicks <= row.CreatedUtcTicks
                && !deliveries.Any(item =>
                    item.NotificationId == row.Id
                    && item.Channel != NotificationDeliveryChannel.Push
                    && (
                        item.State == NotificationDeliveryState.Pending
                        || item.State == NotificationDeliveryState.Leased
                            && (
                                item.Channel
                                    != NotificationDeliveryChannel.Realtime
                                || item.DueUtcTicks > asking
                            )
                        || item.DueUtcTicks > recent
                    )
                )
        );
    }

    // A host without the column asks nothing.
    private static async Task<bool> WithdrawnAsync(
        DbContext context,
        Guid id,
        CancellationToken cancellationToken
    ) =>
        NotificationWithdrawal.IsMapped(context)
        && !await context
            .Set<NotificationRecord>()
            .Where(row => row.Id == id)
            .AnyAsync(NotificationWithdrawal.Live, cancellationToken);

    // Takes back the immediate mails of the notification that the outbox did
    // not send yet, whichever delivery queued them, and ends this delivery. A
    // digest mail stays: it carries other notifications too. An outbox that
    // fails throws, and the delivery is tried again after its lease.
    private async Task<bool> EndWithdrawnMailAsync(
        IServiceProvider services,
        DbContext context,
        Lease lease,
        Guid notificationId,
        CancellationToken cancellationToken
    )
    {
        IQueryable<NotificationDeliveryRecord> deliveries = context
            .Set<NotificationDeliveryRecord>()
            .Where(row =>
                row.NotificationId == notificationId
                && row.Channel == NotificationDeliveryChannel.Mail
            );
        var queued = await context
            .Set<NotificationRecipientRecord>()
            .Where(row => deliveries.Any(item => item.Id == row.DeliveryId))
            .Where(row =>
                row.Mode == NotificationRecipientMode.Immediate
                && row.State == NotificationRecipientState.Done
                && row.MailItemId != null
            )
            .Select(row => new { row.Id, Mail = row.MailItemId!.Value })
            .ToArrayAsync(cancellationToken);
        IMailOutbox? outbox = services.GetService<IMailOutbox>();
        foreach (
            var batch in outbox is null ? [] : queued.Chunk(ImmediateBatch)
        )
        {
            if (!await RenewAsync(context, lease, null, cancellationToken))
            {
                NotificationTelemetry.LeasesLost.Add(1);
                return false;
            }
            foreach (var mail in batch)
            {
                try
                {
                    if (
                        !await outbox!.CancelAsync(mail.Mail, cancellationToken)
                    )
                    {
                        // Sent, or being sent now.
                        continue;
                    }
                }
                catch (NotSupportedException)
                {
                    return await FinishWithdrawnAsync();
                }
                NotificationTelemetry.MailCancelled.Add(1);
                Guid id = mail.Id;
                await context
                    .Set<NotificationRecipientRecord>()
                    .Where(row => row.Id == id)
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
                        cancellationToken
                    );
            }
        }
        return await FinishWithdrawnAsync();

        Task<bool> FinishWithdrawnAsync() =>
            FinishAsync(
                context,
                lease,
                NotificationDeliveryState.Dropped,
                null,
                cancellationToken
            );
    }
}
