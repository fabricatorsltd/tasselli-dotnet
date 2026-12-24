using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// CollapsePending(): the deliveries of a type that waited when another one of
// the same subscription left end with its 2xx. A failure here leaves them
// waiting, so it costs a spare request and never a signal.
internal sealed partial class WebhookWorker
{
    internal const int CollapseLimit = 1000;

    // A test seam: runs before the transaction of each page.
    internal Func<Task>? CollapsePageStarting { get; set; }

    // Every waiting delivery of the type, whatever its due time, except the one
    // being sent and the tests.
    internal static IQueryable<Guid> Waiting(
        DbContext context,
        string scope,
        Guid subscription,
        Guid sending,
        string type
    ) =>
        (
            from delivery in context.Set<WebhookDeliveryRecord>()
            join message in context.Set<WebhookMessageRecord>()
                on delivery.MessageId equals message.Id
            where
                delivery.SubscriptionId == subscription
                && delivery.Scope == scope
                && delivery.State == WebhookDeliveryState.Pending
                && !delivery.Ping
                && delivery.Id != sending
                && message.Scope == scope
                && message.Type == type
            orderby delivery.DueUtcTicks, delivery.Id
            select delivery.Id
        ).Take(CollapseLimit);

    // Empty when the store fails or does not answer within the budget: the
    // delivery is sent all the same. The read runs apart, so one that ignores
    // its token is abandoned.
    private async Task<Guid[]> WaitingAsync(
        WebhookDeliveryRecord row,
        string type
    )
    {
        using var budget = new CancellationTokenSource(
            CollapseBudget,
            runtime.Clock
        );
        CancellationToken cancel = budget.Token;
        try
        {
            return await Task.Run(
                    async () =>
                    {
                        await using DbContext context = await OpenAsync(cancel);
                        return await Waiting(
                                context,
                                row.Scope,
                                row.SubscriptionId,
                                row.Id,
                                type
                            )
                            .ToArrayAsync(cancel);
                    },
                    CancellationToken.None
                )
                .WaitAsync(cancel);
        }
        catch (Exception error)
        {
            runtime.Logger.LogWarning(
                "The read of the deliveries that webhook delivery {DeliveryId} of subscription {SubscriptionId} on database {Index} can collapse failed with {ErrorType}.",
                row.Id,
                row.SubscriptionId,
                database.Index,
                error.GetType().Name
            );
            return [];
        }
    }

    // Each page commits on its own; the first that fails or finds another URL
    // is the last. Nothing here changes the result of the delivery sent.
    private async Task CollapseAsync(
        WebhookDeliveryRecord row,
        long urlChanged,
        Guid[] waiting
    )
    {
        try
        {
            foreach (Guid[] ids in waiting.Chunk(StepPage))
            {
                if (CollapsePageStarting is { } starting)
                {
                    await starting();
                }
                int? ended = await CollapsePageAsync(row, urlChanged, ids);
                if (ended is not { } count)
                {
                    return;
                }
                Completed(count, WebhookDeliveryEndReason.Collapsed);
            }
        }
        catch (Exception error)
        {
            runtime.Logger.LogWarning(
                "Collapsing the deliveries that waited behind webhook delivery {DeliveryId} of subscription {SubscriptionId} on database {Index} failed with {ErrorType}.",
                row.Id,
                row.SubscriptionId,
                database.Index,
                error.GetType().Name
            );
        }
    }

    // The subscription row is locked first, as in every change of several
    // deliveries, with an update that changes nothing. Null when the
    // subscription is gone or has another URL than the one the POST used.
    private async Task<int?> CollapsePageAsync(
        WebhookDeliveryRecord row,
        long urlChanged,
        Guid[] ids
    )
    {
        long now = Now();
        using var timeout = new CancellationTokenSource(
            MarkTimeout,
            runtime.Clock
        );
        CancellationToken cancel = timeout.Token;
        await using DbContext context = await OpenAsync(cancel);
        context.Database.AutoSavepointsEnabled = false;
        return await WebhookStrategy.RunAsync<int?>(context, async () =>
        {
            context.ChangeTracker.Clear();
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync(cancel);
            int locked = await context
                .Set<WebhookSubscriptionRecord>()
                .Where(item =>
                    item.Id == row.SubscriptionId
                    && item.Scope == row.Scope
                    && item.UrlChangedUtcTicks == urlChanged
                )
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            item => item.Version,
                            item => item.Version
                        ),
                    cancel
                );
            if (locked != 1)
            {
                await transaction.RollbackAsync(cancel);
                return null;
            }
            int ended = await context
                .Set<WebhookDeliveryRecord>()
                .Where(item =>
                    ids.Contains(item.Id)
                    && item.State == WebhookDeliveryState.Pending
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                item => item.State,
                                WebhookDeliveryState.Delivered
                            )
                            .SetProperty(
                                item => item.EndReason,
                                (WebhookDeliveryEndReason?)
                                    WebhookDeliveryEndReason.Collapsed
                            )
                            .SetProperty(
                                item => item.CompletedUtcTicks,
                                (long?)now
                            ),
                    cancel
                );
            await transaction.CommitAsync(cancel);
            return ended;
        });
    }
}
