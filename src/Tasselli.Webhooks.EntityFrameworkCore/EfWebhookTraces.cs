using Microsoft.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// The search by the trace id of the request, inside one scope.
internal sealed partial class EfWebhookSubscriptions : IWebhookTraceReader
{
    private const int MaximumTraceMatches = 100;

    async Task<IReadOnlyList<WebhookTraceMatch>> IWebhookTraceReader.FindAsync(
        string scope,
        string traceId,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrEmpty(traceId);
        (DbContext context, _) = await OpenAsync(scope, cancellationToken);
        await using (context)
        {
            QueuedTraceId.Require<WebhookMessageRecord>(
                context,
                nameof(
                    WebhookModelBuilderExtensions.ApplyTasselliWebhookTraceId
                )
            );
            var rows = await (
                from message in context.Set<WebhookMessageRecord>()
                where
                    message.Scope == scope
                    && EF.Property<string?>(message, QueuedTraceId.Column)
                        == traceId
                join delivery in context.Set<WebhookDeliveryRecord>()
                    on new { MessageId = message.Id, message.Scope } equals new
                    {
                        delivery.MessageId,
                        delivery.Scope,
                    }
                    into deliveries
                from delivery in deliveries.DefaultIfEmpty()
                orderby message.CreatedUtcTicks descending, message.Id, delivery.SubscriptionId
                select new
                {
                    message.Id,
                    message.Scope,
                    message.Type,
                    message.CreatedUtcTicks,
                    SubscriptionId = (Guid?)delivery.SubscriptionId,
                    DeliveryId = (Guid?)delivery.Id,
                }
            )
                .Take(MaximumTraceMatches)
                .ToArrayAsync(cancellationToken);
            return
            [
                .. rows.Where(row => WebhookScopes.Same(row.Scope, scope))
                    .Select(row => new WebhookTraceMatch(
                        row.Id,
                        row.Type,
                        new DateTimeOffset(row.CreatedUtcTicks, TimeSpan.Zero),
                        row.SubscriptionId,
                        row.DeliveryId
                    )),
            ];
        }
    }
}
