using System.Collections.Immutable;
using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Auditing;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// The maintenance of one database, every MaintenanceInterval: auto-disable and
// the failing notice, the end of rows that would wait forever, the expired
// secrets and the retention. A step that fails is logged and the next one
// still runs.
internal sealed partial class WebhookWorker
{
    private const int StepPage = 500;
    private const int StepPages = 20;

    public async Task MaintainAsync(CancellationToken cancellationToken)
    {
        ForgetGateWaits();
        if (_groupServed.Count > 0)
        {
            await StepAsync(
                () => ForgetGroupsAsync(cancellationToken),
                cancellationToken
            );
        }
        await StepAsync(
            () => DisableAsync(cancellationToken),
            cancellationToken
        );
        await StepAsync(() => WarnAsync(cancellationToken), cancellationToken);
        await StepAsync(
            () => EndDisabledAsync(cancellationToken),
            cancellationToken
        );
        await StepAsync(
            () => ExpireAsync(cancellationToken),
            cancellationToken
        );
        await StepAsync(
            () => DeleteSecretsAsync(cancellationToken),
            cancellationToken
        );
        await StepAsync(
            () => RetainAsync(cancellationToken),
            cancellationToken
        );
    }

    // Deletes the messages with everything that hangs from them, in the order
    // that leaves no orphan if a step fails: a rerun finds the rest.
    internal static async Task<int> DeleteMessagesAsync(
        DbContext context,
        string[] ids,
        CancellationToken cancellationToken
    )
    {
        await context
            .Set<WebhookAttemptRecord>()
            .Where(attempt =>
                context
                    .Set<WebhookDeliveryRecord>()
                    .Any(delivery =>
                        delivery.Id == attempt.DeliveryId
                        && ids.Contains(delivery.MessageId)
                    )
            )
            .ExecuteDeleteAsync(cancellationToken);
        await context
            .Set<WebhookDeliveryRecord>()
            .Where(delivery => ids.Contains(delivery.MessageId))
            .ExecuteDeleteAsync(cancellationToken);
        await context
            .Set<WebhookMessageSubjectRecord>()
            .Where(subject => ids.Contains(subject.MessageId))
            .ExecuteDeleteAsync(cancellationToken);
        return await context
            .Set<WebhookMessageRecord>()
            .Where(message => ids.Contains(message.Id))
            .ExecuteDeleteAsync(cancellationToken);
    }

    // The update repeats the condition the read found, so a 2xx or a person
    // that cleared the failure state in between leaves the row enabled.
    internal async Task DisableOneAsync(
        Guid id,
        WebhookDisableReason reason,
        long now,
        CancellationToken cancellationToken
    )
    {
        long failingBefore = now - Settings.DisableAfter.Ticks;
        long span = GoneSpan.Ticks;
        Expression<Func<WebhookSubscriptionRecord, bool>> condition = row =>
            row.FailingSinceUtcTicks != null
            && row.FailingSinceUtcTicks <= failingBefore
            && row.FailureCount >= FailuresBeforeDisable;
        if (reason == WebhookDisableReason.Gone)
        {
            condition = row =>
                row.GoneStreak >= 3
                && row.GoneSinceUtcTicks != null
                && row.GoneLastUtcTicks != null
                && row.GoneLastUtcTicks - row.GoneSinceUtcTicks >= span;
        }
        await using (DbContext context = await OpenAsync(cancellationToken))
        {
            context.Database.AutoSavepointsEnabled = false;
            bool disabled = await WebhookStrategy.RunAsync(context, async () =>
            {
                context.ChangeTracker.Clear();
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                int changed = await SetDisabledAsync(
                    context,
                    id,
                    condition,
                    reason,
                    cancellationToken
                );
                if (changed != 1)
                {
                    await transaction.RollbackAsync(cancellationToken);
                    return false;
                }
                await AuditDisabledAsync(
                    context,
                    id,
                    reason,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
                return true;
            });
            if (!disabled)
            {
                return;
            }
        }
        await AnnounceDisabledAsync(id, reason, cancellationToken);
    }

    // The three parts of every automatic disable: the update of an enabled
    // row that still meets the condition, the audit entry in the same
    // transaction, and the metric and the observer after the commit.
    private static Task<int> SetDisabledAsync(
        DbContext context,
        Guid id,
        Expression<Func<WebhookSubscriptionRecord, bool>> condition,
        WebhookDisableReason reason,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<WebhookSubscriptionRecord>()
            .Where(row =>
                row.Id == id && row.State == WebhookSubscriptionState.Enabled
            )
            .Where(condition)
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            row => row.State,
                            WebhookSubscriptionState.Disabled
                        )
                        .SetProperty(
                            row => row.DisabledReason,
                            (WebhookDisableReason?)reason
                        )
                        .SetProperty(row => row.NoticeSent, true),
                cancellationToken
            );

    private Task AuditDisabledAsync(
        DbContext context,
        Guid id,
        WebhookDisableReason reason,
        CancellationToken cancellationToken
    ) =>
        WebhookAudit.AppendAsync(
            runtime.Ports,
            context,
            "webhooks.subscription-auto-disabled",
            id.ToString("D"),
            AuditAction.Modified,
            [
                WebhookAudit.Change("state", "enabled", "disabled"),
                WebhookAudit.Change(
                    "disabledReason",
                    null,
                    WebhookTelemetry.Name(reason)
                ),
            ],
            system: true,
            cancellationToken
        );

    private async Task AnnounceDisabledAsync(
        Guid id,
        WebhookDisableReason reason,
        CancellationToken cancellationToken
    )
    {
        WebhookTelemetry.Count(
            WebhookTelemetry.Disabled,
            "reason",
            WebhookTelemetry.Name(reason)
        );
        if (runtime.Ports.Observer is { } observer)
        {
            WebhookSubscriptionNotice? notice = await NoticeAsync(
                id,
                reason,
                cancellationToken
            );
            if (notice is not null)
            {
                await NotifyAsync(
                    () => observer.DisabledAsync(notice, default),
                    cancellationToken
                );
            }
        }
    }

    private async Task StepAsync(
        Func<Task> step,
        CancellationToken cancellationToken
    )
    {
        try
        {
            await step();
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            runtime.Logger.LogError(
                "Webhook maintenance of database {Index} failed with {ErrorType}.",
                database.Index,
                error.GetType().Name
            );
        }
    }

    // A subscription that failed for DisableAfter with at least ten failures
    // in a row is disabled with Failing; one with a complete 410 streak (three
    // in a row over at least an hour), with Gone.
    private async Task DisableAsync(CancellationToken cancellationToken)
    {
        long now = Now();
        long failingBefore = now - Settings.DisableAfter.Ticks;
        long span = GoneSpan.Ticks;
        var found = await ReadAsync(
            context =>
                context
                    .Set<WebhookSubscriptionRecord>()
                    .AsNoTracking()
                    .Where(row =>
                        row.State == WebhookSubscriptionState.Enabled
                        && (
                            row.FailingSinceUtcTicks != null
                                && row.FailingSinceUtcTicks <= failingBefore
                                && row.FailureCount >= FailuresBeforeDisable
                            || row.GoneStreak >= 3
                                && row.GoneSinceUtcTicks != null
                                && row.GoneLastUtcTicks != null
                                && row.GoneLastUtcTicks - row.GoneSinceUtcTicks
                                    >= span
                        )
                    )
                    .OrderBy(row => row.CreatedUtcTicks)
                    .Take(100)
                    .Select(row => new
                    {
                        row.Id,
                        Gone = row.GoneStreak >= 3
                            && row.GoneSinceUtcTicks != null
                            && row.GoneLastUtcTicks != null
                            && row.GoneLastUtcTicks - row.GoneSinceUtcTicks
                                >= span,
                    })
                    .ToArrayAsync(cancellationToken),
            cancellationToken
        );
        foreach (var item in found)
        {
            await DisableOneAsync(
                item.Id,
                item.Gone
                    ? WebhookDisableReason.Gone
                    : WebhookDisableReason.Failing,
                now,
                cancellationToken
            );
        }
    }

    // A subscription failing for WarnAfter is announced once.
    private async Task WarnAsync(CancellationToken cancellationToken)
    {
        if (runtime.Ports.Observer is not { } observer)
        {
            return;
        }
        long before = Now() - Settings.WarnAfter.Ticks;
        Guid[] found = await ReadAsync(
            context =>
                context
                    .Set<WebhookSubscriptionRecord>()
                    .AsNoTracking()
                    .Where(row =>
                        row.State == WebhookSubscriptionState.Enabled
                        && row.FailingSinceUtcTicks != null
                        && row.FailingSinceUtcTicks <= before
                        && !row.Warned
                    )
                    .OrderBy(row => row.CreatedUtcTicks)
                    .Take(100)
                    .Select(row => row.Id)
                    .ToArrayAsync(cancellationToken),
            cancellationToken
        );
        foreach (Guid id in found)
        {
            int claimed;
            await using (DbContext context = await OpenAsync(cancellationToken))
            {
                claimed = await context
                    .Set<WebhookSubscriptionRecord>()
                    .Where(row =>
                        row.Id == id
                        && !row.Warned
                        && row.State == WebhookSubscriptionState.Enabled
                    )
                    .ExecuteUpdateAsync(
                        update => update.SetProperty(row => row.Warned, true),
                        cancellationToken
                    );
            }
            if (claimed == 1)
            {
                WebhookSubscriptionNotice? notice = await NoticeAsync(
                    id,
                    null,
                    cancellationToken
                );
                if (notice is not null)
                {
                    await NotifyAsync(
                        () => observer.FailingAsync(notice, default),
                        cancellationToken
                    );
                }
            }
        }
    }

    private async Task<WebhookSubscriptionNotice?> NoticeAsync(
        Guid id,
        WebhookDisableReason? reason,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await OpenAsync(cancellationToken);
        var subscription = await context
            .Set<WebhookSubscriptionRecord>()
            .AsNoTracking()
            .Where(row => row.Id == id)
            .Select(row => new
            {
                row.Scope,
                row.Url,
                row.FailingSinceUtcTicks,
            })
            .FirstOrDefaultAsync(cancellationToken);
        if (subscription is null)
        {
            return null;
        }
        var last = await context
            .Set<WebhookAttemptRecord>()
            .AsNoTracking()
            .Where(attempt =>
                attempt.Scope == subscription.Scope
                && context
                    .Set<WebhookDeliveryRecord>()
                    .Any(delivery =>
                        delivery.Id == attempt.DeliveryId
                        && delivery.SubscriptionId == id
                        && !delivery.Ping
                    )
            )
            .OrderByDescending(attempt => attempt.AtUtcTicks)
            .Select(attempt => new { attempt.Class, attempt.Status })
            .FirstOrDefaultAsync(cancellationToken);
        return new WebhookSubscriptionNotice(
            subscription.Scope,
            id,
            WebhookAudit.Origin(subscription.Url),
            reason,
            new DateTimeOffset(
                subscription.FailingSinceUtcTicks ?? Now(),
                TimeSpan.Zero
            ),
            last?.Status,
            last?.Class ?? WebhookAttemptClass.Unreachable
        );
    }

    // The observer runs after the change committed, with a 10 second budget;
    // a failure is logged, not retried.
    private async Task NotifyAsync(
        Func<Task> notify,
        CancellationToken cancellationToken
    )
    {
        try
        {
            await notify()
                .WaitAsync(ObserverBudget, runtime.Clock, cancellationToken);
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            runtime.Logger.LogWarning(
                "A webhook subscription observer failed with {ErrorType}.",
                error.GetType().Name
            );
        }
    }

    // The deliveries of a disabled subscription end Disabled, except a test
    // message, and so does every delivery whose subscription is gone, which a
    // fan-out or a test message leaves when it races the delete. Rows are
    // ended by primary key in pages: a filtered multi-row update deadlocked on
    // SQL Server in the notification store.
    private async Task EndDisabledAsync(CancellationToken cancellationToken)
    {
        long now = Now();
        int ended = await EndPagesAsync(
            context =>
                context
                    .Set<WebhookDeliveryRecord>()
                    .Where(row =>
                        (
                            row.State == WebhookDeliveryState.Pending
                            || row.State == WebhookDeliveryState.Leased
                                && row.LeaseExpiresUtcTicks <= now
                        )
                        && !context
                            .Set<WebhookSubscriptionRecord>()
                            .Any(subscription =>
                                subscription.Id == row.SubscriptionId
                                && (
                                    row.Ping
                                    || subscription.State
                                        == WebhookSubscriptionState.Enabled
                                )
                            )
                    ),
            WebhookDeliveryEndReason.Disabled,
            cancellationToken
        );
        Completed(ended, WebhookDeliveryEndReason.Disabled);
    }

    // A row of a paused or stuck subscription never waits forever.
    private async Task ExpireAsync(CancellationToken cancellationToken)
    {
        long now = Now();
        long before = now - Settings.MaximumAge.Ticks;
        int ended = await EndPagesAsync(
            context =>
                context
                    .Set<WebhookDeliveryRecord>()
                    .Where(row =>
                        (
                            row.State == WebhookDeliveryState.Pending
                            || row.State == WebhookDeliveryState.Leased
                                && row.LeaseExpiresUtcTicks <= now
                        )
                        && row.AgeFromUtcTicks <= before
                    ),
            WebhookDeliveryEndReason.Expired,
            cancellationToken
        );
        Completed(ended, WebhookDeliveryEndReason.Expired);
    }

    private async Task<int> EndPagesAsync(
        Func<DbContext, IQueryable<WebhookDeliveryRecord>> rows,
        WebhookDeliveryEndReason reason,
        CancellationToken cancellationToken
    )
    {
        int total = 0;
        for (int page = 0; page < StepPages; page++)
        {
            long now = Now();
            await using DbContext context = await OpenAsync(cancellationToken);
            Guid[] ids = await rows(context)
                .OrderBy(row => row.DueUtcTicks)
                .Take(StepPage)
                .Select(row => row.Id)
                .ToArrayAsync(cancellationToken);
            if (ids.Length == 0)
            {
                break;
            }
            total += await context
                .Set<WebhookDeliveryRecord>()
                .Where(row =>
                    ids.Contains(row.Id)
                    && (
                        row.State == WebhookDeliveryState.Pending
                        || row.State == WebhookDeliveryState.Leased
                            && row.LeaseExpiresUtcTicks <= now
                    )
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                row => row.State,
                                WebhookDeliveryState.Failed
                            )
                            .SetProperty(
                                row => row.EndReason,
                                (WebhookDeliveryEndReason?)reason
                            )
                            .SetProperty(
                                row => row.CompletedUtcTicks,
                                (long?)now
                            )
                            .SetProperty(row => row.LeaseToken, (Guid?)null)
                            .SetProperty(
                                row => row.LeaseExpiresUtcTicks,
                                (long?)null
                            ),
                    cancellationToken
                );
            if (ids.Length < StepPage)
            {
                break;
            }
        }
        return total;
    }

    private static void Completed(int count, WebhookDeliveryEndReason reason)
    {
        if (count > 0)
        {
            WebhookTelemetry.Completed.Add(
                count,
                new KeyValuePair<string, object?>(
                    "reason",
                    WebhookTelemetry.Name(reason)
                )
            );
        }
    }

    private async Task DeleteSecretsAsync(CancellationToken cancellationToken)
    {
        long now = Now();
        await using DbContext context = await OpenAsync(cancellationToken);
        await context
            .Set<WebhookSecretRecord>()
            .Where(row =>
                row.ExpiresUtcTicks != null && row.ExpiresUtcTicks <= now
            )
            .ExecuteDeleteAsync(cancellationToken);
    }

    // Messages older than Retention go with their subjects, deliveries and
    // attempts, unless one is not fanned out yet or a delivery still waits.
    private async Task RetainAsync(CancellationToken cancellationToken)
    {
        long before = Now() - Settings.Retention.Ticks;
        for (int page = 0; page < StepPages; page++)
        {
            await using DbContext context = await OpenAsync(cancellationToken);
            string[] ids = await context
                .Set<WebhookMessageRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.State == WebhookMessageState.FannedOut
                    && row.CreatedUtcTicks < before
                    && !context
                        .Set<WebhookDeliveryRecord>()
                        .Any(delivery =>
                            delivery.MessageId == row.Id
                            && (
                                delivery.State == WebhookDeliveryState.Pending
                                || delivery.State == WebhookDeliveryState.Leased
                            )
                        )
                )
                .OrderBy(row => row.CreatedUtcTicks)
                .Take(RetentionPage)
                .Select(row => row.Id)
                .ToArrayAsync(cancellationToken);
            if (ids.Length == 0)
            {
                return;
            }
            await DeleteMessagesAsync(context, ids, cancellationToken);
            if (ids.Length < RetentionPage)
            {
                return;
            }
        }
    }

    private async Task<T> ReadAsync<T>(
        Func<DbContext, Task<T>> read,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await OpenAsync(cancellationToken);
        return await read(context);
    }
}
