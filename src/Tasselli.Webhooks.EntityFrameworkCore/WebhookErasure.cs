using System.Collections.Immutable;
using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Erasure;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// The webhook stage of a subject erasure, run in every database the router
// lists, the account database included: it deletes the messages whose subject
// rows name the account key, with their deliveries and attempts, delivered or
// not, and replaces CreatedBy and UpdatedBy of subscriptions where they name
// the subject. A message published without SubjectKeys cannot be found by
// subject; its bound is Retention. Each database reports one entry named by
// its index; a database that fails is reported Failed and the next one still
// runs. Every step is idempotent, so a rerun with the same ErasureId finishes
// it. Probe runs the lookups, writes nothing and reports zeros.
internal sealed class EfWebhookErasure(
    ITenantDatabaseRouter router,
    ILogger<EfWebhookErasure> logger
) : ISubjectErasureStore
{
    internal const string Name = "tasselli.webhooks";

    // What replaces a subscription author that was erased.
    internal const string Redacted = "[erased]";

    private const int Page = 500;

    string ISubjectErasureStore.Name => Name;

    public SubjectErasureStage Stage => SubjectErasureStage.Notifications;

    public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    )
    {
        ImmutableArray<SubjectErasureStoreReport>.Builder reports =
            ImmutableArray.CreateBuilder<SubjectErasureStoreReport>();
        await foreach (
            TenantDatabase database in router.AllAsync(cancellationToken)
        )
        {
            string store =
                "webhooks:"
                + database.Index.ToString(CultureInfo.InvariantCulture);
            try
            {
                (int deleted, int redacted) = await router.RunAsync(
                    database,
                    (item, token) =>
                        DatabaseAsync(
                            item,
                            scope.Probe,
                            scope.AccountKey,
                            token
                        ),
                    cancellationToken
                );
                reports.Add(
                    new(Name, store, SubjectErasureOutcome.Done)
                    {
                        Deleted = scope.Probe ? 0 : deleted,
                        Redacted = scope.Probe ? 0 : redacted,
                        MatchedBySubjectKey = scope.Probe ? 0 : deleted,
                    }
                );
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                logger.LogError(
                    "Webhook erasure of database {Index} failed with {ErrorType}; rerun the erasure with the same ErasureId.",
                    database.Index,
                    error.GetType().Name
                );
                reports.Add(
                    new(Name, store, SubjectErasureOutcome.Failed)
                    {
                        ErrorCode = SubjectErasureErrors.ParticipantFailed,
                    }
                );
            }
        }
        return reports.ToImmutable();
    }

    public override string ToString() => "[webhook erasure]";

    private async ValueTask<(int Deleted, int Redacted)> DatabaseAsync(
        TenantDatabase database,
        bool probe,
        string key,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await router.OpenAsync(
            database,
            TenantDatabaseAccess.Application,
            cancellationToken
        );
        if (context.Model.FindEntityType(typeof(WebhookMessageRecord)) is null)
        {
            return (0, 0);
        }
        if (probe)
        {
            await context
                .Set<WebhookMessageSubjectRecord>()
                .AsNoTracking()
                .Where(row => row.SubjectKey == key)
                .Select(row => row.MessageId)
                .Take(1)
                .ToArrayAsync(cancellationToken);
            return (0, 0);
        }
        int deleted = 0;
        while (true)
        {
            string[] ids = await context
                .Set<WebhookMessageSubjectRecord>()
                .AsNoTracking()
                .Where(row => row.SubjectKey == key)
                .OrderBy(row => row.MessageId)
                .Take(Page)
                .Select(row => row.MessageId)
                .ToArrayAsync(cancellationToken);
            if (ids.Length == 0)
            {
                break;
            }
            deleted += await WebhookWorker.DeleteMessagesAsync(
                context,
                ids,
                cancellationToken
            );
        }
        int redacted = await context
            .Set<WebhookSubscriptionRecord>()
            .Where(row => row.CreatedBy == key)
            .ExecuteUpdateAsync(
                update => update.SetProperty(row => row.CreatedBy, Redacted),
                cancellationToken
            );
        redacted += await context
            .Set<WebhookSubscriptionRecord>()
            .Where(row => row.UpdatedBy == key)
            .ExecuteUpdateAsync(
                update => update.SetProperty(row => row.UpdatedBy, Redacted),
                cancellationToken
            );
        return (deleted, redacted);
    }
}
