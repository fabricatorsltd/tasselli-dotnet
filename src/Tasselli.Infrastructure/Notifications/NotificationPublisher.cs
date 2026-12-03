using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Notifications;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

// Publishes in a context of its own on the scope's database. Texts are
// resolved before the context opens; a concurrent publication of the same
// source key surfaces as a unique violation and answers Duplicate.
internal sealed class NotificationPublisher(
    EfNotificationWriter writer,
    ITenantDatabaseRouter router
) : IInboxPublisher, ITasselliInboxPublisher
{
    public Task<InboxPublishResult> PublishAndSaveAsync(
        InboxPublication publication,
        CancellationToken cancellationToken = default
    ) => PublishAsync(publication, false, cancellationToken);

    public Task<InboxPublishResult> PublishTasselliAndSaveAsync(
        InboxPublication publication,
        CancellationToken cancellationToken
    ) => PublishAsync(publication, true, cancellationToken);

    private async Task<InboxPublishResult> PublishAsync(
        InboxPublication publication,
        bool trusted,
        CancellationToken cancellationToken
    )
    {
        PreparedInboxPublication prepared = await writer.PrepareCoreAsync(
            publication,
            trusted,
            cancellationToken
        );
        TenantDatabase database =
            (
                publication.Scope == NotificationKeys.AccountScope
                    ? router.AccountDatabase
                    : await router.ForScopeAsync(
                        publication.Scope,
                        cancellationToken
                    )
            ) ?? throw new NotificationException(NotificationErrors.WrongStore);
        await using DbContext context = await router.OpenAsync(
            database,
            TenantDatabaseAccess.Application,
            cancellationToken
        );
        InboxPublishResult result = await writer.PublishCoreAsync(
            publication,
            prepared,
            context,
            trusted,
            cancellationToken
        );
        if (result.Duplicate)
        {
            return result;
        }
        try
        {
            await context.SaveChangesAsync(cancellationToken);
            return result;
        }
        catch (DbUpdateException)
        {
            context.ChangeTracker.Clear();
            Guid? stored = await EfNotificationWriter.FindAsync(
                context,
                publication.Scope,
                publication.PublisherApp,
                publication.SourceKey,
                cancellationToken
            );
            if (stored is { } duplicate)
            {
                return new(duplicate, true);
            }
            throw;
        }
    }
}
