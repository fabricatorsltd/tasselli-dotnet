using System.Collections.Immutable;
using System.Globalization;
using System.Linq.Expressions;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Erasure;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

/// <summary>Registers the notification stage of the subject erasure.</summary>
public static class NotificationErasureRegistration
{
    /// <summary>
    /// Erases the subject's notification rows in every database the tenant
    /// database router lists, the account database included: notifications
    /// addressed to the subject are deleted with everything that hangs from
    /// them; notifications it wrote or that mention it are kept with the
    /// author cleared, the PreviewTexts replaced in their titles and texts and
    /// their parameters emptied; its reads, read marks, preferences, digest
    /// settings, digests, recipient rows and unsubscribe targets are deleted.
    /// Runs after the first mail pass. Requires AddTasselliNotifications.
    /// </summary>
    public static IServiceCollection AddTasselliNotificationErasure(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISubjectErasureStore,
                EfNotificationErasure
            >()
        );
        return services;
    }
}

// The notification stage of a subject erasure (NT 4.3). Each database the
// router lists reports one entry named by its index, so the report has the
// same shape for every subject. A database that fails is reported Failed
// and the next one still runs; every step is idempotent, so a rerun with
// the same ErasureId finishes it. Notifications the subject wrote or is
// mentioned in are redacted in the same save that clears the author and
// deletes the mention: that is how a rerun finds them, so no redacted row
// loses its handle first. A Tasselli impersonation notice that names the
// subject as staff in its source key (its account key, or the SHA-256 of
// one of its ActorKeys) is redacted the same way, and an
// address snapshot of the subject on a delivery it does not own is
// cleared. A legacy scope (no request) looks up only the
// old account key, as the detection stage does. Probe runs every lookup,
// writes nothing and reports zeros.
internal sealed class EfNotificationErasure(
    ITenantDatabaseRouter router,
    ILogger<EfNotificationErasure> logger
) : ISubjectErasureStore
{
    internal const string Name = "tasselli.notifications";
    private const string Emptied = "{}";
    private const int Batch = 100;

    string ISubjectErasureStore.Name => Name;

    public SubjectErasureStage Stage => SubjectErasureStage.Notifications;

    public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    )
    {
        string key = scope.AccountKey;
        string[] actors =
        [
            .. new[] { key }
                .Concat(scope.Request is null ? [] : scope.ActorKeys)
                .Distinct(StringComparer.Ordinal),
        ];
        Regex[] texts = [.. scope.PreviewTexts.Select(Word)];
        ImmutableArray<SubjectErasureStoreReport>.Builder reports =
            ImmutableArray.CreateBuilder<SubjectErasureStoreReport>();
        await foreach (
            TenantDatabase database in router.AllAsync(cancellationToken)
        )
        {
            string store =
                "notifications:"
                + database.Index.ToString(CultureInfo.InvariantCulture);
            try
            {
                Counts counts = await DatabaseAsync(
                    database,
                    scope.Probe,
                    key,
                    actors,
                    texts,
                    [.. scope.MailAddresses],
                    cancellationToken
                );
                reports.Add(
                    new(Name, store, SubjectErasureOutcome.Done)
                    {
                        Deleted = scope.Probe ? 0 : counts.Deleted,
                        Redacted = scope.Probe ? 0 : counts.Redacted,
                    }
                );
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                logger.LogError(
                    "Notification erasure of database {Index} failed with {ErrorType}; rerun the erasure with the same ErasureId.",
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

    public override string ToString() => "[notification erasure]";

    // The replacement keeps a text within its column: a 3-character name
    // replaced with the mask makes it longer.
    internal static string Redact(string value, Regex[] texts, int maximum)
    {
        string result = value;
        foreach (Regex text in texts)
        {
            result = text.Replace(result, MailPreviewOptions.DefaultMaskedText);
        }
        if (result.Length <= maximum)
        {
            return result;
        }
        int end = char.IsHighSurrogate(result[maximum - 1])
            ? maximum - 1
            : maximum;
        return result[..end];
    }

    // The staff key a security notice derives from an actor key.
    internal static string Hash(string actorKey) =>
        Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(actorKey))
        );

    internal static Regex Word(string text) =>
        new(
            "(?<![\\p{L}\\p{N}_])" + Regex.Escape(text) + "(?![\\p{L}\\p{N}_])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
            TimeSpan.FromSeconds(1)
        );

    private async Task<Counts> DatabaseAsync(
        TenantDatabase database,
        bool probe,
        string key,
        string[] actors,
        Regex[] texts,
        string[] addresses,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await router.OpenAsync(
            database,
            TenantDatabaseAccess.Application,
            cancellationToken
        );
        var counts = new Counts();
        await AddressedAsync(context, probe, key, counts, cancellationToken);
        await RedactAsync(
            context,
            probe,
            key,
            actors,
            texts,
            counts,
            cancellationToken
        );
        await OwnRowsAsync(context, probe, key, counts, cancellationToken);
        await SnapshotsAsync(
            context,
            probe,
            addresses,
            counts,
            cancellationToken
        );
        return counts;
    }

    // The subject's own notifications by id batch, children first, so a
    // failure leaves the notification for the rerun to find, and a row
    // written meanwhile is never deleted without its children.
    private static async Task AddressedAsync(
        DbContext context,
        bool probe,
        string key,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Guid[] ids = await context
                .Set<NotificationRecord>()
                .Where(row =>
                    row.AudienceKind == InboxAudienceKind.Subject
                    && row.AudienceKey == key
                )
                .OrderBy(row => row.Id)
                .Select(row => row.Id)
                .Take(Batch)
                .ToArrayAsync(cancellationToken);
            if (ids.Length == 0 || probe)
            {
                return;
            }
            IQueryable<NotificationDeliveryRecord> deliveries = context
                .Set<NotificationDeliveryRecord>()
                .Where(
                    MailStoreParts.In<NotificationDeliveryRecord, Guid>(
                        row => row.NotificationId,
                        ids
                    )
                );
            counts.Deleted += await context
                .Set<NotificationRecipientRecord>()
                .Where(row => deliveries.Any(item => item.Id == row.DeliveryId))
                .ExecuteDeleteAsync(cancellationToken);
            counts.Deleted += await deliveries.ExecuteDeleteAsync(
                cancellationToken
            );
            counts.Deleted += await context
                .Set<NotificationTextRecord>()
                .Where(
                    MailStoreParts.In<NotificationTextRecord, Guid>(
                        row => row.NotificationId,
                        ids
                    )
                )
                .ExecuteDeleteAsync(cancellationToken);
            counts.Deleted += await context
                .Set<NotificationMentionRecord>()
                .Where(
                    MailStoreParts.In<NotificationMentionRecord, Guid>(
                        row => row.NotificationId,
                        ids
                    )
                )
                .ExecuteDeleteAsync(cancellationToken);
            counts.Deleted += await context
                .Set<NotificationReadRecord>()
                .Where(
                    MailStoreParts.In<NotificationReadRecord, Guid>(
                        row => row.NotificationId,
                        ids
                    )
                )
                .ExecuteDeleteAsync(cancellationToken);
            counts.Deleted += await context
                .Set<NotificationRecord>()
                .Where(
                    MailStoreParts.In<NotificationRecord, Guid>(
                        row => row.Id,
                        ids
                    )
                )
                .ExecuteDeleteAsync(cancellationToken);
            if (ids.Length < Batch)
            {
                return;
            }
        }
    }

    // Notifications the subject wrote, is mentioned in or is named by as
    // staff, by batch: texts redacted, parameters emptied, the author
    // cleared, the source key rewritten and the mention deleted in one save.
    private static async Task RedactAsync(
        DbContext context,
        bool probe,
        string key,
        string[] actors,
        Regex[] texts,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        IQueryable<NotificationMentionRecord> mentions = context
            .Set<NotificationMentionRecord>()
            .Where(row => row.SubjectKey == key);
        Expression<Func<NotificationRecord, bool>> authored = MailStoreParts.In<
            NotificationRecord,
            string?
        >(row => row.ActorKey, actors);
        Expression<Func<NotificationRecord, bool>> mentioned = row =>
            mentions.Any(item => item.NotificationId == row.Id);
        Expression body = Expression.OrElse(
            authored.Body,
            Expression.Invoke(mentioned, authored.Parameters[0])
        );
        // A Tasselli impersonation notice names the staff member at the end
        // of its source key: the account key of a staff subject, or the
        // SHA-256 of a staff actor key. Each is 64 hex characters, so it
        // never matches part of another key; it is rewritten with a random
        // token, so the row stays unique.
        string[] staff =
        [
            .. actors.Select(actor => actor == key ? key : Hash(actor)),
        ];
        foreach (string named in staff)
        {
            Expression<Func<NotificationRecord, bool>> source = row =>
                row.Scope == NotificationKeys.AccountScope
                && row.SourceKey.Contains(named);
            body = Expression.OrElse(
                body,
                Expression.Invoke(source, authored.Parameters[0])
            );
        }
        var either = Expression.Lambda<Func<NotificationRecord, bool>>(
            body,
            authored.Parameters
        );
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            context.ChangeTracker.Clear();
            NotificationRecord[] rows = await context
                .Set<NotificationRecord>()
                .Where(either)
                .OrderBy(row => row.Id)
                .Take(Batch)
                .ToArrayAsync(cancellationToken);
            if (rows.Length == 0 || probe)
            {
                return;
            }
            Guid[] ids = [.. rows.Select(row => row.Id)];
            NotificationTextRecord[] localized = await context
                .Set<NotificationTextRecord>()
                .Where(
                    MailStoreParts.In<NotificationTextRecord, Guid>(
                        row => row.NotificationId,
                        ids
                    )
                )
                .ToArrayAsync(cancellationToken);
            foreach (NotificationTextRecord text in localized)
            {
                text.Title = Redact(
                    text.Title,
                    texts,
                    NotificationKeys.MaximumTitleLength
                );
                text.Text = Redact(
                    text.Text,
                    texts,
                    NotificationKeys.MaximumTextLength
                );
            }
            foreach (NotificationRecord row in rows)
            {
                row.Params = Emptied;
                if (row.Scope == NotificationKeys.AccountScope)
                {
                    foreach (string named in staff)
                    {
                        row.SourceKey = row.SourceKey.Replace(
                            named,
                            "erased-" + Guid.NewGuid().ToString("N"),
                            StringComparison.Ordinal
                        );
                    }
                }
                if (actors.Contains(row.ActorKey, StringComparer.Ordinal))
                {
                    row.ActorKey = null;
                }
            }
            NotificationMentionRecord[] own = await mentions
                .Where(
                    MailStoreParts.In<NotificationMentionRecord, Guid>(
                        row => row.NotificationId,
                        ids
                    )
                )
                .ToArrayAsync(cancellationToken);
            context.Set<NotificationMentionRecord>().RemoveRange(own);
            await context.SaveChangesAsync(cancellationToken);
            counts.Redacted += rows.Length;
            counts.Deleted += own.Length;
            if (rows.Length < Batch)
            {
                return;
            }
        }
    }

    // The subject's rows on other notifications and its settings. A
    // mention whose notification is gone goes too.
    private static async Task OwnRowsAsync(
        DbContext context,
        bool probe,
        string key,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        counts.Deleted += await DeleteAsync(
            context
                .Set<NotificationRecipientRecord>()
                .Where(row => row.SubjectKey == key),
            probe,
            cancellationToken
        );
        counts.Deleted += await DeleteAsync(
            context
                .Set<NotificationReadRecord>()
                .Where(row => row.SubjectKey == key),
            probe,
            cancellationToken
        );
        counts.Deleted += await DeleteAsync(
            context
                .Set<NotificationReadMarkRecord>()
                .Where(row => row.SubjectKey == key),
            probe,
            cancellationToken
        );
        counts.Deleted += await DeleteAsync(
            context
                .Set<NotificationMentionRecord>()
                .Where(row => row.SubjectKey == key),
            probe,
            cancellationToken
        );
        counts.Deleted += await DeleteAsync(
            context
                .Set<NotificationDigestRecord>()
                .Where(row => row.SubjectKey == key),
            probe,
            cancellationToken
        );
        counts.Deleted += await DeleteAsync(
            context
                .Set<NotificationPreferenceRecord>()
                .Where(row => row.SubjectKey == key),
            probe,
            cancellationToken
        );
        counts.Deleted += await DeleteAsync(
            context
                .Set<NotificationDigestSettingRecord>()
                .Where(row => row.SubjectKey == key),
            probe,
            cancellationToken
        );
        counts.Deleted += await DeleteAsync(
            context
                .Set<NotificationUnsubscribeTargetRecord>()
                .Where(row => row.SubjectKey == key),
            probe,
            cancellationToken
        );
    }

    // The address snapshot a delivery keeps until it ends, on a delivery
    // the subject's own notification no longer holds (a security
    // notification is addressed to the subject and deleted above).
    private static async Task SnapshotsAsync(
        DbContext context,
        bool probe,
        string[] addresses,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        if (addresses.Length == 0)
        {
            return;
        }
        IQueryable<NotificationDeliveryRecord> rows = context
            .Set<NotificationDeliveryRecord>()
            .Where(
                MailStoreParts.In<NotificationDeliveryRecord, string?>(
                    row => row.SnapshotAddress,
                    addresses
                )
            );
        if (probe)
        {
            await rows.AnyAsync(cancellationToken);
            return;
        }
        counts.Redacted += await rows.ExecuteUpdateAsync(
            update =>
                update.SetProperty(row => row.SnapshotAddress, (string?)null),
            cancellationToken
        );
    }

    // Probe reads the rows a delete would remove and changes none.
    private static async Task<int> DeleteAsync<T>(
        IQueryable<T> rows,
        bool probe,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (probe)
        {
            await rows.AnyAsync(cancellationToken);
            return 0;
        }
        return await rows.ExecuteDeleteAsync(cancellationToken);
    }

    private sealed class Counts
    {
        public int Deleted { get; set; }

        public int Redacted { get; set; }
    }
}
