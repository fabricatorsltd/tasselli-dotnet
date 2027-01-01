using System.Collections.Immutable;
using System.Globalization;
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
    /// database router lists, the account database included, after the first
    /// mail pass and again after the identity stage: notifications addressed
    /// to the subject are deleted with everything that hangs from them;
    /// notifications it wrote, that mention it or that name it as impersonating
    /// staff in their source key are kept with the author cleared, the staff
    /// key in the source key replaced, the MailAddresses and PreviewTexts
    /// replaced in their titles and texts, their parameters emptied and their
    /// trace id cleared; delivery address snapshots equal to one of the
    /// MailAddresses are cleared; its reads, read marks, preferences, digest
    /// settings, digests, recipient rows, pushes and unsubscribe targets are
    /// deleted.
    /// Requires AddTasselliNotifications.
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

// The notification stage of a subject erasure (NT 4.3). It runs after the
// first mail pass and again after the identity stage, so rows a later stage
// wrote are removed in the same run. Each database the router lists reports
// one entry named by its index, so the report has the same shape for every
// subject; Redacted counts the notifications redacted and the address
// snapshots cleared. A database that fails is reported Failed and the next
// one still runs; every step is idempotent, so a rerun with the same
// ErasureId finishes it. Notifications the subject wrote or is mentioned in
// are redacted in the same save that clears the author and deletes the
// mention: that is how a rerun finds them, so no redacted row loses its
// handle first. A Tasselli impersonation notice that names the subject as
// staff in its source key (its account key, or the SHA-256 of one of its
// ActorKeys) is redacted the same way, and an address snapshot of the
// subject on a delivery it does not own is cleared. The link is kept: the
// product controls it. A legacy scope (no request) looks up only the old
// account key, as the detection stage does. Probe runs every lookup, writes
// nothing and reports zeros.
internal sealed class EfNotificationErasure(
    ITenantDatabaseRouter router,
    ILogger<EfNotificationErasure> logger
) : ISubjectErasureStore
{
    internal const string Name = "tasselli.notifications";
    private const string Emptied = "{}";

    // The mail stage's placeholder; never a subject's address.
    private const string Placeholder = "erased@erased.invalid";
    private const int Batch = 100;

    // SubjectEraser.ShortestPreview.
    private const int ShortestText = 3;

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
        Regex[] texts = [.. Stored(scope.PreviewTexts).Select(Word)];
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
                Counts counts = await router.RunAsync(
                    database,
                    (item, token) =>
                        DatabaseAsync(
                            item,
                            scope.Probe,
                            key,
                            actors,
                            texts,
                            [
                                .. scope.MailAddresses.Where(address =>
                                    !string.Equals(
                                        address.Trim(),
                                        Placeholder,
                                        StringComparison.OrdinalIgnoreCase
                                    )
                                ),
                            ],
                            token
                        ),
                    cancellationToken
                );
                reports.Add(
                    new(
                        Name,
                        store,
                        counts.Stuck
                            ? SubjectErasureOutcome.Partial
                            : SubjectErasureOutcome.Done
                    )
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

    // Addresses first, as the mail stage does, then the free texts. The
    // replacement keeps a text within its column: a 3-character name
    // replaced with the mask makes it longer.
    internal static string Redact(
        string value,
        Regex[] texts,
        string[] addresses,
        int maximum
    )
    {
        string result = value;
        foreach (string address in addresses)
        {
            result = result.Replace(
                address,
                Placeholder,
                StringComparison.OrdinalIgnoreCase
            );
        }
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

    // Actor keys compare without case, as a case-insensitive collation
    // matches them in the query.
    internal static bool Named(string? actorKey, string[] actors) =>
        actorKey is not null
        && actors.Contains(actorKey, StringComparer.OrdinalIgnoreCase);

    // Each text as given and as the formatter stores a parameter, without
    // the characters nobody sees and cut at its length. A form too short to
    // look for is left out, as the scope does.
    internal static IEnumerable<string> Stored(IEnumerable<string> texts) =>
        texts
            .SelectMany(text => new[] { text, InboxText.CleanValue(text) })
            .Where(text => text.Trim().Length >= ShortestText)
            .Distinct(StringComparer.Ordinal);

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

    private async ValueTask<Counts> DatabaseAsync(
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
            addresses,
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
            if (NotificationModel.MapsPush(context))
            {
                counts.Deleted += await context
                    .Set<NotificationPushRecord>()
                    .Where(row =>
                        deliveries.Any(item => item.Id == row.DeliveryId)
                    )
                    .ExecuteDeleteAsync(cancellationToken);
            }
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
            // Only the subject reads its own notifications; the key keeps
            // the delete on the primary key.
            counts.Deleted += await context
                .Set<NotificationReadRecord>()
                .Where(row => row.SubjectKey == key)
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
            // Again, for what a withdrawal added after the first time. None
            // can commit once the notifications are gone.
            if (NotificationWithdrawal.IsMapped(context))
            {
                counts.Deleted += await deliveries.ExecuteDeleteAsync(
                    cancellationToken
                );
            }
            if (ids.Length < Batch)
            {
                return;
            }
        }
    }

    // Notifications the subject wrote, is mentioned in or is named by as
    // staff, by batch: texts redacted, parameters emptied, the author and the
    // trace id, which leads to the logs of the request, cleared, the source
    // key rewritten and the mention deleted in one save.
    // Each handle is found by its own indexed query and the ids are joined
    // here. A batch that would change none of them stops the loop and
    // leaves the database Partial, so a provider that matches what this
    // code does not clear can never spin.
    private static async Task RedactAsync(
        DbContext context,
        bool probe,
        string key,
        string[] actors,
        Regex[] texts,
        string[] addresses,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        // A Tasselli impersonation notice names the staff member at the end
        // of its source key: the account key of a staff subject, or the
        // SHA-256 of a staff actor key. Each is 64 hex characters, so it
        // never matches part of another key; it is rewritten with a random
        // token, so the row stays unique.
        string[] staff =
        [
            .. actors.Select(actor => actor == key ? key : Hash(actor)),
        ];
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            context.ChangeTracker.Clear();
            var found = new List<Guid>();
            found.AddRange(
                await context
                    .Set<NotificationRecord>()
                    .Where(
                        MailStoreParts.In<NotificationRecord, string?>(
                            row => row.ActorKey,
                            actors
                        )
                    )
                    .OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(Batch)
                    .ToArrayAsync(cancellationToken)
            );
            found.AddRange(
                await context
                    .Set<NotificationMentionRecord>()
                    .Where(row => row.SubjectKey == key)
                    .OrderBy(row => row.NotificationId)
                    .Select(row => row.NotificationId)
                    .Take(Batch)
                    .ToArrayAsync(cancellationToken)
            );
            foreach (string named in staff)
            {
                found.AddRange(
                    await context
                        .Set<NotificationRecord>()
                        .Where(row =>
                            row.Scope == NotificationKeys.AccountScope
                            && row.SourceKey.Contains(named)
                        )
                        .OrderBy(row => row.Id)
                        .Select(row => row.Id)
                        .Take(Batch)
                        .ToArrayAsync(cancellationToken)
                );
            }
            Guid[] ids = [.. found.Distinct().Order().Take(Batch)];
            if (ids.Length == 0 || probe)
            {
                return;
            }
            NotificationRecord[] rows = await context
                .Set<NotificationRecord>()
                .Where(
                    MailStoreParts.In<NotificationRecord, Guid>(
                        row => row.Id,
                        ids
                    )
                )
                .ToArrayAsync(cancellationToken);
            NotificationTextRecord[] localized = await context
                .Set<NotificationTextRecord>()
                .Where(
                    MailStoreParts.In<NotificationTextRecord, Guid>(
                        row => row.NotificationId,
                        ids
                    )
                )
                .ToArrayAsync(cancellationToken);
            NotificationMentionRecord[] own = await context
                .Set<NotificationMentionRecord>()
                .Where(row => row.SubjectKey == key)
                .Where(
                    MailStoreParts.In<NotificationMentionRecord, Guid>(
                        row => row.NotificationId,
                        ids
                    )
                )
                .ToArrayAsync(cancellationToken);
            bool changed = own.Length > 0;
            foreach (NotificationRecord row in rows)
            {
                if (Named(row.ActorKey, actors))
                {
                    row.ActorKey = null;
                    changed = true;
                }
                if (row.Scope != NotificationKeys.AccountScope)
                {
                    continue;
                }
                foreach (string named in staff)
                {
                    if (
                        row.SourceKey.Contains(
                            named,
                            StringComparison.OrdinalIgnoreCase
                        )
                    )
                    {
                        row.SourceKey = row.SourceKey.Replace(
                            named,
                            "erased-" + Guid.NewGuid().ToString("N"),
                            StringComparison.OrdinalIgnoreCase
                        );
                        changed = true;
                    }
                }
            }
            if (!changed)
            {
                counts.Stuck = true;
                return;
            }
            bool traced = QueuedTraceId.IsMapped<NotificationRecord>(context);
            foreach (NotificationRecord row in rows)
            {
                row.Params = Emptied;
                if (traced)
                {
                    QueuedTraceId.Set(context, row, null);
                }
            }
            foreach (NotificationTextRecord text in localized)
            {
                text.Title = Redact(
                    text.Title,
                    texts,
                    addresses,
                    NotificationKeys.MaximumTitleLength
                );
                text.Text = Redact(
                    text.Text,
                    texts,
                    addresses,
                    NotificationKeys.MaximumTextLength
                );
            }
            context.Set<NotificationMentionRecord>().RemoveRange(own);
            await context.SaveChangesAsync(cancellationToken);
            counts.Redacted += rows.Length;
            counts.Deleted += own.Length;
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
        // Unsubscribe targets first: a one-click unsubscribe inserts a
        // preference or digest setting only while it holds its target row,
        // so once the targets are gone none can be written after the
        // deletes below.
        counts.Deleted += await DeleteAsync(
            context
                .Set<NotificationUnsubscribeTargetRecord>()
                .Where(row => row.SubjectKey == key),
            probe,
            cancellationToken
        );
        counts.Deleted += await DeleteAsync(
            context
                .Set<NotificationRecipientRecord>()
                .Where(row => row.SubjectKey == key),
            probe,
            cancellationToken
        );
        if (NotificationModel.MapsPush(context))
        {
            counts.Deleted += await DeleteAsync(
                context
                    .Set<NotificationPushRecord>()
                    .Where(row => row.SubjectKey == key),
                probe,
                cancellationToken
            );
        }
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

        // A redaction batch that would change nothing.
        public bool Stuck { get; set; }
    }
}
