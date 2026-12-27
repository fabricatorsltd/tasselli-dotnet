using System.Collections.Immutable;
using System.Globalization;
using System.Linq.Expressions;
using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Query;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>Registers the mail stage of the subject erasure.</summary>
public static class MailErasureRegistration
{
    /// <summary>
    /// Erases the subject's mail over TContext, found by the subject's account
    /// key and, for rows without a key, by the request's exact recipient
    /// spellings; a row keyed to another subject is never touched. Unsent rows
    /// are deleted, sent and possibly sent rows keep their retention with the
    /// recipient, the subject line and the error texts redacted and the keys
    /// and context of the host cleared, their previews anonymized, and the
    /// subject is removed from the copy lists of other recipients' queued
    /// mail. Requires AddTasselliMailOutbox over TContext.
    /// </summary>
    public static IServiceCollection AddTasselliMailErasure<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddMailOutboxProtector();
        services.AddSingleton(new MailErasureKind(false));
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                MailDispatcherStartCheck
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISubjectErasureStore,
                EfMailErasure<TContext>
            >()
        );
        return services;
    }

    /// <summary>
    /// Runs the mail erasure of AddTasselliMailErasure on every database of
    /// the ITenantDatabaseRouter and reports one entry per database, with the
    /// participant tasselli.mail and the store name mail: and the database
    /// index, such as mail:3. A database that fails is reported Failed and
    /// the next one still runs; rerun the erasure with the same ErasureId.
    /// Requires AddTasselliMailOutbox. Start fails when
    /// AddTasselliMailErasure is registered as well.
    /// </summary>
    public static IServiceCollection AddTasselliTenantMailErasure(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton(TimeProvider.System);
        services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Application);
        services.TryAddMailOutboxProtector();
        services.AddSingleton(new MailErasureKind(true));
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                MailDispatcherStartCheck
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISubjectErasureStore,
                TenantMailErasure
            >()
        );
        return services;
    }
}

// The mail stage of a subject erasure (design 3.4, 10.2, 10.3, 10.4). Rows
// are found by the subject's account key and, when they carry no key, by
// Recipient among the request's exact spellings; a spelling never reaches a
// row keyed to another subject. Per batch of
// PurgeBatchSize rows, in one short transaction: the previews of the batch
// are anonymized first (the redaction removes the only lookup by recipient),
// then each row is deleted or redacted by its state with a guarded
// ExecuteUpdate or ExecuteDelete, so a dispatcher that moved the row since
// the read wins and the row is counted pending. Completed rows are never
// cancelled or abandoned: their retention deadline must not move. Every
// non-null error text of a found row, and the rendered subject its log holds,
// becomes erased:<ErasureId>, which resolves to the one erasure event; the
// keys and the context the host gave the mail are cleared. A row in flight
// (Leased, Submitting) is left for a retry. Probe runs every read and writes
// nothing.
internal sealed partial class MailErasureCore(
    Func<CancellationToken, ValueTask<DbContext>> open,
    IOptions<MailOutboxOptions> options,
    IBinarySecretProtector protector,
    TimeProvider clock
)
{
    internal const string Placeholder = "erased@erased.invalid";
    internal const string Name = "tasselli.mail";
    private const int CopyPage = 200;

    private static readonly MailOutboxState[] Queued =
    [
        MailOutboxState.Pending,
        MailOutboxState.UnknownOutcome,
        MailOutboxState.Leased,
        MailOutboxState.Submitting,
    ];

    public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    )
    {
        MailOutboxOptions settings = options.Value;
        var counts = new Counts();
        bool outbox;
        bool markers;
        bool log;
        bool previews;
        bool keyed;
        bool linked;
        await using (DbContext context = await open(cancellationToken))
        {
            outbox = Maps<MailOutboxRecord>(context);
            markers = Maps<MailOutboxMarkerRecord>(context);
            log = Maps<MailDeliveryLogRecord>(context);
            previews = Maps<MailPreviewRecord>(context);
            keyed = MailStoreParts.Maps<MailOutboxRecord>(
                context,
                nameof(MailOutboxRecord.SubjectKey)
            );
            linked =
                keyed
                && MailStoreParts.Maps<MailDeliveryLogRecord>(
                    context,
                    nameof(MailDeliveryLogRecord.OutboxItemId)
                );
        }
        string token = "erased:" + scope.ErasureId.ToString("D");
        // The placeholder is never a subject's address: a request naming it
        // would match every redacted row again.
        string[] addresses =
        [
            .. scope.MailAddresses.Where(address =>
                !string.Equals(
                    address.Trim(),
                    Placeholder,
                    StringComparison.OrdinalIgnoreCase
                )
            ),
        ];
        var match = new Match(
            addresses,
            keyed,
            linked && log,
            scope.AccountKey,
            scope.Probe
        );
        if (outbox && match.Own is { } own)
        {
            if (match.Protected is { } others)
            {
                await using DbContext context = await open(cancellationToken);
                counts.Protected = await context
                    .Set<MailOutboxRecord>()
                    .CountAsync(others, cancellationToken);
            }
            await OwnRowsAsync(
                scope,
                own,
                match,
                token,
                previews,
                settings,
                counts,
                cancellationToken
            );
        }
        if (outbox && addresses.Length > 0)
        {
            await CopiesAsync(
                scope,
                match.Copies!,
                settings,
                counts,
                cancellationToken
            );
        }
        if (markers && !scope.MailMarkerKeys.IsEmpty && !scope.Probe)
        {
            await using DbContext context = await open(cancellationToken);
            counts.Markers += await context
                .Set<MailOutboxMarkerRecord>()
                .Where(
                    MailStoreParts.In<MailOutboxMarkerRecord, string>(
                        row => row.Key,
                        scope.MailMarkerKeys
                    )
                )
                .ExecuteDeleteAsync(cancellationToken);
        }
        if (log && addresses.Length > 0)
        {
            await LogAsync(
                scope,
                addresses,
                match,
                token,
                settings,
                counts,
                cancellationToken
            );
        }
        return
        [
            Report("mail_outbox", outbox) with
            {
                Deleted = counts.Deleted,
                Redacted = counts.Redacted,
                Pending = counts.Pending,
                Unreadable = counts.UnreadableCopies,
                MatchedBySubjectKey = counts.ByKey,
                MatchedByText = counts.ByText,
                Protected = counts.Protected,
            },
            Report("mail_outbox_markers", markers) with
            {
                Deleted = counts.Markers,
            },
            Report("mail_delivery_log", log) with
            {
                Redacted = counts.LoggedByKey + counts.LoggedByText,
                MatchedBySubjectKey = counts.LoggedByKey,
                MatchedByText = counts.LoggedByText,
                Protected = counts.LogProtected,
            },
            Report("mail_previews", previews) with
            {
                Redacted = counts.Previews,
                Unreadable = counts.UnreadablePreviews,
            },
        ];
    }

    private static bool Maps<T>(DbContext context)
        where T : class => context.Model.FindEntityType(typeof(T)) is not null;

    private static SubjectErasureStoreReport Report(
        string store,
        bool mapped
    ) =>
        new(
            Name,
            store,
            mapped ? SubjectErasureOutcome.Done : SubjectErasureOutcome.Skipped
        );

    // The subject's own rows, keyed by Id so rows left in place (in flight)
    // are not read again.
    private async Task OwnRowsAsync(
        SubjectErasureScope scope,
        Expression<Func<MailOutboxRecord, bool>> mine,
        Match match,
        string token,
        bool previews,
        MailOutboxOptions settings,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        string? key = match.Key;
        Guid after = Guid.Empty;
        bool started = false;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await using DbContext strategyContext = await open(
                cancellationToken
            );
            Guid from = after;
            bool paged = started;
            Guid? last = await strategyContext
                .Database.CreateExecutionStrategy()
                .ExecuteAsync(async () =>
                {
                    await using DbContext context = await open(
                        cancellationToken
                    );
                    await using IDbContextTransaction transaction =
                        await context.Database.BeginTransactionAsync(
                            cancellationToken
                        );
                    IQueryable<MailOutboxRecord> found = context
                        .Set<MailOutboxRecord>()
                        .AsNoTracking()
                        .Where(mine)
                        .Where(row => !paged || row.Id.CompareTo(from) > 0)
                        .OrderBy(row => row.Id)
                        .Take(settings.PurgeBatchSize);
                    OwnRow[] rows = key is null
                        ? await found
                            .Select(row => new OwnRow(
                                row.Id,
                                row.State,
                                row.UnknownAttempts,
                                row.Recipient,
                                false
                            ))
                            .ToArrayAsync(cancellationToken)
                        : await found
                            .Select(row => new OwnRow(
                                row.Id,
                                row.State,
                                row.UnknownAttempts,
                                row.Recipient,
                                row.SubjectKey == key
                            ))
                            .ToArrayAsync(cancellationToken);
                    Counts batch = new();
                    // A row whose preview cannot be read keeps its recipient,
                    // so a retry finds the preview again.
                    HashSet<Guid> unreadable = previews
                        ? await PreviewsAsync(
                            context,
                            scope,
                            rows,
                            settings,
                            batch,
                            cancellationToken
                        )
                        : [];
                    Guid?[] byKey =
                    [
                        .. rows.Where(row => row.ByKey)
                            .Select(row => (Guid?)row.Id),
                    ];
                    if (match.Linked && byKey.Length > 0 && !scope.Probe)
                    {
                        // The log of a row found by key may hold a spelling
                        // the request does not name; it goes with the row.
                        batch.LoggedByKey += await RedactLogAsync(
                            context,
                            context
                                .Set<MailDeliveryLogRecord>()
                                .Where(row =>
                                    byKey.Contains(row.OutboxItemId)
                                    && row.Recipient != Placeholder
                                ),
                            token,
                            cancellationToken
                        );
                    }
                    OwnRow[] own =
                    [
                        .. rows.Where(row => !unreadable.Contains(row.Id)),
                    ];
                    if (
                        !scope.Probe
                        && own.Length > 0
                        && MailStoreParts.Maps<MailOutboxMarkerRecord>(
                            context,
                            nameof(MailOutboxMarkerRecord.ItemId)
                        )
                    )
                    {
                        // Markers keyed by the batch's items go with them:
                        // after the redaction nothing finds those items by
                        // recipient again.
                        Guid?[] items = [.. own.Select(row => (Guid?)row.Id)];
                        batch.Markers += await context
                            .Set<MailOutboxMarkerRecord>()
                            .Where(marker => items.Contains(marker.ItemId))
                            .ExecuteDeleteAsync(cancellationToken);
                    }
                    else if (
                        !scope.Probe
                        && rows.Length > 0
                        && Maps<MailOutboxMarkerRecord>(context)
                        && MailStoreParts.Maps<MailOutboxRecord>(
                            context,
                            nameof(MailOutboxRecord.DeduplicationKey)
                        )
                    )
                    {
                        // A table without ItemId: only the item knows the key
                        // of its marker, and the key is cleared below.
                        Guid[] items = [.. rows.Select(row => row.Id)];
                        DbSet<MailOutboxRecord> outbox =
                            context.Set<MailOutboxRecord>();
                        batch.Markers += await context
                            .Set<MailOutboxMarkerRecord>()
                            .Where(marker =>
                                outbox.Any(row =>
                                    items.Contains(row.Id)
                                    && row.DeduplicationKey == marker.Key
                                )
                            )
                            .ExecuteDeleteAsync(cancellationToken);
                    }
                    foreach (OwnRow row in own)
                    {
                        await OwnRowAsync(
                            context,
                            row,
                            token,
                            scope.Probe,
                            batch,
                            cancellationToken
                        );
                    }
                    foreach (
                        OwnRow row in rows.Where(row =>
                            unreadable.Contains(row.Id)
                        )
                    )
                    {
                        await HoldRowAsync(
                            context,
                            row,
                            token,
                            scope.Probe,
                            batch,
                            cancellationToken
                        );
                    }
                    await transaction.CommitAsync(cancellationToken);
                    // A decoy run reads as a real one and reports what a
                    // subject with no rows reports: nothing of its own rows.
                    if (!scope.Probe)
                    {
                        counts.Add(batch);
                    }
                    return rows.Length < settings.PurgeBatchSize
                        ? (Guid?)null
                        : rows[^1].Id;
                });
            if (last is not { } next)
            {
                return;
            }
            after = next;
            started = true;
        }
    }

    // A row whose preview cannot be read keeps only its recipient, so a
    // retry finds the preview again: it is never sent again, its payloads,
    // keys and context go and its error text is replaced.
    private async Task HoldRowAsync(
        DbContext context,
        OwnRow row,
        string token,
        bool probe,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        if (row.State is MailOutboxState.Leased or MailOutboxState.Submitting)
        {
            counts.Pending++;
            return;
        }
        if (probe)
        {
            return;
        }
        Guid id = row.Id;
        MailOutboxState state = row.State;
        MailOutboxState next =
            state == MailOutboxState.Pending
                ? MailOutboxState.Cancelled
                : state;
        long now = clock.GetUtcNow().UtcTicks;
        int changed = await context
            .Set<MailOutboxRecord>()
            .Where(value => value.Id == id && value.State == state)
            .ExecuteUpdateAsync(
                update =>
                    ClearKeys(context, update)
                        .SetProperty(value => value.State, next)
                        .SetProperty(
                            value => value.CompletedUtcTicks,
                            value =>
                                state == MailOutboxState.Pending
                                    ? now
                                    : value.CompletedUtcTicks
                        )
                        .SetProperty(value => value.Payload, (byte[]?)null)
                        .SetProperty(
                            value => value.RenderedPayload,
                            (byte[]?)null
                        )
                        .SetProperty(
                            value => value.LastError,
                            value => value.LastError == null ? null : token
                        ),
                cancellationToken
            );
        if (changed == 0)
        {
            counts.Pending++;
        }
    }

    private async Task OwnRowAsync(
        DbContext context,
        OwnRow row,
        string token,
        bool probe,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        if (row.State is MailOutboxState.Leased or MailOutboxState.Submitting)
        {
            counts.Pending++;
            return;
        }
        if (probe)
        {
            return;
        }
        Guid id = row.Id;
        IQueryable<MailOutboxRecord> item = context
            .Set<MailOutboxRecord>()
            .Where(value => value.Id == id && value.Recipient != Placeholder);
        long now = clock.GetUtcNow().UtcTicks;
        int changed;
        bool deleted = false;
        switch (row.State)
        {
            case MailOutboxState.Pending when row.UnknownAttempts == 0:
                // Unsent: removed while still Pending, so a lease taken
                // since the read wins and the row is retried.
                changed = await item.Where(value =>
                        value.State == MailOutboxState.Pending
                        && value.UnknownAttempts == 0
                    )
                    .ExecuteDeleteAsync(cancellationToken);
                deleted = true;
                break;
            case MailOutboxState.Failed
            or MailOutboxState.Superseded
            or MailOutboxState.Cancelled:
                MailOutboxState state = row.State;
                changed = await item.Where(value => value.State == state)
                    .ExecuteDeleteAsync(cancellationToken);
                deleted = true;
                break;
            case MailOutboxState.Pending:
                // Possibly sent: cancelled like CancelAsync, which sets its
                // first retention deadline, and redacted, never deleted.
                changed = await item.Where(value =>
                        value.State == MailOutboxState.Pending
                        && value.UnknownAttempts > 0
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            ClearKeys(context, update)
                                .SetProperty(
                                    value => value.State,
                                    MailOutboxState.Cancelled
                                )
                                .SetProperty(
                                    value => value.CompletedUtcTicks,
                                    now
                                )
                                .SetProperty(
                                    value => value.Recipient,
                                    Placeholder
                                )
                                .SetProperty(
                                    value => value.Payload,
                                    (byte[]?)null
                                )
                                .SetProperty(
                                    value => value.RenderedPayload,
                                    (byte[]?)null
                                )
                                .SetProperty(
                                    value => value.LastError,
                                    value =>
                                        value.LastError == null ? null : token
                                ),
                        cancellationToken
                    );
                break;
            case MailOutboxState.UnknownOutcome:
                // Kept with its CompletedUtcTicks; both payloads go, so it
                // can never be sent to the placeholder.
                changed = await item.Where(value =>
                        value.State == MailOutboxState.UnknownOutcome
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            ClearKeys(context, update)
                                .SetProperty(
                                    value => value.Recipient,
                                    Placeholder
                                )
                                .SetProperty(
                                    value => value.Payload,
                                    (byte[]?)null
                                )
                                .SetProperty(
                                    value => value.RenderedPayload,
                                    (byte[]?)null
                                )
                                .SetProperty(
                                    value => value.LastError,
                                    value =>
                                        value.LastError == null ? null : token
                                ),
                        cancellationToken
                    );
                break;
            case MailOutboxState.Accepted:
                changed = await item.Where(value =>
                        value.State == MailOutboxState.Accepted
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            ClearKeys(context, update)
                                .SetProperty(
                                    value => value.Recipient,
                                    Placeholder
                                )
                                .SetProperty(
                                    value => value.LastError,
                                    value =>
                                        value.LastError == null ? null : token
                                ),
                        cancellationToken
                    );
                break;
            default:
                counts.Pending++;
                return;
        }
        if (changed == 0)
        {
            // Moved since the read: a retry handles it.
            counts.Pending++;
            return;
        }
        if (deleted)
        {
            counts.Deleted += changed;
        }
        else
        {
            counts.Redacted += changed;
            if (row.ByKey)
            {
                // The key links the kept row to the account: it goes with
                // the recipient, so a rerun does not find the row again.
                await context
                    .Set<MailOutboxRecord>()
                    .Where(value =>
                        value.Id == id && value.Recipient == Placeholder
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                value => value.SubjectKey,
                                (string?)null
                            ),
                        cancellationToken
                    );
            }
        }
        if (row.ByKey)
        {
            counts.ByKey += changed;
        }
        else
        {
            counts.ByText += changed;
        }
    }

    // The texts the host gave the item: they often name the person the mail is
    // for. The trace id leads to the logs of the request. No unique index holds
    // them, and the row is never sent again. Only the columns the host maps are
    // written.
    private static UpdateSettersBuilder<MailOutboxRecord> ClearKeys(
        DbContext context,
        UpdateSettersBuilder<MailOutboxRecord> update
    )
    {
        foreach (
            string column in new[]
            {
                nameof(MailOutboxRecord.CorrelationKey),
                nameof(MailOutboxRecord.Context),
                nameof(MailOutboxRecord.SupersedeKey),
                nameof(MailOutboxRecord.DeduplicationKey),
            }
        )
        {
            if (MailStoreParts.Maps<MailOutboxRecord>(context, column))
            {
                update.SetProperty(
                    value => EF.Property<string?>(value, column),
                    (string?)null
                );
            }
        }
        if (QueuedTraceId.IsMapped<MailOutboxRecord>(context))
        {
            update.SetProperty(
                value => EF.Property<string?>(value, QueuedTraceId.Column),
                (string?)null
            );
        }
        return update;
    }

    // Each request address in subject and bodies, in plain and HTML-encoded
    // form and in any case, becomes the placeholder; each preview text,
    // as a whole word, becomes the masked text. Only Ciphertext changes, so
    // the preview keeps its expiry.
    private async Task<HashSet<Guid>> PreviewsAsync(
        DbContext context,
        SubjectErasureScope scope,
        OwnRow[] own,
        MailOutboxOptions settings,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        HashSet<Guid> unreadable = [];
        if (own.Length == 0)
        {
            return unreadable;
        }
        Guid[] items = [.. own.Select(row => row.Id)];
        // A row found by key may carry a spelling the request does not name.
        var spellings = own.Where(row =>
                row.ByKey
                && !scope.MailAddresses.Contains(
                    row.Recipient,
                    StringComparer.OrdinalIgnoreCase
                )
            )
            .ToDictionary(row => row.Id, row => row.Recipient);
        var rows = await context
            .Set<MailPreviewRecord>()
            .AsNoTracking()
            .Where(row => items.Contains(row.ItemId))
            .Select(row => new { row.ItemId, row.Ciphertext })
            .ToArrayAsync(cancellationToken);
        foreach (var row in rows)
        {
            LocalizedMail mail;
            try
            {
                mail = MailOutboxEnvelope
                    .ReadRendered(
                        row.ItemId,
                        protector.Unprotect(
                            MailOutboxEnvelope.PreviewScope(settings),
                            row.Ciphertext,
                            settings.MaximumPayloadBytes
                        )
                    )
                    .Mail;
            }
            catch (Exception error)
                when (error is CryptographicException or ArgumentException)
            {
                counts.UnreadablePreviews++;
                unreadable.Add(row.ItemId);
                continue;
            }
            ImmutableArray<string> addresses = spellings.TryGetValue(
                row.ItemId,
                out string? spelling
            )
                ? scope.MailAddresses.Add(spelling)
                : scope.MailAddresses;
            LocalizedMail anonymized = mail with
            {
                Subject = Anonymize(mail.Subject, scope, addresses, false),
                TextBody = Anonymize(mail.TextBody, scope, addresses, false),
                HtmlBody = mail.HtmlBody is null
                    ? null
                    : Anonymize(mail.HtmlBody, scope, addresses, true),
            };
            if (anonymized == mail || scope.Probe)
            {
                continue;
            }
            byte[] ciphertext = protector.Protect(
                MailOutboxEnvelope.PreviewScope(settings),
                MailOutboxEnvelope.Rendered(row.ItemId, new(anonymized, [])),
                settings.MaximumPayloadBytes
            );
            Guid id = row.ItemId;
            counts.Previews += await context
                .Set<MailPreviewRecord>()
                .Where(value => value.ItemId == id)
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            value => value.Ciphertext,
                            ciphertext
                        ),
                    cancellationToken
                );
        }
        return unreadable;
    }

    private static string Anonymize(
        string value,
        SubjectErasureScope scope,
        ImmutableArray<string> addresses,
        bool html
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
            if (html)
            {
                result = result.Replace(
                    WebUtility.HtmlEncode(address),
                    Placeholder,
                    StringComparison.OrdinalIgnoreCase
                );
            }
        }
        foreach (
            string text in EfNotificationErasure.Stored(scope.PreviewTexts)
        )
        {
            result = Word(text)
                .Replace(result, MailPreviewOptions.DefaultMaskedText);
            string encoded = WebUtility.HtmlEncode(text);
            if (html && encoded != text)
            {
                result = Word(encoded)
                    .Replace(result, MailPreviewOptions.DefaultMaskedText);
            }
        }
        return result;
    }

    private static Regex Word(string text) =>
        new(
            "(?<![\\p{L}\\p{N}_])" + Regex.Escape(text) + "(?![\\p{L}\\p{N}_])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
            TimeSpan.FromSeconds(1)
        );

    // Other recipients' queued mail with the subject in Cc, Bcc or
    // Reply-To: the whole entry goes, display name included, through a
    // compare-and-swap on every column a lease, an attempt or the payload
    // purge changes, so a payload the purge nulled is never written back.
    private async Task CopiesAsync(
        SubjectErasureScope scope,
        Expression<Func<MailOutboxRecord, bool>> others,
        MailOutboxOptions settings,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        Guid after = Guid.Empty;
        bool started = false;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Guid from = after;
            bool paged = started;
            MailOutboxRecord[] rows = await context
                .Set<MailOutboxRecord>()
                .AsNoTracking()
                .Where(row => Queued.Contains(row.State) && row.Payload != null)
                .Where(others)
                .Where(row => !paged || row.Id.CompareTo(from) > 0)
                .OrderBy(row => row.Id)
                .Take(CopyPage)
                .ToArrayAsync(cancellationToken);
            foreach (MailOutboxRecord row in rows)
            {
                await CopyAsync(
                    context,
                    row,
                    scope,
                    settings,
                    counts,
                    cancellationToken
                );
            }
            if (rows.Length < CopyPage)
            {
                return;
            }
            after = rows[^1].Id;
            started = true;
        }
    }

    private async Task CopyAsync(
        DbContext context,
        MailOutboxRecord row,
        SubjectErasureScope scope,
        MailOutboxOptions settings,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        byte[] payload = row.Payload!;
        MailOutboxEnvelope.ModelContent content;
        try
        {
            content = MailOutboxEnvelope.ReadModel(
                row.Id,
                protector.Unprotect(
                    MailOutboxEnvelope.ModelScope(settings),
                    payload,
                    settings.MaximumPayloadBytes
                ),
                row.Recipient,
                row.FromAddress,
                row.Sender
            );
        }
        catch (Exception error)
            when (error is CryptographicException or ArgumentException)
        {
            counts.UnreadableCopies++;
            return;
        }
        bool doubt = false;
        ImmutableArray<string> cc = Without(
            content.Cc,
            scope.MailAddresses,
            ref doubt
        );
        ImmutableArray<string> bcc = Without(
            content.Bcc,
            scope.MailAddresses,
            ref doubt
        );
        ImmutableArray<string> replyTo = Without(
            content.ReplyTo,
            scope.MailAddresses,
            ref doubt
        );
        if (doubt)
        {
            counts.UnreadableCopies++;
        }
        if (
            cc.Length == content.Cc.Length
            && bcc.Length == content.Bcc.Length
            && replyTo.Length == content.ReplyTo.Length
        )
        {
            return;
        }
        if (row.State is MailOutboxState.Leased or MailOutboxState.Submitting)
        {
            // The dispatcher already holds the decrypted model; a retry
            // after the lease handles the row if it comes back.
            counts.Pending++;
            return;
        }
        if (scope.Probe)
        {
            return;
        }
        byte[] rewritten = protector.Protect(
            MailOutboxEnvelope.ModelScope(settings),
            MailOutboxEnvelope.Model(
                row.Id,
                row.Recipient,
                row.FromAddress,
                row.Sender,
                content with
                {
                    Cc = cc,
                    Bcc = bcc,
                    ReplyTo = replyTo,
                }
            ),
            settings.MaximumPayloadBytes
        );
        Guid id = row.Id;
        MailOutboxState state = row.State;
        int attempts = row.Attempts;
        int unknown = row.UnknownAttempts;
        long due = row.DueUtcTicks;
        int changed = await context
            .Set<MailOutboxRecord>()
            .Where(value =>
                value.Id == id
                && value.State == state
                && value.Attempts == attempts
                && value.UnknownAttempts == unknown
                && value.DueUtcTicks == due
                && value.Payload != null
                && value.Payload == payload
            )
            .ExecuteUpdateAsync(
                update => update.SetProperty(value => value.Payload, rewritten),
                cancellationToken
            );
        if (changed == 1)
        {
            counts.Redacted++;
        }
        else
        {
            counts.Pending++;
        }
    }

    // An entry that names the subject is removed even where parsers
    // disagree (see MailAddressMatch); an entry that might name it but
    // cannot be read stays and marks the row unreadable, so the run does
    // not report the copies done.
    private static ImmutableArray<string> Without(
        ImmutableArray<string> entries,
        ImmutableArray<string> addresses,
        ref bool doubt
    )
    {
        ImmutableArray<string>.Builder kept =
            ImmutableArray.CreateBuilder<string>();
        foreach (string entry in entries.IsDefault ? [] : entries)
        {
            MailAddressMatch.Result match = MailAddressMatch.Of(
                entry,
                addresses
            );
            if (match == MailAddressMatch.Result.Yes)
            {
                continue;
            }
            doubt |= match == MailAddressMatch.Result.Doubt;
            kept.Add(entry);
        }
        return kept.ToImmutable();
    }

    // The delivery log keeps its retention: the recipient, the subject line and
    // the non-null error texts are replaced and the correlation key cleared, in
    // batches by Id. A row whose outbox item is keyed to another subject is not
    // the subject's, whatever its spelling.
    private async Task LogAsync(
        SubjectErasureScope scope,
        string[] addresses,
        Match match,
        string token,
        MailOutboxOptions settings,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        IQueryable<MailDeliveryLogRecord> found = context
            .Set<MailDeliveryLogRecord>()
            .Where(
                MailStoreParts.In<MailDeliveryLogRecord, string>(
                    row => row.Recipient,
                    addresses
                )
            );
        if (match.Linked)
        {
            string key = match.AccountKey;
            IQueryable<MailOutboxRecord> others = context
                .Set<MailOutboxRecord>()
                .Where(item =>
                    item.SubjectKey != null && item.SubjectKey != key
                );
            counts.LogProtected = await found.CountAsync(
                row => others.Any(item => item.Id == row.OutboxItemId),
                cancellationToken
            );
            found = found.Where(row =>
                !others.Any(item => item.Id == row.OutboxItemId)
            );
        }
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Guid[] ids = await found
                .AsNoTracking()
                .OrderBy(row => row.Id)
                .Select(row => row.Id)
                .Take(settings.PurgeBatchSize)
                .ToArrayAsync(cancellationToken);
            if (ids.Length == 0 || scope.Probe)
            {
                return;
            }
            counts.LoggedByText += await RedactLogAsync(
                context,
                context
                    .Set<MailDeliveryLogRecord>()
                    .Where(row => ids.Contains(row.Id)),
                token,
                cancellationToken
            );
        }
    }

    // Only the columns the host maps are written. An item that was never
    // rendered has an empty subject, which stays empty.
    private static Task<int> RedactLogAsync(
        DbContext context,
        IQueryable<MailDeliveryLogRecord> rows,
        string token,
        CancellationToken cancellationToken
    )
    {
        bool Mapped(string property) =>
            MailStoreParts.Maps<MailDeliveryLogRecord>(context, property);
        string subject = MailStoreParts.Bound<MailDeliveryLogRecord>(
            context,
            nameof(MailDeliveryLogRecord.Subject),
            token
        )!;
        return rows.ExecuteUpdateAsync(
            update =>
            {
                update.SetProperty(row => row.Recipient, Placeholder);
                if (Mapped(nameof(MailDeliveryLogRecord.Subject)))
                {
                    update.SetProperty(
                        row => row.Subject,
                        row => row.Subject == "" ? "" : subject
                    );
                }
                if (Mapped(nameof(MailDeliveryLogRecord.Error)))
                {
                    update.SetProperty(
                        row => row.Error,
                        row => row.Error == null ? null : token
                    );
                }
                if (Mapped(nameof(MailDeliveryLogRecord.ProviderErrorCode)))
                {
                    update.SetProperty(
                        row => row.ProviderErrorCode,
                        row => row.ProviderErrorCode == null ? null : token
                    );
                }
                if (Mapped(nameof(MailDeliveryLogRecord.CorrelationKey)))
                {
                    update.SetProperty(
                        row => row.CorrelationKey,
                        (string?)null
                    );
                }
            },
            cancellationToken
        );
    }

    private readonly record struct OwnRow(
        Guid Id,
        MailOutboxState State,
        int UnknownAttempts,
        string Recipient,
        bool ByKey
    )
    {
        public override string ToString() => "[mail erasure row]";
    }

    private sealed class Counts
    {
        public int Deleted { get; set; }
        public int Redacted { get; set; }
        public int Pending { get; set; }
        public int Markers { get; set; }
        public int Logged { get; set; }
        public int Previews { get; set; }
        public int UnreadablePreviews { get; set; }
        public int UnreadableCopies { get; set; }
        public int ByKey { get; set; }
        public int ByText { get; set; }
        public int Protected { get; set; }
        public int LoggedByKey { get; set; }
        public int LoggedByText { get; set; }
        public int LogProtected { get; set; }

        public void Add(Counts other)
        {
            Deleted += other.Deleted;
            Redacted += other.Redacted;
            Pending += other.Pending;
            Previews += other.Previews;
            Markers += other.Markers;
            UnreadablePreviews += other.UnreadablePreviews;
            ByKey += other.ByKey;
            ByText += other.ByText;
            LoggedByKey += other.LoggedByKey;
        }

        public override string ToString() => "[mail erasure counts]";
    }

    // Which outbox rows are the subject's. A row that carries an account key
    // belongs to that account: the key finds the subject's rows whatever
    // their spelling, and a spelling never reaches a row keyed to another
    // subject (Protected). Rows without a key, written before the column or
    // without a subject, keep the spelling match. Key is null when the host
    // does not map the column, and on a decoy run, which finds nothing by
    // key and leaves the decoy's keyed rows out of every count, as for a
    // subject that has no rows. Own is null when nothing can match.
    private sealed class Match
    {
        public string? Key { get; }

        public string AccountKey { get; }

        // The delivery log maps OutboxItemId and the outbox SubjectKey.
        public bool Linked { get; }

        public Expression<Func<MailOutboxRecord, bool>>? Own { get; }

        public Expression<Func<MailOutboxRecord, bool>>? Protected { get; }

        // Other people's mail whose copy lists may name the subject.
        public Expression<Func<MailOutboxRecord, bool>>? Copies { get; }

        public Match(
            string[] addresses,
            bool keyed,
            bool linked,
            string accountKey,
            bool probe
        )
        {
            string? key = keyed && !probe ? accountKey : null;
            Key = key;
            AccountKey = accountKey;
            Linked = linked;
            Expression<Func<MailOutboxRecord, bool>>? spelling =
                addresses.Length == 0
                    ? null
                    : MailStoreParts.In<MailOutboxRecord, string>(
                        row => row.Recipient,
                        addresses
                    );
            Expression<Func<MailOutboxRecord, bool>> byKey = row =>
                row.SubjectKey == key && row.Recipient != Placeholder;
            if (!keyed || spelling is null)
            {
                Own =
                    !keyed ? spelling
                    : key is null ? null
                    : byKey;
                Copies = spelling is null ? null : Not(spelling);
                return;
            }
            Expression<Func<MailOutboxRecord, bool>> unkeyed = And(
                row => row.SubjectKey == null,
                spelling
            );
            Expression<Func<MailOutboxRecord, bool>> foreign = row =>
                row.SubjectKey != null && row.SubjectKey != accountKey;
            Own = key is null ? unkeyed : Or(byKey, unkeyed);
            Protected = And(foreign, spelling);
            Copies = And(
                Or(row => row.SubjectKey == null, foreign),
                Not(unkeyed)
            );
        }

        public override string ToString() => "[mail erasure match]";

        private static Expression<Func<MailOutboxRecord, bool>> And(
            Expression<Func<MailOutboxRecord, bool>> left,
            Expression<Func<MailOutboxRecord, bool>> right
        ) =>
            Expression.Lambda<Func<MailOutboxRecord, bool>>(
                Expression.AndAlso(left.Body, Body(right, left)),
                left.Parameters
            );

        private static Expression<Func<MailOutboxRecord, bool>> Or(
            Expression<Func<MailOutboxRecord, bool>> left,
            Expression<Func<MailOutboxRecord, bool>> right
        ) =>
            Expression.Lambda<Func<MailOutboxRecord, bool>>(
                Expression.OrElse(left.Body, Body(right, left)),
                left.Parameters
            );

        private static Expression<Func<MailOutboxRecord, bool>> Not(
            Expression<Func<MailOutboxRecord, bool>> value
        ) =>
            Expression.Lambda<Func<MailOutboxRecord, bool>>(
                Expression.Not(value.Body),
                value.Parameters
            );

        private static Expression Body(
            Expression<Func<MailOutboxRecord, bool>> expression,
            Expression<Func<MailOutboxRecord, bool>> target
        ) =>
            ReplacingExpressionVisitor.Replace(
                expression.Parameters[0],
                target.Parameters[0],
                expression.Body
            );
    }
}

// The mail stage over the one database a host without a router has.
internal sealed class EfMailErasure<TContext>(
    IDbContextFactory<TContext> factory,
    IOptions<MailOutboxOptions> options,
    [FromKeyedServices(MailOutboxRegistration.ProtectorKey)]
        IBinarySecretProtector protector,
    TimeProvider clock
) : ISubjectErasureStore
    where TContext : DbContext
{
    internal const string Placeholder = MailErasureCore.Placeholder;

    private readonly MailErasureCore _core = new(
        async cancellationToken =>
            await factory.CreateDbContextAsync(cancellationToken),
        options,
        protector,
        clock
    );

    string ISubjectErasureStore.Name => MailErasureCore.Name;

    public SubjectErasureStage Stage => SubjectErasureStage.Mail;

    public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    ) => _core.EraseAsync(scope, cancellationToken);

    public override string ToString() => "[mail erasure]";
}

// The mail stage over every database of the router: the erasure of one
// database is the single-database one, reported as one entry whose store is
// mail:<index>. A database that throws is Failed and the next still runs.
internal sealed class TenantMailErasure(
    ITenantDatabaseRouter router,
    IOptions<MailOutboxOptions> options,
    [FromKeyedServices(MailOutboxRegistration.ProtectorKey)]
        IBinarySecretProtector protector,
    TimeProvider clock,
    ILogger<TenantMailErasure> logger
) : ISubjectErasureStore
{
    string ISubjectErasureStore.Name => MailErasureCore.Name;

    public SubjectErasureStage Stage => SubjectErasureStage.Mail;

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
                "mail:" + database.Index.ToString(CultureInfo.InvariantCulture);
            try
            {
                ImmutableArray<SubjectErasureStoreReport> parts =
                    await router.RunAsync(
                        database,
                        (item, token) => DatabaseAsync(item, scope, token),
                        cancellationToken
                    );
                reports.Add(Combine(store, parts));
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                logger.LogError(
                    "Mail erasure of database {Index} failed with {ErrorType}; rerun the erasure with the same ErasureId.",
                    database.Index,
                    error.GetType().Name
                );
                reports.Add(
                    new(
                        MailErasureCore.Name,
                        store,
                        SubjectErasureOutcome.Failed
                    )
                    {
                        ErrorCode = SubjectErasureErrors.ParticipantFailed,
                    }
                );
            }
        }
        return reports.ToImmutable();
    }

    public override string ToString() => "[tenant mail erasure]";

    private async ValueTask<
        ImmutableArray<SubjectErasureStoreReport>
    > DatabaseAsync(
        TenantDatabase database,
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    )
    {
        var core = new MailErasureCore(
            token =>
                router.OpenAsync(
                    database,
                    TenantDatabaseAccess.Application,
                    token
                ),
            options,
            protector,
            clock
        );
        return await core.EraseAsync(scope, cancellationToken);
    }

    // Skipped only when the database maps none of the mail tables.
    private static SubjectErasureStoreReport Combine(
        string store,
        ImmutableArray<SubjectErasureStoreReport> parts
    ) =>
        new(
            MailErasureCore.Name,
            store,
            parts.All(part => part.Outcome == SubjectErasureOutcome.Skipped)
                ? SubjectErasureOutcome.Skipped
                : SubjectErasureOutcome.Done
        )
        {
            Deleted = parts.Sum(part => part.Deleted),
            Redacted = parts.Sum(part => part.Redacted),
            Pending = parts.Sum(part => part.Pending),
            Unreadable = parts.Sum(part => part.Unreadable),
            MatchedBySubjectKey = parts.Sum(part => part.MatchedBySubjectKey),
            MatchedByText = parts.Sum(part => part.MatchedByText),
            Protected = parts.Sum(part => part.Protected),
        };
}
