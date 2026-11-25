using System.Collections.Immutable;
using System.Linq.Expressions;
using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>Registers the mail stage of the subject erasure.</summary>
public static class MailErasureRegistration
{
    /// <summary>
    /// Erases the subject's mail over TContext, found by the request's exact
    /// recipient spellings: unsent rows are deleted, sent and possibly sent
    /// rows keep their retention with the recipient and error texts redacted,
    /// their previews anonymized, and the subject is removed from the copy
    /// lists of other recipients' queued mail. Requires AddTasselliMailOutbox
    /// over TContext.
    /// </summary>
    public static IServiceCollection AddTasselliMailErasure<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISubjectErasureStore,
                EfMailErasure<TContext>
            >()
        );
        return services;
    }
}

// The mail stage of a subject erasure (design 3.4, 10.2, 10.3, 10.4). Rows
// are found by Recipient among the request's exact spellings. Per batch of
// PurgeBatchSize rows, in one short transaction: the previews of the batch
// are anonymized first (the redaction removes the only lookup by recipient),
// then each row is deleted or redacted by its state with a guarded
// ExecuteUpdate or ExecuteDelete, so a dispatcher that moved the row since
// the read wins and the row is counted pending. Completed rows are never
// cancelled or abandoned: their retention deadline must not move. Every
// non-null error text of a found row becomes erased:<ErasureId>, which
// resolves to the one erasure event. A row in flight (Leased, Submitting)
// is left for a retry. Probe runs every read and writes nothing.
internal sealed partial class EfMailErasure<TContext>(
    IDbContextFactory<TContext> factory,
    IOptions<MailOutboxOptions> options,
    IBinarySecretProtector protector,
    TimeProvider clock
) : ISubjectErasureStore
    where TContext : DbContext
{
    internal const string Placeholder = "erased@erased.invalid";
    private const string Name = "tasselli.mail";
    private const int CopyPage = 200;

    private static readonly MailOutboxState[] Queued =
    [
        MailOutboxState.Pending,
        MailOutboxState.UnknownOutcome,
        MailOutboxState.Leased,
        MailOutboxState.Submitting,
    ];

    string ISubjectErasureStore.Name => Name;

    public SubjectErasureStage Stage => SubjectErasureStage.Mail;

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
        await using (
            TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            )
        )
        {
            outbox = Maps<MailOutboxRecord>(context);
            markers = Maps<MailOutboxMarkerRecord>(context);
            log = Maps<MailDeliveryLogRecord>(context);
            previews = Maps<MailPreviewRecord>(context);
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
        if (outbox && addresses.Length > 0)
        {
            await OwnRowsAsync(
                scope,
                addresses,
                token,
                previews,
                settings,
                counts,
                cancellationToken
            );
            await CopiesAsync(
                scope,
                addresses,
                settings,
                counts,
                cancellationToken
            );
        }
        if (markers && !scope.MailMarkerKeys.IsEmpty && !scope.Probe)
        {
            await using TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            );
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
            },
            Report("mail_outbox_markers", markers) with
            {
                Deleted = counts.Markers,
            },
            Report("mail_delivery_log", log) with
            {
                Redacted = counts.Logged,
            },
            Report("mail_previews", previews) with
            {
                Redacted = counts.Previews,
                Unreadable = counts.UnreadablePreviews,
            },
        ];
    }

    public override string ToString() => "[mail erasure]";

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
        string[] addresses,
        string token,
        bool previews,
        MailOutboxOptions settings,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        Expression<Func<MailOutboxRecord, bool>> mine = MailStoreParts.In<
            MailOutboxRecord,
            string
        >(row => row.Recipient, addresses);
        Guid after = Guid.Empty;
        bool started = false;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await using TContext strategyContext =
                await factory.CreateDbContextAsync(cancellationToken);
            Guid from = after;
            bool paged = started;
            Guid? last = await strategyContext
                .Database.CreateExecutionStrategy()
                .ExecuteAsync(async () =>
                {
                    await using TContext context =
                        await factory.CreateDbContextAsync(cancellationToken);
                    await using IDbContextTransaction transaction =
                        await context.Database.BeginTransactionAsync(
                            cancellationToken
                        );
                    OwnRow[] rows = await context
                        .Set<MailOutboxRecord>()
                        .AsNoTracking()
                        .Where(mine)
                        .Where(row => !paged || row.Id.CompareTo(from) > 0)
                        .OrderBy(row => row.Id)
                        .Select(row => new OwnRow(
                            row.Id,
                            row.State,
                            row.UnknownAttempts
                        ))
                        .Take(settings.PurgeBatchSize)
                        .ToArrayAsync(cancellationToken);
                    Counts batch = new();
                    // A row whose preview cannot be read keeps its recipient,
                    // so a retry finds the preview again.
                    HashSet<Guid> unreadable = previews
                        ? await PreviewsAsync(
                            context,
                            scope,
                            [.. rows.Select(row => row.Id)],
                            settings,
                            batch,
                            cancellationToken
                        )
                        : [];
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
                    counts.Add(batch);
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
    // retry finds the preview again: it is never sent again, its payloads
    // go and its error text is replaced.
    private async Task HoldRowAsync(
        TContext context,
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
                    update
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
        TContext context,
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
                            update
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
                            update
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
                            update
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
        }
        else if (deleted)
        {
            counts.Deleted += changed;
        }
        else
        {
            counts.Redacted += changed;
        }
    }

    // Each request address in subject and bodies, in plain and HTML-encoded
    // form and in any case, becomes the placeholder; each preview text,
    // as a whole word, becomes the masked text. Only Ciphertext changes, so
    // the preview keeps its expiry.
    private async Task<HashSet<Guid>> PreviewsAsync(
        TContext context,
        SubjectErasureScope scope,
        Guid[] items,
        MailOutboxOptions settings,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        HashSet<Guid> unreadable = [];
        if (items.Length == 0)
        {
            return unreadable;
        }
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
            LocalizedMail anonymized = mail with
            {
                Subject = Anonymize(mail.Subject, scope, html: false),
                TextBody = Anonymize(mail.TextBody, scope, html: false),
                HtmlBody = mail.HtmlBody is null
                    ? null
                    : Anonymize(mail.HtmlBody, scope, html: true),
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
        bool html
    )
    {
        string result = value;
        foreach (string address in scope.MailAddresses)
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
        foreach (string text in scope.PreviewTexts)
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
        string[] addresses,
        MailOutboxOptions settings,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        Expression<Func<MailOutboxRecord, bool>> mine = MailStoreParts.In<
            MailOutboxRecord,
            string
        >(row => row.Recipient, addresses);
        ParameterExpression parameter = mine.Parameters[0];
        var others = Expression.Lambda<Func<MailOutboxRecord, bool>>(
            Expression.Not(mine.Body),
            parameter
        );
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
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
        TContext context,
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

    // The delivery log keeps its retention: the recipient and the non-null
    // error texts are replaced, in batches by Id.
    private async Task LogAsync(
        SubjectErasureScope scope,
        string[] addresses,
        string token,
        MailOutboxOptions settings,
        Counts counts,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        bool error = MailStoreParts.Maps<MailDeliveryLogRecord>(
            context,
            nameof(MailDeliveryLogRecord.Error)
        );
        bool provider = MailStoreParts.Maps<MailDeliveryLogRecord>(
            context,
            nameof(MailDeliveryLogRecord.ProviderErrorCode)
        );
        Expression<Func<MailDeliveryLogRecord, bool>> mine = MailStoreParts.In<
            MailDeliveryLogRecord,
            string
        >(row => row.Recipient, addresses);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Guid[] ids = await context
                .Set<MailDeliveryLogRecord>()
                .AsNoTracking()
                .Where(mine)
                .OrderBy(row => row.Id)
                .Select(row => row.Id)
                .Take(settings.PurgeBatchSize)
                .ToArrayAsync(cancellationToken);
            if (ids.Length == 0 || scope.Probe)
            {
                return;
            }
            IQueryable<MailDeliveryLogRecord> batch = context
                .Set<MailDeliveryLogRecord>()
                .Where(row => ids.Contains(row.Id));
            int changed = (error, provider) switch
            {
                (true, true) => await batch.ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.Recipient, Placeholder)
                            .SetProperty(
                                row => row.Error,
                                row => row.Error == null ? null : token
                            )
                            .SetProperty(
                                row => row.ProviderErrorCode,
                                row =>
                                    row.ProviderErrorCode == null ? null : token
                            ),
                    cancellationToken
                ),
                (true, false) => await batch.ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.Recipient, Placeholder)
                            .SetProperty(
                                row => row.Error,
                                row => row.Error == null ? null : token
                            ),
                    cancellationToken
                ),
                (false, true) => await batch.ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.Recipient, Placeholder)
                            .SetProperty(
                                row => row.ProviderErrorCode,
                                row =>
                                    row.ProviderErrorCode == null ? null : token
                            ),
                    cancellationToken
                ),
                _ => await batch.ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(row => row.Recipient, Placeholder),
                    cancellationToken
                ),
            };
            counts.Logged += changed;
        }
    }

    private readonly record struct OwnRow(
        Guid Id,
        MailOutboxState State,
        int UnknownAttempts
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

        public void Add(Counts other)
        {
            Deleted += other.Deleted;
            Redacted += other.Redacted;
            Pending += other.Pending;
            Previews += other.Previews;
            Markers += other.Markers;
            UnreadablePreviews += other.UnreadablePreviews;
        }

        public override string ToString() => "[mail erasure counts]";
    }
}
