using System.Collections.Immutable;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>
/// The result of IMailOutboxWriter.EnqueueAsync. Record is the tracked row,
/// so the host can set its shadow columns before SaveChanges; it is null for a
/// duplicate.
/// </summary>
public sealed record MailOutboxEnqueueResult(
    Guid ItemId,
    string MessageId,
    bool Duplicate,
    MailOutboxRecord? Record
)
{
    public override string ToString() => "[mail outbox enqueue result]";
}

/// <summary>
/// Adds outbox rows and markers to the caller's context. Nothing is written
/// until the caller saves, so the mail commits or rolls back with the
/// caller's own changes. A concurrent duplicate surfaces as a
/// DbUpdateException from the caller's SaveChanges.
/// </summary>
public interface IMailOutboxWriter
{
    /// <summary>
    /// Adds the item and its marker. Inside a CurrentTransaction, an item with
    /// a SupersedeKey also supersedes older Pending items with the same key at
    /// once; otherwise the dispatcher does it before sending.
    /// </summary>
    Task<MailOutboxEnqueueResult> EnqueueAsync(
        MailOutboxItem item,
        DbContext context,
        CancellationToken cancellationToken = default
    );

    /// <summary>Adds a marker that stands for no single item; false when the key already exists.</summary>
    Task<bool> AddMarkerAsync(
        string key,
        DbContext context,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// The given keys that already have a marker, as the caller spelled them,
    /// read in chunks of 64 and including markers added but not yet saved.
    /// Added markers match without case; stored ones follow the column
    /// collation.
    /// </summary>
    Task<IReadOnlySet<string>> ExistingMarkersAsync(
        IReadOnlyList<string> keys,
        DbContext context,
        CancellationToken cancellationToken = default
    );
}

/// <summary>
/// Receives Failed and UnknownOutcome items inside the dispatcher's
/// transaction. Add tracked changes only: the dispatcher saves and commits. A
/// throw, or a change that cannot be saved, rolls back the call, and the item
/// is delivered again later. A superseded item is never delivered.
/// </summary>
public interface IMailOutboxObserver
{
    Task OnFailedAsync(
        MailOutboxOutcome outcome,
        DbContext context,
        CancellationToken cancellationToken
    );

    Task OnUnknownOutcomeAsync(
        MailOutboxOutcome outcome,
        DbContext context,
        CancellationToken cancellationToken
    );
}

/// <summary>The item an observer receives; Reason is the classifier's or the rejecting renderer's, never an exception message.</summary>
public sealed record MailOutboxOutcome(
    Guid ItemId,
    string AppId,
    string TemplateKey,
    string Recipient,
    string? CorrelationKey,
    string? Context,
    int Attempts,
    MailFailure? Failure,
    string Reason,
    int? StatusCode
)
{
    public override string ToString() => "[mail outbox outcome]";
}

internal sealed class EfMailOutboxWriter(
    IOptions<MailOutboxOptions> options,
    [FromKeyedServices(MailOutboxRegistration.ProtectorKey)]
        IBinarySecretProtector protector,
    TimeProvider clock,
    ITenantDatabaseRouter? router = null,
    MailAttachmentPolicy? attachmentPolicy = null
) : IMailOutboxWriter
{
    private const int MarkersPerRead = 64;

    private readonly MailAttachmentPolicy _policy = attachmentPolicy
        ?? MailAttachmentPolicy.Default;

    public Task<MailOutboxEnqueueResult> EnqueueAsync(
        MailOutboxItem item,
        DbContext context,
        CancellationToken cancellationToken = default
    ) => EnqueueCoreAsync(item, context, null, cancellationToken);

    internal async Task<Batch> BeginBatchAsync(
        IReadOnlyList<MailOutboxItem> items,
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        var batch = new Batch
        {
            Database = await DatabaseAsync(context, cancellationToken),
        };
        string[] keys =
        [
            .. items
                .Select(item => item?.DeduplicationKey)
                .OfType<string>()
                .Where(key => Key(key))
                .Distinct(StringComparer.OrdinalIgnoreCase),
        ];
        if (
            keys.Length == 0
            || context.Model.FindEntityType(typeof(MailOutboxMarkerRecord))
                is null
        )
        {
            return batch;
        }
        foreach (string[] chunk in keys.Chunk(MarkersPerRead))
        {
            foreach (
                MailOutboxMarkerRecord marker in await context
                    .Set<MailOutboxMarkerRecord>()
                    .AsNoTracking()
                    .Where(
                        MailStoreParts.In<MailOutboxMarkerRecord, string>(
                            row => row.Key,
                            chunk
                        )
                    )
                    .ToArrayAsync(cancellationToken)
            )
            {
                batch.Markers.TryAdd(marker.Key, marker);
            }
        }
        return batch;
    }

    // With a batch, the marker and the database index come from its single
    // reads; a duplicate then carries the item id without a message id.
    internal async Task<MailOutboxEnqueueResult> EnqueueCoreAsync(
        MailOutboxItem item,
        DbContext context,
        Batch? batch,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(context);
        MailOutboxOptions settings = options.Value;
        DateTimeOffset now = clock.GetUtcNow();
        Validate(item, settings, now);
        RequireAttachments(item);
        if (item.DeduplicationKey is { } key)
        {
            RequireMarkers(context);
            MailOutboxMarkerRecord? marker = await FindMarkerAsync(
                key,
                context,
                batch,
                cancellationToken
            );
            if (marker is not null)
            {
                return await DuplicateAsync(
                    marker,
                    context,
                    batch is not null,
                    cancellationToken
                );
            }
        }
        long ticks = now.UtcTicks;
        var id = Guid.CreateVersion7(now);
        byte[] envelope = MailOutboxEnvelope.Model(
            id,
            item,
            batch is not null
                ? batch.Database
                : await DatabaseAsync(context, cancellationToken)
        );
        if (envelope.Length > settings.MaximumPayloadBytes)
        {
            throw new ArgumentException(
                "The outbox item exceeds MaximumPayloadBytes."
            );
        }
        byte[] payload = protector.Protect(
            MailOutboxEnvelope.ModelScope(settings),
            envelope,
            settings.MaximumPayloadBytes
        );
        if (
            item.SupersedeKey is { } supersede
            && context.Database.CurrentTransaction is not null
        )
        {
            await context
                .Set<MailOutboxRecord>()
                .Where(row =>
                    row.State == MailOutboxState.Pending
                    && row.SupersedeKey == supersede
                    && (
                        row.CreatedUtcTicks < ticks
                        || row.CreatedUtcTicks == ticks && row.Id < id
                    )
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                row => row.State,
                                MailOutboxState.Superseded
                            )
                            .SetProperty(row => row.Payload, (byte[]?)null)
                            .SetProperty(
                                row => row.RenderedPayload,
                                (byte[]?)null
                            )
                            .SetProperty(row => row.CompletedUtcTicks, ticks),
                    cancellationToken
                );
        }
        var record = new MailOutboxRecord
        {
            Id = id,
            AppId = item.AppId,
            TemplateKey = item.TemplateKey,
            Recipient = item.Recipient,
            Locale = item.Locale,
            Sender = item.Sender,
            FromAddress = item.From,
            MessageId = id.ToString("N") + "@" + settings.MessageIdDomain,
            State = MailOutboxState.Pending,
            DueUtcTicks = Math.Max(item.NotBefore?.UtcTicks ?? ticks, ticks),
            SupersedeKey = item.SupersedeKey,
            DeduplicationKey = item.DeduplicationKey,
            CorrelationKey = item.CorrelationKey,
            Context = item.Context,
            Payload = payload,
            CreatedUtcTicks = ticks,
            SubjectKey = item.Subject is { } subject
                ? InboxRealtimeGroups.SubjectKey(subject)
                : null,
        };
        context.Set<MailOutboxRecord>().Add(record);
        if (QueuedTraceId.IsMapped<MailOutboxRecord>(context))
        {
            QueuedTraceId.Set(
                context,
                record,
                item.Origin is { } origin
                    ? origin.TraceId
                    : QueuedTraceId.Current()
            );
        }
        if (item.DeduplicationKey is not null)
        {
            TrackMarker(context, item.DeduplicationKey, id, ticks, settings);
        }
        return new(id, record.MessageId, false, record);
    }

    public async Task<bool> AddMarkerAsync(
        string key,
        DbContext context,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        RequireKey(key);
        RequireMarkers(context);
        if (
            await FindMarkerAsync(key, context, null, cancellationToken)
            is not null
        )
        {
            return false;
        }
        TrackMarker(
            context,
            key,
            null,
            clock.GetUtcNow().UtcTicks,
            options.Value
        );
        return true;
    }

    public async Task<IReadOnlySet<string>> ExistingMarkersAsync(
        IReadOnlyList<string> keys,
        DbContext context,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(context);
        RequireMarkers(context);
        foreach (string key in keys)
        {
            RequireKey(key);
        }
        // Matched without case, because a case-insensitive collation treats
        // such keys as one primary key value.
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        found.UnionWith(
            context
                .ChangeTracker.Entries<MailOutboxMarkerRecord>()
                .Where(entry => entry.State == EntityState.Added)
                .Select(entry => entry.Entity.Key)
        );
        foreach (
            string[] chunk in keys.Distinct(StringComparer.OrdinalIgnoreCase)
                .Chunk(MarkersPerRead)
        )
        {
            found.UnionWith(
                await context
                    .Set<MailOutboxMarkerRecord>()
                    .AsNoTracking()
                    .Where(
                        MailStoreParts.In<MailOutboxMarkerRecord, string>(
                            row => row.Key,
                            chunk
                        )
                    )
                    .Select(row => row.Key)
                    .ToArrayAsync(cancellationToken)
            );
        }
        return keys.Where(found.Contains).ToHashSet(StringComparer.Ordinal);
    }

    // What the outbox asks of a recipient alone.
    internal static bool IsRecipient(string? address) => Text(address, 320);

    internal static void Validate(
        MailOutboxItem item,
        MailOutboxOptions options,
        DateTimeOffset now
    )
    {
        bool valid =
            LocalizedMailTemplates.IsIdentifier(item.AppId)
            && LocalizedMailTemplates.IsIdentifier(item.TemplateKey)
            && IsRecipient(item.Recipient)
            && (
                item.Locale is null || MailTemplateLocales.IsLocale(item.Locale)
            )
            && (item.Sender is null || Text(item.Sender, 200))
            && (item.From is null || Text(item.From, 320))
            && Addresses(item.Cc, 49)
            && Addresses(item.Bcc, 49)
            && Addresses(item.ReplyTo, 10)
            && item.Cc.Length + item.Bcc.Length <= 49
            && Key(item.SupersedeKey)
            && Key(item.DeduplicationKey)
            && Key(item.CorrelationKey)
            && item.Context?.Length
                is null
                    or <= MailOutboxItem.MaximumContextLength
            && !item.Images.IsDefault
            && item.Images.Length <= MailInlineImage.MaximumCount
            && item.Images.All(image =>
                image is not null && !image.Content.IsDefault
            )
            && !item.Attachments.IsDefault
            && item.Model.ValueKind == JsonValueKind.Object
            && (
                item.Subject is null || NotificationKeys.IsSubject(item.Subject)
            )
            && (
                item.NotBefore is null
                || item.NotBefore.Value <= now + options.MaximumNotBefore
            );
        if (!valid)
        {
            throw new ArgumentException(
                "Invalid mail outbox item.",
                nameof(item)
            );
        }
        if (
            Encoding.UTF8.GetByteCount(item.Model.GetRawText())
            > options.MaximumModelBytes
        )
        {
            throw new ArgumentException(
                "The outbox model exceeds MaximumModelBytes.",
                nameof(item)
            );
        }
    }

    private void RequireAttachments(MailOutboxItem item)
    {
        if (item.Attachments.IsEmpty)
        {
            return;
        }
        if (!_policy.TryValidate(item.Attachments, true, out _))
        {
            throw new MailAttachmentException(MailAttachmentFailure.NotAllowed);
        }
        if (
            item.Attachments.Where(file => file.Reference is null)
                .Sum(file => file.Length)
            > MailAttachment.MaximumStoredContentBytes
        )
        {
            throw new MailAttachmentException(MailAttachmentFailure.TooLarge);
        }
    }

    // The index of the database the context writes to: null on a host without
    // a router, and a refusal when the router does not know the context.
    private async Task<short?> DatabaseAsync(
        DbContext context,
        CancellationToken cancellationToken
    ) =>
        router is null
            ? null
            : await router.IndexOfAsync(context, cancellationToken)
                ?? throw new InvalidOperationException(
                    "The tenant database router does not know this context."
                );

    private static async Task<MailOutboxMarkerRecord?> FindMarkerAsync(
        string key,
        DbContext context,
        Batch? batch,
        CancellationToken cancellationToken
    )
    {
        MailOutboxMarkerRecord? tracked = context
            .ChangeTracker.Entries<MailOutboxMarkerRecord>()
            .Where(entry => entry.State != EntityState.Deleted)
            .Select(entry => entry.Entity)
            .FirstOrDefault(marker =>
                string.Equals(
                    marker.Key,
                    key,
                    StringComparison.OrdinalIgnoreCase
                )
            );
        if (tracked is null && batch is not null)
        {
            return batch.Markers.GetValueOrDefault(key);
        }
        return tracked
            ?? await context
                .Set<MailOutboxMarkerRecord>()
                .AsNoTracking()
                .Where(row => row.Key == key)
                .FirstOrDefaultAsync(cancellationToken);
    }

    private static async Task<MailOutboxEnqueueResult> DuplicateAsync(
        MailOutboxMarkerRecord marker,
        DbContext context,
        bool withoutMessageId,
        CancellationToken cancellationToken
    )
    {
        if (
            marker.ItemId is not { } itemId
            || !MailStoreParts.Maps<MailOutboxMarkerRecord>(
                context,
                nameof(MailOutboxMarkerRecord.ItemId)
            )
        )
        {
            return new(Guid.Empty, "", true, null);
        }
        if (withoutMessageId)
        {
            return new(itemId, "", true, null);
        }
        string? messageId = await context
            .Set<MailOutboxRecord>()
            .AsNoTracking()
            .Where(row => row.Id == itemId)
            .Select(row => row.MessageId)
            .FirstOrDefaultAsync(cancellationToken);
        return new(itemId, messageId ?? "", true, null);
    }

    private static void TrackMarker(
        DbContext context,
        string key,
        Guid? itemId,
        long ticks,
        MailOutboxOptions options
    ) =>
        context
            .Set<MailOutboxMarkerRecord>()
            .Add(
                new()
                {
                    Key = key,
                    ItemId = itemId,
                    CreatedUtcTicks = ticks,
                    ExpiresUtcTicks = options.MarkerRetention is { } retention
                        ? ticks + retention.Ticks
                        : null,
                }
            );

    private static void RequireMarkers(DbContext context)
    {
        if (
            context.Model.FindEntityType(typeof(MailOutboxMarkerRecord)) is null
        )
        {
            throw new InvalidOperationException(
                "Map MailOutboxMarkerRecord in the context to use deduplication markers."
            );
        }
    }

    private static void RequireKey(string key)
    {
        if (!Key(key) || key is null)
        {
            throw new ArgumentException(
                "Marker keys are 1 to 100 characters without control characters.",
                nameof(key)
            );
        }
    }

    private static bool Key(string? value) =>
        value is null || Text(value, MailOutboxItem.MaximumKeyLength);

    private static bool Text(string? value, int maximum) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= maximum
        && !value.Any(char.IsControl);

    private static bool Addresses(ImmutableArray<string> values, int maximum) =>
        !values.IsDefault
        && values.Length <= maximum
        && values.All(value => Text(value, 320));

    // What a batch reads once for all its items: the markers that already
    // exist, by key without case like the tracked ones, and the database
    // index of the context.
    internal sealed class Batch
    {
        public Dictionary<string, MailOutboxMarkerRecord> Markers { get; } =
            new(StringComparer.OrdinalIgnoreCase);

        public short? Database { get; init; }
    }
}
