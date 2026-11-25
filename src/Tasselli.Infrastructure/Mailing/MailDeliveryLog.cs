using Fabricators.Application.Mailing;
using Fabricators.Kernel.Common.Pagination;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace Fabricators.Infrastructure.Mailing;

/// <summary>
/// One delivery log row. Recipient, TemplateKey, Locale, Subject, Status, Error
/// and AttemptedUtcTicks are core columns; a host may Ignore() every other one.
/// </summary>
public sealed class MailDeliveryLogRecord
{
    public Guid Id { get; set; }
    public string Recipient { get; set; } = "";
    public string TemplateKey { get; set; } = "";
    public string Locale { get; set; } = "";
    public string Subject { get; set; } = "";
    public MailDeliveryStatus Status { get; set; }
    public string? Error { get; set; }
    public long AttemptedUtcTicks { get; set; }
    public string? AppId { get; set; }
    public MailFailure? Failure { get; set; }
    public int? StatusCode { get; set; }
    public string? ProviderErrorCode { get; set; }
    public string? Transport { get; set; }
    public string? ConnectionId { get; set; }
    public string? MessageId { get; set; }
    public string? ProviderMessageId { get; set; }
    public Guid? ProviderRequestId { get; set; }
    public Guid? OutboxItemId { get; set; }
    public int? Attempt { get; set; }
    public string? TemplateRevision { get; set; }
    public string? LayoutRevision { get; set; }
    public string? CorrelationKey { get; set; }

    public override string ToString() => "[mail delivery log record]";
}

/// <summary>
/// Maps the delivery log. customize runs last, so a host can rename columns,
/// convert ticks with TicksAsDateTimeOffset on SQL Server or PostgreSQL, change
/// lengths or Ignore() optional columns of an existing table.
/// </summary>
public sealed class MailDeliveryLogConfiguration(
    string? schema = null,
    string table = "mail_delivery_log",
    bool optionalIndexes = true,
    Action<EntityTypeBuilder<MailDeliveryLogRecord>>? customize = null
) : IEntityTypeConfiguration<MailDeliveryLogRecord>
{
    /// <summary>Stores UTC ticks as a datetimeoffset/timestamptz column; SQL Server and PostgreSQL only.</summary>
    public static ValueConverter<long, DateTimeOffset> TicksAsDateTimeOffset =>
        MailStoreParts.Ticks;

    public void Configure(EntityTypeBuilder<MailDeliveryLogRecord> builder)
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.Recipient).IsRequired().HasMaxLength(320);
        builder.Property(row => row.TemplateKey).IsRequired().HasMaxLength(128);
        builder
            .Property(row => row.Locale)
            .IsRequired()
            .HasMaxLength(MailTemplateLocales.MaximumLocaleLength);
        builder.Property(row => row.Subject).IsRequired().HasMaxLength(200);
        builder.Property(row => row.Error).HasMaxLength(1000);
        builder.Property(row => row.AppId).HasMaxLength(128);
        builder.Property(row => row.ProviderErrorCode).HasMaxLength(64);
        builder
            .Property(row => row.Transport)
            .HasMaxLength(MailTransportNames.MaximumLength);
        builder.Property(row => row.ConnectionId).HasMaxLength(200);
        builder.Property(row => row.MessageId).HasMaxLength(200);
        builder.Property(row => row.ProviderMessageId).HasMaxLength(64);
        builder.Property(row => row.TemplateRevision).HasMaxLength(64);
        builder.Property(row => row.LayoutRevision).HasMaxLength(64);
        builder.Property(row => row.CorrelationKey).HasMaxLength(100);
        builder.HasIndex(row => row.AttemptedUtcTicks);
        if (optionalIndexes)
        {
            builder.HasIndex(row => new
            {
                row.Recipient,
                row.AttemptedUtcTicks,
            });
            builder.HasIndex(row => row.OutboxItemId);
        }
        customize?.Invoke(builder);
    }
}

/// <summary>
/// The EF delivery log. It truncates text to the lengths the host maps, so
/// a narrower existing column never fails a write, and never writes a column
/// the host ignores.
/// </summary>
public sealed class EfMailDeliveryLog<TContext>(
    IDbContextFactory<TContext> factory
) : IMailDeliveryLog
    where TContext : DbContext
{
    public const int MaximumPageSize = 100;
    private const int PurgeBatchSize = 500;

    public async Task RecordAsync(
        MailDeliveryRecord record,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(record);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        if (!MailDeliveryLogRows.Add(context, record))
        {
            throw new InvalidOperationException(
                "Map MailDeliveryLogRecord in the context before writing the delivery log."
            );
        }
        await context.SaveChangesAsync(cancellationToken);
    }

    public async Task<OffsetPage<MailDeliveryEntry>> QueryAsync(
        MailDeliveryFilter filter,
        OffsetPaginationRequest page,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(filter);
        ArgumentNullException.ThrowIfNull(page);
        if (page.Limit > MaximumPageSize)
        {
            throw new ArgumentException(
                "Delivery log pages hold at most 100 rows.",
                nameof(page)
            );
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IQueryable<MailDeliveryLogRecord> rows = context
            .Set<MailDeliveryLogRecord>()
            .AsNoTracking();
        if (filter.From is { } from)
        {
            long ticks = from.UtcTicks;
            rows = rows.Where(row => row.AttemptedUtcTicks >= ticks);
        }
        if (filter.To is { } to)
        {
            long ticks = to.UtcTicks;
            rows = rows.Where(row => row.AttemptedUtcTicks < ticks);
        }
        if (filter.Recipient is { } recipient)
        {
            rows = rows.Where(row => row.Recipient == recipient);
        }
        if (filter.TemplateKey is { } key)
        {
            rows = rows.Where(row => row.TemplateKey == key);
        }
        if (filter.Status is { } status)
        {
            rows = rows.Where(row => row.Status == status);
        }
        if (filter.Failure is { } failure)
        {
            Require(context, nameof(MailDeliveryLogRecord.Failure));
            rows = rows.Where(row => row.Failure == failure);
        }
        if (filter.OutboxItemId is { } item)
        {
            Require(context, nameof(MailDeliveryLogRecord.OutboxItemId));
            rows = rows.Where(row => row.OutboxItemId == item);
        }
        if (filter.CorrelationKey is { } correlation)
        {
            Require(context, nameof(MailDeliveryLogRecord.CorrelationKey));
            rows = rows.Where(row => row.CorrelationKey == correlation);
        }
        if (filter.MessageId is { } messageId)
        {
            Require(context, nameof(MailDeliveryLogRecord.MessageId));
            rows = rows.Where(row => row.MessageId == messageId);
        }
        MailDeliveryLogRecord[] window = await rows.OrderByDescending(row =>
                row.AttemptedUtcTicks
            )
            .ThenByDescending(row => row.Id)
            .Skip(page.Offset)
            .Take(page.WindowSize)
            .ToArrayAsync(cancellationToken);
        return OffsetPage<MailDeliveryEntry>.FromWindow(
            page,
            [.. window.Select(MailDeliveryLogRows.Entry)]
        );
    }

    public async Task<int> PurgeAsync(
        DateTimeOffset before,
        CancellationToken cancellationToken = default
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await MailStoreParts.DeleteBeforeAsync(
            context.Set<MailDeliveryLogRecord>(),
            row => row.AttemptedUtcTicks,
            before.UtcTicks,
            PurgeBatchSize,
            cancellationToken
        );
    }

    private static void Require(TContext context, string property) =>
        MailStoreParts.RequireMapped<MailDeliveryLogRecord>(context, property);
}

internal static class MailDeliveryLogRows
{
    // Adds a tracked row; false when the context does not map the log.
    public static bool Add(DbContext context, MailDeliveryRecord record)
    {
        if (context.Model.FindEntityType(typeof(MailDeliveryLogRecord)) is null)
        {
            return false;
        }
        if (
            record.Transport is not null
            && !MailTransportNames.IsValid(record.Transport)
        )
        {
            throw new ArgumentException(
                "Transport names are 1 to 32 lower-case letters, digits or hyphens."
            );
        }
        string? Bound(string property, string? value) =>
            MailStoreParts.Bound<MailDeliveryLogRecord>(
                context,
                property,
                value
            );
        context
            .Set<MailDeliveryLogRecord>()
            .Add(
                new()
                {
                    Id = record.Id ?? Guid.CreateVersion7(record.AttemptedAt),
                    Recipient = Bound(
                        nameof(record.Recipient),
                        record.Recipient
                    )!,
                    TemplateKey = Bound(
                        nameof(record.TemplateKey),
                        record.TemplateKey
                    )!,
                    Locale = Bound(nameof(record.Locale), record.Locale)!,
                    Subject = Bound(nameof(record.Subject), record.Subject)
                        ?? "",
                    Status = record.Status,
                    Error = Bound(nameof(record.Error), record.Error),
                    AttemptedUtcTicks = record.AttemptedAt.UtcTicks,
                    AppId = Bound(nameof(record.AppId), record.AppId),
                    Failure = record.Failure,
                    StatusCode = record.StatusCode,
                    ProviderErrorCode = Bound(
                        nameof(record.ProviderErrorCode),
                        record.ProviderErrorCode
                    ),
                    Transport = record.Transport,
                    ConnectionId = Bound(
                        nameof(record.ConnectionId),
                        record.ConnectionId
                    ),
                    MessageId = Bound(
                        nameof(record.MessageId),
                        record.MessageId
                    ),
                    ProviderMessageId = Bound(
                        nameof(record.ProviderMessageId),
                        record.ProviderMessageId
                    ),
                    ProviderRequestId = record.ProviderRequestId,
                    OutboxItemId = record.OutboxItemId,
                    Attempt = record.Attempt,
                    TemplateRevision = Bound(
                        nameof(record.TemplateRevision),
                        record.TemplateRevision
                    ),
                    LayoutRevision = Bound(
                        nameof(record.LayoutRevision),
                        record.LayoutRevision
                    ),
                    CorrelationKey = Bound(
                        nameof(record.CorrelationKey),
                        record.CorrelationKey
                    ),
                }
            );
        return true;
    }

    // EF leaves ignored columns at their default, so they read back as null.
    public static MailDeliveryEntry Entry(MailDeliveryLogRecord row) =>
        new(
            row.Id,
            new(
                row.Recipient,
                row.TemplateKey,
                row.Locale,
                row.Subject,
                row.Status,
                new DateTimeOffset(row.AttemptedUtcTicks, TimeSpan.Zero)
            )
            {
                Id = row.Id,
                Error = row.Error,
                AppId = row.AppId,
                Failure = row.Failure,
                StatusCode = row.StatusCode,
                ProviderErrorCode = row.ProviderErrorCode,
                Transport = row.Transport,
                ConnectionId = row.ConnectionId,
                MessageId = row.MessageId,
                ProviderMessageId = row.ProviderMessageId,
                ProviderRequestId = row.ProviderRequestId,
                OutboxItemId = row.OutboxItemId,
                Attempt = row.Attempt,
                TemplateRevision = row.TemplateRevision,
                LayoutRevision = row.LayoutRevision,
                CorrelationKey = row.CorrelationKey,
            }
        );
}
