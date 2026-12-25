using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Tasselli.Application.Mailing;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>
/// One outbox row. Payload and RenderedPayload are encrypted and nulled at
/// terminal states. A host adds its own columns as shadow properties in the
/// configuration's customize hook.
/// </summary>
public sealed class MailOutboxRecord
{
    public Guid Id { get; set; }
    public string AppId { get; set; } = "";
    public string TemplateKey { get; set; } = "";
    public string Recipient { get; set; } = "";
    public string? Locale { get; set; }
    public string? Sender { get; set; }
    public string? FromAddress { get; set; }
    public string MessageId { get; set; } = "";
    public MailOutboxState State { get; set; }
    public int Attempts { get; set; }

    /// <summary>Attempts whose outcome is unknown; such an item never ends Failed.</summary>
    public int UnknownAttempts { get; set; }
    public long DueUtcTicks { get; set; }
    public Guid? LeaseToken { get; set; }
    public long? LeaseExpiresUtcTicks { get; set; }
    public long? SubmissionStartedUtcTicks { get; set; }
    public string? SupersedeKey { get; set; }
    public string? DeduplicationKey { get; set; }
    public string? CorrelationKey { get; set; }
    public string? Context { get; set; }
    public byte[]? Payload { get; set; }
    public byte[]? RenderedPayload { get; set; }
    public string? ResolvedLocale { get; set; }
    public string? TemplateRevision { get; set; }
    public string? LayoutRevision { get; set; }
    public MailFailure? LastFailure { get; set; }
    public int? LastStatusCode { get; set; }
    public string? LastError { get; set; }
    public bool NotifyPending { get; set; }

    /// <summary>Failed observer deliveries; at MaxObserverAttempts the outbox stops trying.</summary>
    public int NotifyAttempts { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long? CompletedUtcTicks { get; set; }

    /// <summary>
    /// The account key of MailOutboxItem.Subject, or null. The subject
    /// erasure finds the row by it and clears it when it redacts the row.
    /// </summary>
    public string? SubjectKey { get; set; }

    public override string ToString() => "[mail outbox record]";
}

/// <summary>
/// Maps the outbox. customize runs last. DueUtcTicks and LeaseExpiresUtcTicks
/// must stay ticks on SQLite; any tick column may use TicksAsDateTimeOffset on
/// SQL Server and PostgreSQL. No index is filtered. A host that Ignore()s
/// SubjectKey stores no subject and the erasure matches mail by spelling only.
/// </summary>
public sealed class MailOutboxConfiguration(
    string? schema = null,
    string table = "mail_outbox",
    Action<EntityTypeBuilder<MailOutboxRecord>>? customize = null
) : IEntityTypeConfiguration<MailOutboxRecord>
{
    /// <summary>Stores UTC ticks as a datetimeoffset/timestamptz column; SQL Server and PostgreSQL only.</summary>
    public static ValueConverter<long, DateTimeOffset> TicksAsDateTimeOffset =>
        MailStoreParts.Ticks;

    public void Configure(EntityTypeBuilder<MailOutboxRecord> builder)
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.AppId).IsRequired().HasMaxLength(128);
        builder.Property(row => row.TemplateKey).IsRequired().HasMaxLength(128);
        builder.Property(row => row.Recipient).IsRequired().HasMaxLength(320);
        builder
            .Property(row => row.Locale)
            .HasMaxLength(MailTemplateLocales.MaximumLocaleLength);
        builder.Property(row => row.Sender).HasMaxLength(200);
        builder.Property(row => row.FromAddress).HasMaxLength(320);
        builder.Property(row => row.MessageId).IsRequired().HasMaxLength(200);
        builder
            .Property(row => row.SupersedeKey)
            .HasMaxLength(MailOutboxItem.MaximumKeyLength);
        builder
            .Property(row => row.DeduplicationKey)
            .HasMaxLength(MailOutboxItem.MaximumKeyLength);
        builder
            .Property(row => row.CorrelationKey)
            .HasMaxLength(MailOutboxItem.MaximumKeyLength);
        builder
            .Property(row => row.Context)
            .HasMaxLength(MailOutboxItem.MaximumContextLength);
        builder
            .Property(row => row.ResolvedLocale)
            .HasMaxLength(MailTemplateLocales.MaximumLocaleLength);
        builder.Property(row => row.TemplateRevision).HasMaxLength(64);
        builder.Property(row => row.LayoutRevision).HasMaxLength(64);
        builder.Property(row => row.LastError).HasMaxLength(512);
        builder.Property(row => row.SubjectKey).HasMaxLength(64);
        builder.HasIndex(row => new { row.State, row.DueUtcTicks });
        builder.HasIndex(row => new { row.State, row.LeaseExpiresUtcTicks });
        builder.HasIndex(row => new { row.SupersedeKey, row.CreatedUtcTicks });
        builder.HasIndex(row => row.CompletedUtcTicks);
        builder.HasIndex(row => row.CorrelationKey);
        builder.HasIndex(row => row.NotifyPending);
        builder.HasIndex(row => row.SubjectKey);
        customize?.Invoke(builder);
    }
}

/// <summary>Optional additions to the mail tables.</summary>
public static class MailModelBuilderExtensions
{
    /// <summary>
    /// Adds the nullable column TraceId and its index to mail_outbox: every
    /// enqueue then stores the W3C trace id of its request, for
    /// MailOutboxFilter.TraceId and MailOutboxEntry.TraceId. Call it after
    /// MailOutboxConfiguration is applied, and generate the migration. It
    /// throws when the outbox is not mapped yet or already has such a column.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliMailTraceId(
        this ModelBuilder modelBuilder
    ) =>
        QueuedTraceId.Map<MailOutboxRecord>(
            modelBuilder,
            nameof(ApplyTasselliMailTraceId),
            nameof(MailOutboxConfiguration)
        );
}

/// <summary>
/// A deduplication marker. ItemId is null for a marker that stands for several
/// mails, and a null ExpiresUtcTicks is never purged.
/// </summary>
public sealed class MailOutboxMarkerRecord
{
    public string Key { get; set; } = "";
    public Guid? ItemId { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long? ExpiresUtcTicks { get; set; }

    public override string ToString() => "[mail outbox marker]";
}

/// <summary>
/// Maps the markers. customize runs last; a host that Ignore()s
/// ExpiresUtcTicks disables marker purging, and one that ignores ItemId keeps
/// working with its existing table.
/// </summary>
public sealed class MailOutboxMarkerConfiguration(
    string? schema = null,
    string table = "mail_outbox_markers",
    Action<EntityTypeBuilder<MailOutboxMarkerRecord>>? customize = null
) : IEntityTypeConfiguration<MailOutboxMarkerRecord>
{
    /// <summary>Stores UTC ticks as a datetimeoffset/timestamptz column; SQL Server and PostgreSQL only.</summary>
    public static ValueConverter<long, DateTimeOffset> TicksAsDateTimeOffset =>
        MailStoreParts.Ticks;

    public void Configure(EntityTypeBuilder<MailOutboxMarkerRecord> builder)
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => row.Key);
        builder
            .Property(row => row.Key)
            .HasMaxLength(MailOutboxItem.MaximumKeyLength);
        builder.HasIndex(row => row.ExpiresUtcTicks);
        customize?.Invoke(builder);
    }
}
