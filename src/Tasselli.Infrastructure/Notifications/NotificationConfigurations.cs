using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

/// <summary>
/// Maps the notification tables. Each configuration takes an optional schema,
/// the table name and a customize hook that runs last. The host maps them in
/// every database that holds notifications and generates its migrations.
/// </summary>
public static class NotificationModel
{
    public const int SubjectKeyLength = 64;
    public const int CatalogRevisionLength = 128;
    public const int ErrorLength = 64;
    public const int CursorLength = 200;
    public const int AddressLength = 320;
    public const int PeriodKeyLength = 32;
    public const int AuthorityLength = 128;

    /// <summary>Applies the eleven configurations with their default table names.</summary>
    public static ModelBuilder ApplyTasselliNotifications(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder
            .ApplyConfiguration(new NotificationConfiguration(schema))
            .ApplyConfiguration(new NotificationTextConfiguration(schema))
            .ApplyConfiguration(new NotificationMentionConfiguration(schema))
            .ApplyConfiguration(new NotificationReadConfiguration(schema))
            .ApplyConfiguration(new NotificationReadMarkConfiguration(schema))
            .ApplyConfiguration(new NotificationDeliveryConfiguration(schema))
            .ApplyConfiguration(new NotificationRecipientConfiguration(schema))
            .ApplyConfiguration(new NotificationDigestConfiguration(schema))
            .ApplyConfiguration(new NotificationPreferenceConfiguration(schema))
            .ApplyConfiguration(
                new NotificationDigestSettingConfiguration(schema)
            )
            .ApplyConfiguration(
                new NotificationUnsubscribeTargetConfiguration(schema)
            );
    }

    /// <summary>
    /// Adds the table of the push, notification_pushes, which the dispatcher
    /// needs when a type allows InboxChannel.Push. Call it beside
    /// ApplyTasselliNotifications in every database that holds notifications,
    /// and generate the migration.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <param name="schema">The schema of the table, or null.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliNotificationPush(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder.ApplyConfiguration(
            new NotificationPushConfiguration(schema)
        );
    }

    // A host without push has no such table, and nothing may ask for it.
    internal static bool MapsPush(DbContext context) =>
        context.Model.FindEntityType(typeof(NotificationPushRecord))
            is not null;

    /// <summary>
    /// Adds the nullable column TraceId and its index to notifications: every
    /// publication then stores the W3C trace id of its request, and a mail
    /// made from the notification takes it when ApplyTasselliMailTraceId maps
    /// the outbox. Read it with EF.Property. Call it after
    /// ApplyTasselliNotifications, and generate the migration. It throws when
    /// the notifications are not mapped yet or already have such a column.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliNotificationTraceId(
        this ModelBuilder modelBuilder
    ) =>
        QueuedTraceId.Map<NotificationRecord>(
            modelBuilder,
            nameof(ApplyTasselliNotificationTraceId),
            nameof(ApplyTasselliNotifications)
        );

    /// <summary>
    /// Adds the nullable column WithdrawalKey and its index to notifications,
    /// which InboxPublication.WithdrawalKey and INotificationWriter.WithdrawAsync
    /// need. The column holds a hash of the key. Call it after
    /// ApplyTasselliNotifications in every database that holds notifications,
    /// and generate the migration. It throws when the notifications are not
    /// mapped yet or already have such a column.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliNotificationWithdrawal(
        this ModelBuilder modelBuilder
    ) =>
        NotificationWithdrawal.Map(
            modelBuilder,
            nameof(ApplyTasselliNotificationWithdrawal)
        );
}

public sealed class NotificationConfiguration(
    string? schema = null,
    string table = "notifications",
    Action<EntityTypeBuilder<NotificationRecord>>? customize = null
) : IEntityTypeConfiguration<NotificationRecord>
{
    public void Configure(EntityTypeBuilder<NotificationRecord> builder)
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.Scope)
            .IsRequired()
            .HasMaxLength(NotificationKeys.MaximumScopeLength);
        builder
            .Property(row => row.PublisherApp)
            .IsRequired()
            .HasMaxLength(128);
        builder
            .Property(row => row.Type)
            .IsRequired()
            .HasMaxLength(NotificationKeys.MaximumTypeLength);
        builder
            .Property(row => row.AudienceKey)
            .IsRequired()
            .HasMaxLength(NotificationKeys.MaximumKeyLength);
        builder
            .Property(row => row.ActorKey)
            .HasMaxLength(NotificationModel.SubjectKeyLength);
        builder
            .Property(row => row.SourceKey)
            .IsRequired()
            .HasMaxLength(NotificationKeys.MaximumKeyLength);
        builder
            .Property(row => row.Params)
            .HasMaxLength(NotificationKeys.MaximumParameterBytes);
        builder
            .Property(row => row.Link)
            .HasMaxLength(NotificationKeys.MaximumLinkLength);
        builder.HasIndex(row => new
        {
            row.Scope,
            row.AudienceKind,
            row.AudienceKey,
            row.CreatedUtcTicks,
            row.Id,
        });
        builder.HasIndex(row => new { row.AudienceKind, row.AudienceKey });
        builder
            .HasIndex(row => new
            {
                row.Scope,
                row.PublisherApp,
                row.SourceKey,
            })
            .IsUnique();
        builder.HasIndex(row => row.ExpiresUtcTicks);
        builder.HasIndex(row => row.ActorKey);
        customize?.Invoke(builder);
    }
}

public sealed class NotificationTextConfiguration(
    string? schema = null,
    string table = "notification_texts",
    Action<EntityTypeBuilder<NotificationTextRecord>>? customize = null
) : IEntityTypeConfiguration<NotificationTextRecord>
{
    public void Configure(EntityTypeBuilder<NotificationTextRecord> builder)
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => new { row.NotificationId, row.Locale });
        builder
            .Property(row => row.Locale)
            .HasMaxLength(MailTemplateLocales.MaximumLocaleLength);
        builder
            .Property(row => row.Title)
            .IsRequired()
            .HasMaxLength(NotificationKeys.MaximumTitleLength);
        builder
            .Property(row => row.Text)
            .IsRequired()
            .HasMaxLength(NotificationKeys.MaximumTextLength);
        builder
            .Property(row => row.CatalogRevision)
            .HasMaxLength(NotificationModel.CatalogRevisionLength);
        customize?.Invoke(builder);
    }
}

public sealed class NotificationMentionConfiguration(
    string? schema = null,
    string table = "notification_mentions",
    Action<EntityTypeBuilder<NotificationMentionRecord>>? customize = null
) : IEntityTypeConfiguration<NotificationMentionRecord>
{
    public void Configure(EntityTypeBuilder<NotificationMentionRecord> builder)
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => new { row.NotificationId, row.SubjectKey });
        builder
            .Property(row => row.SubjectKey)
            .HasMaxLength(NotificationModel.SubjectKeyLength);
        builder.HasIndex(row => row.SubjectKey);
        customize?.Invoke(builder);
    }
}

public sealed class NotificationReadConfiguration(
    string? schema = null,
    string table = "notification_reads",
    Action<EntityTypeBuilder<NotificationReadRecord>>? customize = null
) : IEntityTypeConfiguration<NotificationReadRecord>
{
    public void Configure(EntityTypeBuilder<NotificationReadRecord> builder)
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => new { row.SubjectKey, row.NotificationId });
        // The purge of expired notifications deletes their reads.
        builder.HasIndex(row => row.NotificationId);
        builder
            .Property(row => row.SubjectKey)
            .HasMaxLength(NotificationModel.SubjectKeyLength);
        customize?.Invoke(builder);
    }
}

public sealed class NotificationReadMarkConfiguration(
    string? schema = null,
    string table = "notification_read_marks",
    Action<EntityTypeBuilder<NotificationReadMarkRecord>>? customize = null
) : IEntityTypeConfiguration<NotificationReadMarkRecord>
{
    public void Configure(EntityTypeBuilder<NotificationReadMarkRecord> builder)
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => new { row.SubjectKey, row.Scope });
        builder
            .Property(row => row.SubjectKey)
            .HasMaxLength(NotificationModel.SubjectKeyLength);
        builder
            .Property(row => row.Scope)
            .HasMaxLength(NotificationKeys.MaximumScopeLength);
        customize?.Invoke(builder);
    }
}

public sealed class NotificationDeliveryConfiguration(
    string? schema = null,
    string table = "notification_deliveries",
    Action<EntityTypeBuilder<NotificationDeliveryRecord>>? customize = null
) : IEntityTypeConfiguration<NotificationDeliveryRecord>
{
    public void Configure(EntityTypeBuilder<NotificationDeliveryRecord> builder)
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.Cursor)
            .HasMaxLength(NotificationModel.CursorLength);
        builder
            .Property(row => row.LastError)
            .HasMaxLength(NotificationModel.ErrorLength);
        builder
            .Property(row => row.SnapshotAddress)
            .HasMaxLength(NotificationModel.AddressLength);
        builder.HasIndex(row => new { row.State, row.DueUtcTicks });
        builder.HasIndex(row => new { row.State, row.LeaseExpiresUtcTicks });
        builder.HasIndex(row => row.NotificationId);
        customize?.Invoke(builder);
    }
}

public sealed class NotificationRecipientConfiguration(
    string? schema = null,
    string table = "notification_recipients",
    Action<EntityTypeBuilder<NotificationRecipientRecord>>? customize = null
) : IEntityTypeConfiguration<NotificationRecipientRecord>
{
    public void Configure(
        EntityTypeBuilder<NotificationRecipientRecord> builder
    )
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.SubjectKey)
            .IsRequired()
            .HasMaxLength(NotificationModel.SubjectKeyLength);
        builder
            .HasIndex(row => new { row.DeliveryId, row.SubjectKey })
            .IsUnique();
        builder.HasIndex(row => row.SubjectKey);
        builder.HasIndex(row => row.DigestId);
        customize?.Invoke(builder);
    }
}

public sealed class NotificationDigestConfiguration(
    string? schema = null,
    string table = "notification_digests",
    Action<EntityTypeBuilder<NotificationDigestRecord>>? customize = null
) : IEntityTypeConfiguration<NotificationDigestRecord>
{
    public void Configure(EntityTypeBuilder<NotificationDigestRecord> builder)
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.SubjectKey)
            .IsRequired()
            .HasMaxLength(NotificationModel.SubjectKeyLength);
        builder
            .Property(row => row.Scope)
            .IsRequired()
            .HasMaxLength(NotificationKeys.MaximumScopeLength);
        builder
            .Property(row => row.PeriodKey)
            .IsRequired()
            .HasMaxLength(NotificationModel.PeriodKeyLength);
        builder
            .Property(row => row.SubjectAuthority)
            .HasMaxLength(NotificationModel.AuthorityLength);
        builder
            .Property(row => row.LastError)
            .HasMaxLength(NotificationModel.ErrorLength);
        builder
            .HasIndex(row => new
            {
                row.SubjectKey,
                row.Scope,
                row.PeriodKey,
            })
            .IsUnique();
        builder.HasIndex(row => new { row.State, row.DueUtcTicks });
        builder.HasIndex(row => new { row.State, row.LeaseExpiresUtcTicks });
        builder.HasIndex(row => row.SubjectKey);
        customize?.Invoke(builder);
    }
}

public sealed class NotificationPushConfiguration(
    string? schema = null,
    string table = "notification_pushes",
    Action<EntityTypeBuilder<NotificationPushRecord>>? customize = null
) : IEntityTypeConfiguration<NotificationPushRecord>
{
    public void Configure(EntityTypeBuilder<NotificationPushRecord> builder)
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.SubjectKey)
            .IsRequired()
            .HasMaxLength(NotificationModel.SubjectKeyLength);
        builder.Property(row => row.DeviceHash).IsRequired().HasMaxLength(64);
        builder
            .Property(row => row.Locale)
            .HasMaxLength(MailTemplateLocales.MaximumLocaleLength);
        builder
            .Property(row => row.SubjectAuthority)
            .HasMaxLength(NotificationModel.AuthorityLength);
        builder
            .HasIndex(row => new
            {
                row.DeliveryId,
                row.SubjectKey,
                row.DeviceHash,
            })
            .IsUnique();
        builder.HasIndex(row => new { row.State, row.DueUtcTicks });
        builder.HasIndex(row => new { row.State, row.LeaseExpiresUtcTicks });
        builder.HasIndex(row => row.ExpiresUtcTicks);
        builder.HasIndex(row => row.SubjectKey);
        customize?.Invoke(builder);
    }
}

public sealed class NotificationPreferenceConfiguration(
    string? schema = null,
    string table = "notification_preferences",
    Action<EntityTypeBuilder<NotificationPreferenceRecord>>? customize = null
) : IEntityTypeConfiguration<NotificationPreferenceRecord>
{
    public void Configure(
        EntityTypeBuilder<NotificationPreferenceRecord> builder
    )
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => new
        {
            row.SubjectKey,
            row.Scope,
            row.Type,
            row.Channel,
        });
        builder
            .Property(row => row.SubjectKey)
            .HasMaxLength(NotificationModel.SubjectKeyLength);
        builder
            .Property(row => row.Scope)
            .HasMaxLength(NotificationKeys.MaximumScopeLength);
        builder
            .Property(row => row.Type)
            .HasMaxLength(NotificationKeys.MaximumTypeLength);
        customize?.Invoke(builder);
    }
}

public sealed class NotificationDigestSettingConfiguration(
    string? schema = null,
    string table = "notification_digest_settings",
    Action<EntityTypeBuilder<NotificationDigestSettingRecord>>? customize = null
) : IEntityTypeConfiguration<NotificationDigestSettingRecord>
{
    public void Configure(
        EntityTypeBuilder<NotificationDigestSettingRecord> builder
    )
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => new { row.SubjectKey, row.Scope });
        builder
            .Property(row => row.SubjectKey)
            .HasMaxLength(NotificationModel.SubjectKeyLength);
        builder
            .Property(row => row.Scope)
            .HasMaxLength(NotificationKeys.MaximumScopeLength);
        customize?.Invoke(builder);
    }
}

public sealed class NotificationUnsubscribeTargetConfiguration(
    string? schema = null,
    string table = "notification_unsubscribe_targets",
    Action<EntityTypeBuilder<NotificationUnsubscribeTargetRecord>>? customize =
        null
) : IEntityTypeConfiguration<NotificationUnsubscribeTargetRecord>
{
    public void Configure(
        EntityTypeBuilder<NotificationUnsubscribeTargetRecord> builder
    )
    {
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.SubjectKey)
            .IsRequired()
            .HasMaxLength(NotificationModel.SubjectKeyLength);
        builder
            .Property(row => row.Scope)
            .IsRequired()
            .HasMaxLength(NotificationKeys.MaximumScopeLength);
        builder
            .Property(row => row.Type)
            .IsRequired()
            .HasMaxLength(NotificationKeys.MaximumTypeLength);
        builder
            .HasIndex(row => new
            {
                row.SubjectKey,
                row.Scope,
                row.Kind,
                row.Type,
            })
            .IsUnique();
        builder.HasIndex(row => row.ExpiresUtcTicks);
        builder.HasIndex(row => row.SubjectKey);
        customize?.Invoke(builder);
    }
}
