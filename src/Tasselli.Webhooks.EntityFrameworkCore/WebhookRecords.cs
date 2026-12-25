using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

/// <summary>
/// Maps the six webhook tables. No filter, check constraint, SQL default or
/// foreign key to product tables; generate the migration with EF tooling.
/// </summary>
public static class WebhookModelBuilderExtensions
{
    /// <summary>
    /// Maps webhook_subscriptions, webhook_secrets, webhook_messages,
    /// webhook_message_subjects, webhook_deliveries and webhook_attempts under
    /// one schema, in every database that holds a scope's webhooks.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <param name="schema">The schema, or null for the default one.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliWebhooks(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder
            .ApplyConfiguration(new WebhookSubscriptionConfiguration(schema))
            .ApplyConfiguration(new WebhookSecretConfiguration(schema))
            .ApplyConfiguration(new WebhookMessageConfiguration(schema))
            .ApplyConfiguration(new WebhookMessageSubjectConfiguration(schema))
            .ApplyConfiguration(new WebhookDeliveryConfiguration(schema))
            .ApplyConfiguration(new WebhookAttemptConfiguration(schema));
    }

    /// <summary>
    /// Maps webhook_scope_groups, the group of each scope, for
    /// PerGroupInFlight and IWebhookScopeGroups. Only a host that uses them
    /// calls it, next to ApplyTasselliWebhooks, and generates the migration.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <param name="schema">The schema, or null for the default one.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliWebhookGroups(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder.ApplyConfiguration(
            new WebhookScopeGroupConfiguration(schema)
        );
    }

    /// <summary>
    /// Adds the nullable column TraceId and its index to webhook_messages:
    /// every publication, test message and challenge then stores the W3C trace
    /// id of its request, for IWebhookTraceReader. Call it after
    /// ApplyTasselliWebhooks, and generate the migration. It throws when the
    /// messages are not mapped yet or already have such a column.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliWebhookTraceId(
        this ModelBuilder modelBuilder
    ) =>
        QueuedTraceId.Map<WebhookMessageRecord>(
            modelBuilder,
            nameof(ApplyTasselliWebhookTraceId),
            nameof(ApplyTasselliWebhooks)
        );
}

// The state of a message on its way to the subscriptions.
internal enum WebhookMessageState
{
    Pending = 0,
    FanningOut = 1,
    FannedOut = 2,
}

// The names the sealed values bind into their protection scopes, whatever
// table name a host maps.
internal static class WebhookTableNames
{
    public const string Subscriptions = "webhook_subscriptions";
    public const string Secrets = "webhook_secrets";
    public const string Messages = "webhook_messages";
    public const string Subjects = "webhook_message_subjects";
    public const string Deliveries = "webhook_deliveries";
    public const string Attempts = "webhook_attempts";
    public const string ScopeGroups = "webhook_scope_groups";
}

internal sealed class WebhookSubscriptionRecord
{
    public Guid Id { get; set; }
    public string Scope { get; set; } = "";
    public string Url { get; set; } = "";

    // Space-separated type keys; empty with AllTypes.
    public string Types { get; set; } = "";
    public bool AllTypes { get; set; }
    public string? Description { get; set; }
    public WebhookSubscriptionState State { get; set; }
    public WebhookDisableReason? DisabledReason { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long UrlChangedUtcTicks { get; set; }
    public string? CreatedBy { get; set; }
    public string? UpdatedBy { get; set; }
    public long? FailingSinceUtcTicks { get; set; }
    public int FailureCount { get; set; }
    public int GoneStreak { get; set; }
    public long? GoneSinceUtcTicks { get; set; }
    public long? GoneLastUtcTicks { get; set; }
    public long? PausedUntilUtcTicks { get; set; }
    public bool Warned { get; set; }
    public bool NoticeSent { get; set; }

    // When the current URL was verified; a URL change clears it.
    public long? VerifiedUtcTicks { get; set; }
    public long Version { get; set; }

    public override string ToString() => "[webhook subscription record]";
}

internal sealed class WebhookSecretRecord
{
    public Guid Id { get; set; }
    public Guid SubscriptionId { get; set; }
    public string Scope { get; set; } = "";
    public string Protected { get; set; } = "";
    public long CreatedUtcTicks { get; set; }
    public long? ExpiresUtcTicks { get; set; }

    public override string ToString() => "[webhook secret record]";
}

internal sealed class WebhookMessageRecord
{
    public string Id { get; set; } = "";
    public string Scope { get; set; } = "";
    public string Type { get; set; } = "";

    public string SourceKey
    {
        get;
        set
        {
            field = value;
            SourceKeyHash = WebhookSourceKeys.Hash(value);
        }
    } = "";

    // Set with SourceKey. The unique key and every lookup use it instead of
    // SourceKey, so keys that differ only in case are two keys on every
    // database, whatever the column collation.
    public string SourceKeyHash { get; set; } = WebhookSourceKeys.Hash("");
    public long CreatedUtcTicks { get; set; }
    public WebhookMessageState State { get; set; }
    public Guid? LeaseToken { get; set; }
    public long? LeaseExpiresUtcTicks { get; set; }
    public byte[] Sealed { get; set; } = [];

    // Adds the message with the trace id of its request, when the host maps
    // the column.
    public static void Add(DbContext context, WebhookMessageRecord record)
    {
        context.Set<WebhookMessageRecord>().Add(record);
        if (QueuedTraceId.IsMapped<WebhookMessageRecord>(context))
        {
            QueuedTraceId.Set(context, record, QueuedTraceId.Current());
        }
    }

    public override string ToString() => "[webhook message record]";
}

internal sealed class WebhookMessageSubjectRecord
{
    public string MessageId { get; set; } = "";
    public string SubjectKey { get; set; } = "";

    public override string ToString() => "[webhook message subject record]";
}

internal sealed class WebhookDeliveryRecord
{
    public Guid Id { get; set; }
    public string MessageId { get; set; } = "";
    public Guid SubscriptionId { get; set; }
    public string Scope { get; set; } = "";
    public WebhookDeliveryState State { get; set; }
    public WebhookDeliveryEndReason? EndReason { get; set; }
    public int Attempts { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long DueUtcTicks { get; set; }
    public long AgeFromUtcTicks { get; set; }
    public long? UrlAcceptedUtcTicks { get; set; }
    public Guid? LeaseToken { get; set; }
    public long? LeaseExpiresUtcTicks { get; set; }
    public WebhookAttemptClass? LastClass { get; set; }
    public int? LastStatus { get; set; }
    public long? CompletedUtcTicks { get; set; }

    // A test message or a challenge: attempted once, whatever the
    // subscription's state.
    public bool Ping { get; set; }

    public override string ToString() => "[webhook delivery record]";
}

internal sealed class WebhookAttemptRecord
{
    public Guid DeliveryId { get; set; }
    public int Number { get; set; }
    public string Scope { get; set; } = "";
    public long AtUtcTicks { get; set; }
    public WebhookAttemptClass Class { get; set; }
    public int? Status { get; set; }
    public int? DurationMilliseconds { get; set; }
    public byte[]? SealedExcerpt { get; set; }

    public override string ToString() => "[webhook attempt record]";
}

internal sealed class WebhookScopeGroupRecord
{
    public string Scope { get; set; } = "";
    public string Group { get; set; } = "";

    public override string ToString() => "[webhook scope group record]";

    public static bool IsMapped(DbContext context) =>
        context.Model.FindEntityType(typeof(WebhookScopeGroupRecord))
            is not null;
}

// The sizes of the columns.
internal static class WebhookColumns
{
    public const int UrlLength = 2048;
    public const int TypesLength = 16_384;
    public const int ActorLength = 200;
    public const int GroupLength = 200;
    public const int MessageIdLength = 40;
    public const int ProtectedSecretLength = 1024;
    public const int SealedExcerptLength = 1024;

    // The largest event data and the envelope around it, with room for the
    // protector's header, nonce and tag.
    public const int SealedPayloadLength = 1_048_576 + 4096 + 1024;

    public static void Table<T>(
        EntityTypeBuilder<T> builder,
        string? schema,
        string table
    )
        where T : class
    {
        if (string.IsNullOrWhiteSpace(table) || table.Length > 128)
        {
            throw new ArgumentException("Invalid table name.", nameof(table));
        }
        builder.ToTable(table, schema);
    }
}

internal sealed class WebhookSubscriptionConfiguration(string? schema = null)
    : IEntityTypeConfiguration<WebhookSubscriptionRecord>
{
    public void Configure(EntityTypeBuilder<WebhookSubscriptionRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        WebhookColumns.Table(builder, schema, WebhookTableNames.Subscriptions);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.Scope).IsRequired().HasMaxLength(200);
        builder
            .Property(row => row.Url)
            .IsRequired()
            .HasMaxLength(WebhookColumns.UrlLength);
        builder
            .Property(row => row.Types)
            .IsRequired()
            .HasMaxLength(WebhookColumns.TypesLength);
        builder
            .Property(row => row.Description)
            .HasMaxLength(WebhookKeys.MaximumDescriptionLength);
        builder
            .Property(row => row.CreatedBy)
            .HasMaxLength(WebhookColumns.ActorLength);
        builder
            .Property(row => row.UpdatedBy)
            .HasMaxLength(WebhookColumns.ActorLength);
        builder.HasIndex(row => row.Scope);
    }
}

internal sealed class WebhookSecretConfiguration(string? schema = null)
    : IEntityTypeConfiguration<WebhookSecretRecord>
{
    public void Configure(EntityTypeBuilder<WebhookSecretRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        WebhookColumns.Table(builder, schema, WebhookTableNames.Secrets);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.Scope).IsRequired().HasMaxLength(200);
        builder
            .Property(row => row.Protected)
            .IsRequired()
            .HasMaxLength(WebhookColumns.ProtectedSecretLength);
        builder.HasIndex(row => row.SubscriptionId);
    }
}

internal sealed class WebhookMessageConfiguration(string? schema = null)
    : IEntityTypeConfiguration<WebhookMessageRecord>
{
    public void Configure(EntityTypeBuilder<WebhookMessageRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        WebhookColumns.Table(builder, schema, WebhookTableNames.Messages);
        builder.HasKey(row => row.Id);
        builder
            .Property(row => row.Id)
            .ValueGeneratedNever()
            .HasMaxLength(WebhookColumns.MessageIdLength);
        builder.Property(row => row.Scope).IsRequired().HasMaxLength(200);
        builder.Property(row => row.Type).IsRequired().HasMaxLength(160);
        builder
            .Property(row => row.SourceKey)
            .IsRequired()
            .HasMaxLength(WebhookKeys.MaximumSourceKeyLength);
        builder
            .Property(row => row.SourceKeyHash)
            .IsRequired()
            .HasMaxLength(WebhookSourceKeys.HashLength)
            .IsUnicode(false);
        builder
            .Property(row => row.Sealed)
            .IsRequired()
            .HasMaxLength(WebhookColumns.SealedPayloadLength);
        // The unique key is 200 nvarchar characters and 64 ASCII ones, under
        // the 900-byte key limit of SQL Server.
        builder
            .HasIndex(row => new { row.Scope, row.SourceKeyHash })
            .IsUnique();
        builder.HasIndex(row => new { row.State, row.CreatedUtcTicks });
        builder.HasIndex(row => new { row.Scope, row.CreatedUtcTicks });
        builder.HasIndex(row => row.CreatedUtcTicks);
    }
}

internal sealed class WebhookMessageSubjectConfiguration(string? schema = null)
    : IEntityTypeConfiguration<WebhookMessageSubjectRecord>
{
    public void Configure(
        EntityTypeBuilder<WebhookMessageSubjectRecord> builder
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        WebhookColumns.Table(builder, schema, WebhookTableNames.Subjects);
        builder.HasKey(row => new { row.MessageId, row.SubjectKey });
        builder
            .Property(row => row.MessageId)
            .HasMaxLength(WebhookColumns.MessageIdLength);
        builder
            .Property(row => row.SubjectKey)
            .HasMaxLength(WebhookKeys.MaximumSubjectKeyLength);
        builder.HasIndex(row => row.SubjectKey);
    }
}

internal sealed class WebhookDeliveryConfiguration(string? schema = null)
    : IEntityTypeConfiguration<WebhookDeliveryRecord>
{
    public void Configure(EntityTypeBuilder<WebhookDeliveryRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        WebhookColumns.Table(builder, schema, WebhookTableNames.Deliveries);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.MessageId)
            .IsRequired()
            .HasMaxLength(WebhookColumns.MessageIdLength);
        builder.Property(row => row.Scope).IsRequired().HasMaxLength(200);
        builder
            .HasIndex(row => new { row.MessageId, row.SubscriptionId })
            .IsUnique();
        builder.HasIndex(row => new { row.State, row.DueUtcTicks });
        builder.HasIndex(row => new
        {
            row.SubscriptionId,
            row.CreatedUtcTicks,
        });
        builder.HasIndex(row => new
        {
            row.Scope,
            row.State,
            row.DueUtcTicks,
        });
    }
}

internal sealed class WebhookAttemptConfiguration(string? schema = null)
    : IEntityTypeConfiguration<WebhookAttemptRecord>
{
    public void Configure(EntityTypeBuilder<WebhookAttemptRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        WebhookColumns.Table(builder, schema, WebhookTableNames.Attempts);
        builder.HasKey(row => new { row.DeliveryId, row.Number });
        builder.Property(row => row.Scope).IsRequired().HasMaxLength(200);
        builder
            .Property(row => row.SealedExcerpt)
            .HasMaxLength(WebhookColumns.SealedExcerptLength);
    }
}

internal sealed class WebhookScopeGroupConfiguration(string? schema = null)
    : IEntityTypeConfiguration<WebhookScopeGroupRecord>
{
    public void Configure(EntityTypeBuilder<WebhookScopeGroupRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        WebhookColumns.Table(builder, schema, WebhookTableNames.ScopeGroups);
        builder.HasKey(row => row.Scope);
        builder.Property(row => row.Scope).HasMaxLength(200);
        builder
            .Property(row => row.Group)
            .IsRequired()
            .HasMaxLength(WebhookColumns.GroupLength);
        // The scope too: a claim reads the first scope of a group.
        builder.HasIndex(row => new { row.Group, row.Scope });
    }
}

// The key column of a source key: lowercase hex, so equality is the same under
// a case-insensitive collation, a binary one and ordinal .NET comparison.
internal static class WebhookSourceKeys
{
    public const int HashLength = 64;

    public static string Hash(string sourceKey) =>
        Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(sourceKey))
        );
}
