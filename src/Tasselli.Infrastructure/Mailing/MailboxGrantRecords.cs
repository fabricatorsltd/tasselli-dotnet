using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Mailing;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>Maps the tables of mailboxes connected by consent.</summary>
public static class MailboxGrantModelBuilderExtensions
{
    /// <summary>
    /// Maps mailbox_grants and mailbox_revocations for
    /// AddTasselliMailboxGrants. No filter, check constraint, SQL default or
    /// foreign key; generate the migration with EF tooling. With a database
    /// for each tenant, map them in the context of every database that holds
    /// mailboxes.
    /// </summary>
    /// <param name="builder">The model builder of the context.</param>
    /// <param name="schema">The schema, or null for the default one.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliMailboxGrants(
        this ModelBuilder builder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder
            .ApplyConfiguration(new MailboxGrantConfiguration(schema))
            .ApplyConfiguration(new MailboxRevocationConfiguration(schema));
    }
}

// The consent of one mailbox. One more row, with MailboxGrantKey.RowKey as its
// key, holds the key of the account hashes: every query over consents leaves
// it out. An ended consent without payload, account and subject is what an
// erasure leaves, so that queued mail goes on waiting.
internal sealed class MailboxGrantRecord
{
    // The lowercase hex SHA-256 of the connection id, so that ids that differ
    // only in case stay apart under any collation.
    public string KeyHash { get; set; } = "";
    public string ConnectionId { get; set; } = "";

    // A concurrency token. It goes up at every write and is never used again
    // for the same connection, also after a disconnect.
    public long Version { get; set; }
    public string ProviderId { get; set; } = "";

    // The HMAC-SHA256 of issuer and subject. The provider id is left out,
    // because two clients can share one project.
    public string? AccountHash { get; set; }
    public string? SubjectKey { get; set; }
    public MailCapability Capabilities { get; set; }
    public bool LargeMessages { get; set; }
    public long RenewedUtcTicks { get; set; }
    public long? EndedUtcTicks { get; set; }
    public string? ProtectedPayload { get; set; }

    public override string ToString() => "[mailbox grant record]";
}

// A refresh token that waits for its revocation. A finished row has lost the
// token and the subject and stays a while, so that a flow begun before the
// call still finds it.
internal sealed class MailboxRevocationRecord
{
    public Guid Id { get; set; }
    public string ConnectionId { get; set; } = "";
    public string ProviderId { get; set; } = "";
    public string? AccountHash { get; set; }
    public string? SubjectKey { get; set; }
    public int Attempts { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long NextAttemptUtcTicks { get; set; }

    // Set while a node may call the provider. Its end counts as the time of
    // the call when nobody took it away before.
    public long? ClaimedUntilUtcTicks { get; set; }
    public long? LastCallUtcTicks { get; set; }
    public long? FinishedUtcTicks { get; set; }

    // A concurrency token. ExecuteUpdate does not raise it by itself: every
    // write has to, or a completion deletes a row that was claimed meanwhile.
    public long Version { get; set; }
    public string? ProtectedPayload { get; set; }

    public override string ToString() => "[mailbox revocation record]";
}

internal sealed class MailboxGrantConfiguration(string? schema = null)
    : IEntityTypeConfiguration<MailboxGrantRecord>
{
    public const string Table = "mailbox_grants";

    public void Configure(EntityTypeBuilder<MailboxGrantRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        MailStoreParts.Table(builder, schema, Table);
        builder.HasKey(row => row.KeyHash);
        builder
            .Property(row => row.KeyHash)
            .ValueGeneratedNever()
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.ConnectionId)
            .IsRequired()
            .HasMaxLength(MailboxGrant.MaximumConnectionIdLength);
        builder.Property(row => row.Version).IsConcurrencyToken();
        builder
            .Property(row => row.ProviderId)
            .IsRequired()
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.AccountHash)
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.SubjectKey)
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.ProtectedPayload)
            .HasMaxLength(MailboxGrant.MaximumPayloadLength);
        builder.HasIndex(row => row.AccountHash);
        builder.HasIndex(row => row.SubjectKey);
        builder.HasIndex(row => new { row.EndedUtcTicks, row.RenewedUtcTicks });
    }
}

internal sealed class MailboxRevocationConfiguration(string? schema = null)
    : IEntityTypeConfiguration<MailboxRevocationRecord>
{
    public const string Table = "mailbox_revocations";

    public void Configure(EntityTypeBuilder<MailboxRevocationRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        MailStoreParts.Table(builder, schema, Table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.ConnectionId)
            .IsRequired()
            .HasMaxLength(MailboxGrant.MaximumConnectionIdLength);
        builder
            .Property(row => row.ProviderId)
            .IsRequired()
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.AccountHash)
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.SubjectKey)
            .HasMaxLength(64)
            .IsUnicode(false);
        builder.Property(row => row.Version).IsConcurrencyToken();
        builder
            .Property(row => row.ProtectedPayload)
            .HasMaxLength(MailboxGrant.MaximumPayloadLength);
        builder.HasIndex(row => row.AccountHash);
        builder.HasIndex(row => row.SubjectKey);
        builder.HasIndex(row => new
        {
            row.FinishedUtcTicks,
            row.NextAttemptUtcTicks,
        });
    }
}
