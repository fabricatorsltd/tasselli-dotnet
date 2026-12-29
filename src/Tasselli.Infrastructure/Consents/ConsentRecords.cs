using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Infrastructure.Consents;

// The consent of one connection. Each feature derives a record of its own and
// maps that alone: this one is never mapped, and no mapped record derives from
// another, or EF Core would build one hierarchy over the features. One more
// row, with ConsentSeal.AccountKey as its key, holds the key of the account
// hashes: every query over consents leaves it out. An ended consent without
// payload, account and subject is what an erasure leaves, so that queued work
// goes on waiting.
internal abstract class ConsentGrantRecord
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
    public long RenewedUtcTicks { get; set; }
    public long? EndedUtcTicks { get; set; }
    public string? ProtectedPayload { get; set; }

    public override string ToString() => "[consent grant record]";
}

// A refresh token that waits for its revocation. A finished row has lost the
// token and the subject and stays a while, so that a flow begun before the
// call still finds it.
internal abstract class ConsentRevocationRecord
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

    public override string ToString() => "[consent revocation record]";
}

// The columns every feature has, for the configurations of its two records.
internal static class ConsentColumns
{
    public static void Grant<TGrant>(
        EntityTypeBuilder<TGrant> builder,
        string? schema,
        string table
    )
        where TGrant : ConsentGrantRecord
    {
        ArgumentNullException.ThrowIfNull(builder);
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => row.KeyHash);
        builder
            .Property(row => row.KeyHash)
            .ValueGeneratedNever()
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.ConnectionId)
            .IsRequired()
            .HasMaxLength(ConsentGrants.MaximumConnectionIdLength);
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
            .HasMaxLength(ConsentGrants.MaximumPayloadLength);
        builder.HasIndex(row => row.AccountHash);
        builder.HasIndex(row => row.SubjectKey);
        builder.HasIndex(row => new { row.EndedUtcTicks, row.RenewedUtcTicks });
    }

    public static void Revocation<TRevocation>(
        EntityTypeBuilder<TRevocation> builder,
        string? schema,
        string table
    )
        where TRevocation : ConsentRevocationRecord
    {
        ArgumentNullException.ThrowIfNull(builder);
        MailStoreParts.Table(builder, schema, table);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.ConnectionId)
            .IsRequired()
            .HasMaxLength(ConsentGrants.MaximumConnectionIdLength);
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
            .HasMaxLength(ConsentGrants.MaximumPayloadLength);
        builder.HasIndex(row => row.AccountHash);
        builder.HasIndex(row => row.SubjectKey);
        builder.HasIndex(row => new
        {
            row.FinishedUtcTicks,
            row.NextAttemptUtcTicks,
        });
    }
}
