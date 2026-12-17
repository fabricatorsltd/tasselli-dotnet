using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>
/// One provider grant (RFC 0009): the revocation material of one external
/// account and OAuth client, one row per authority, account and client. The
/// token, the issuer, the provider subject and the runtime account namespace
/// live only in ProtectedPayload, protected with the provider's scope; the
/// account hash is an HMAC-SHA256 of the provider id, issuer and subject
/// under a random key of the authority, so no provider subject is stored in
/// clear or can be recomputed from a public id. SubjectKey is the local
/// account key the grant is bound to, null while unbound. State is 0 for
/// Active and 1 for PendingRevocation; NextAttemptUtcTicks is the due time of
/// a pending row and the lease of the node that claimed it. State 2 marks the
/// one key row per authority, which holds that key wrapped with
/// ISecretProtector and is never a grant: never delete it.
/// </summary>
public sealed class ProviderGrantRecord
{
    public Guid Id { get; set; }
    public string Authority { get; set; } = "";

    /// <summary>The HMAC-SHA256 of the provider id, issuer and provider subject under the key of the key row, as 64 lowercase hex characters.</summary>
    public string AccountHash { get; set; } = "";
    public string ProviderId { get; set; } = "";
    public string OAuthClientId { get; set; } = "";

    /// <summary>The ProviderTokenType of the stored token.</summary>
    public int TokenType { get; set; }

    /// <summary>The OidcLoginPurpose that created the row.</summary>
    public int Purpose { get; set; }
    public string? SubjectKey { get; set; }
    public int State { get; set; }
    public int Attempts { get; set; }

    /// <summary>Counts the changes of the stored material and of the binding, so a delete, retry or save applies only to the row that was read; a concurrency token.</summary>
    public long Version { get; set; }
    public long ReceivedUtcTicks { get; set; }
    public long NextAttemptUtcTicks { get; set; }
    public string ProtectedPayload { get; set; } = "";

    public override string ToString() => "[provider grant record]";
}

/// <summary>Maps provider_grants.</summary>
public sealed class ProviderGrantConfiguration(string? schema = null)
    : IEntityTypeConfiguration<ProviderGrantRecord>
{
    public void Configure(EntityTypeBuilder<ProviderGrantRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("provider_grants", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.Authority).IsRequired().HasMaxLength(128);
        builder.Property(row => row.AccountHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.ProviderId).IsRequired().HasMaxLength(128);
        builder
            .Property(row => row.OAuthClientId)
            .IsRequired()
            .HasMaxLength(256);
        builder.Property(row => row.SubjectKey).HasMaxLength(64);
        builder.Property(row => row.Version).IsConcurrencyToken();
        builder
            .Property(row => row.ProtectedPayload)
            .IsRequired()
            .HasMaxLength(1_048_576);
        // One row per account and client; a second login replaces it.
        builder
            .HasIndex(row => new
            {
                row.Authority,
                row.AccountHash,
                row.OAuthClientId,
            })
            .IsUnique();
        // Unlink, erasure and binding read the rows of one subject.
        builder.HasIndex(row => row.SubjectKey);
        // The pruner reads the due rows of a state.
        builder.HasIndex(row => new { row.State, row.NextAttemptUtcTicks });
    }
}
