using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Tasselli.Authentication.EntityFrameworkCore;

public sealed class AuthenticationAccountRecord
{
    public string Key { get; set; } = "";
    public long Version { get; set; }
    public long SecurityVersion { get; set; }
    public long SessionVersion { get; set; }
    public string ProtectedPayload { get; set; } = "";

    // Non-secret factor summary; null on rows not rewritten since 0.21.x.
    public bool? HasTotp { get; set; }
    public int? PasskeyCount { get; set; }
    public bool? HasRecovery { get; set; }
    public long? CredentialVersion { get; set; }

    // Null on rows written before 0.35.0, which read as zero keys.
    public int? DeviceKeyCount { get; set; }

    // Null when no password change is required; written only by 0.26 code.
    public long? PasswordChangeRequiredUtcTicks { get; set; }
}

public sealed class AuthenticationCredentialRecord
{
    public string AuthorityHash { get; set; } = "";
    public string CredentialHash { get; set; } = "";
    public string AccountKey { get; set; } = "";
}

public sealed class AuthenticationChallengeRecord
{
    public string Key { get; set; } = "";
    public long Version { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long ExpiresUtcTicks { get; set; }
    public long? ConsumedUtcTicks { get; set; }
    public int Attempts { get; set; }
    public string? ClaimHash { get; set; }
    public string ProtectedPayload { get; set; } = "";
}

public sealed class AuthenticationAuditRecord
{
    public Guid Id { get; set; }
    public string AuthorityHash { get; set; } = "";
    public string? AccountKey { get; set; }
    public string EventCode { get; set; } = "";
    public long OccurredUtcTicks { get; set; }
    public string? ActorKey { get; set; }
}

/// <summary>One password hash per account, protected with a purpose bound to the account key.</summary>
public sealed class AuthenticationPasswordRecord
{
    public string AccountKey { get; set; } = "";
    public long Version { get; set; }
    public string ProtectedHash { get; set; } = "";
    public long UpdatedUtcTicks { get; set; }
}

public sealed class AuthenticationAccountConfiguration(string? schema = null)
    : IEntityTypeConfiguration<AuthenticationAccountRecord>
{
    public void Configure(
        EntityTypeBuilder<AuthenticationAccountRecord> builder
    )
    {
        builder.ToTable("authentication_accounts", schema);
        builder.HasKey(row => row.Key);
        builder.Property(row => row.Key).HasMaxLength(64);
        builder.Property(row => row.Version).IsConcurrencyToken();
        builder.Property(row => row.SessionVersion).HasDefaultValue(0L);
        builder
            .Property(row => row.ProtectedPayload)
            .IsRequired()
            .HasMaxLength(1_048_576);
    }
}

public sealed class AuthenticationCredentialConfiguration(string? schema = null)
    : IEntityTypeConfiguration<AuthenticationCredentialRecord>
{
    public void Configure(
        EntityTypeBuilder<AuthenticationCredentialRecord> builder
    )
    {
        builder.ToTable("authentication_credentials", schema);
        builder.HasKey(row => new { row.AuthorityHash, row.CredentialHash });
        builder.Property(row => row.AuthorityHash).HasMaxLength(64);
        builder.Property(row => row.CredentialHash).HasMaxLength(64);
        builder.Property(row => row.AccountKey).IsRequired().HasMaxLength(64);
        builder.HasIndex(row => row.AccountKey);
        builder
            .HasOne<AuthenticationAccountRecord>()
            .WithMany()
            .HasForeignKey(row => row.AccountKey)
            .OnDelete(DeleteBehavior.Cascade);
    }
}

public sealed class AuthenticationChallengeConfiguration(string? schema = null)
    : IEntityTypeConfiguration<AuthenticationChallengeRecord>
{
    public void Configure(
        EntityTypeBuilder<AuthenticationChallengeRecord> builder
    )
    {
        builder.ToTable("authentication_challenges", schema);
        builder.HasKey(row => row.Key);
        builder.Property(row => row.Key).HasMaxLength(64);
        builder.Property(row => row.Version).IsConcurrencyToken();
        builder
            .Property(row => row.ProtectedPayload)
            .IsRequired()
            .HasMaxLength(1_048_576);
        builder.HasIndex(row => row.ExpiresUtcTicks);
        builder.Property(row => row.ClaimHash).HasMaxLength(64);
    }
}

public sealed class AuthenticationAuditConfiguration(string? schema = null)
    : IEntityTypeConfiguration<AuthenticationAuditRecord>
{
    public void Configure(EntityTypeBuilder<AuthenticationAuditRecord> builder)
    {
        builder.ToTable("authentication_audit", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder
            .Property(row => row.AuthorityHash)
            .IsRequired()
            .HasMaxLength(64);
        builder.Property(row => row.AccountKey).HasMaxLength(64);
        builder.Property(row => row.EventCode).IsRequired().HasMaxLength(100);
        builder.Property(row => row.ActorKey).HasMaxLength(128);
        builder.HasIndex(row => new { row.AccountKey, row.OccurredUtcTicks });
    }
}

public sealed class AuthenticationPasswordConfiguration(string? schema = null)
    : IEntityTypeConfiguration<AuthenticationPasswordRecord>
{
    public void Configure(
        EntityTypeBuilder<AuthenticationPasswordRecord> builder
    )
    {
        builder.ToTable("authentication_passwords", schema);
        builder.HasKey(row => row.AccountKey);
        builder.Property(row => row.AccountKey).HasMaxLength(64);
        builder.Property(row => row.Version).IsConcurrencyToken();
        builder
            .Property(row => row.ProtectedHash)
            .IsRequired()
            .HasMaxLength(2048);
        builder
            .HasOne<AuthenticationAccountRecord>()
            .WithOne()
            .HasForeignKey<AuthenticationPasswordRecord>(row => row.AccountKey)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
