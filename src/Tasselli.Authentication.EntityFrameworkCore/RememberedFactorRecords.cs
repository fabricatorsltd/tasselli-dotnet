using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>
/// One remembered factor (RFC 0002): a device that completed a real second
/// factor inside a listed host zone. Only the SHA-256 of the device secret
/// is kept. The row names the zone and the fingerprint of its networks at
/// issue, the factor method and the two versions the grant is valid for;
/// RevokedUtcTicks is null until it is revoked. The subject is kept as its
/// authority and user id so a presented grant can be compared with the
/// account that signs in; the account key serves the cap, the index and the
/// erasure.
/// </summary>
public sealed class RememberedFactorRecord
{
    public Guid Id { get; set; }
    public string Authority { get; set; } = "";
    public Guid UserId { get; set; }
    public string AccountKey { get; set; } = "";

    /// <summary>The SHA-256 of the device secret as 64 lowercase hex characters.</summary>
    public string SecretHash { get; set; } = "";
    public string ZoneId { get; set; } = "";

    /// <summary>The fingerprint of the zone's networks when the grant was issued.</summary>
    public string ZoneFingerprint { get; set; } = "";

    /// <summary>The StrongAuthenticationMethods value of the factor: Passkey or Totp.</summary>
    public int Method { get; set; }
    public long FactorVerifiedUtcTicks { get; set; }
    public long ExpiresUtcTicks { get; set; }
    public long SecurityVersion { get; set; }
    public long CredentialVersion { get; set; }
    public long? RevokedUtcTicks { get; set; }
    public long CreatedUtcTicks { get; set; }

    public override string ToString() => "[remembered factor record]";
}

/// <summary>Maps authentication_remembered_factors.</summary>
public sealed class RememberedFactorConfiguration(string? schema = null)
    : IEntityTypeConfiguration<RememberedFactorRecord>
{
    public void Configure(EntityTypeBuilder<RememberedFactorRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("authentication_remembered_factors", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.Authority).IsRequired().HasMaxLength(128);
        builder.Property(row => row.AccountKey).IsRequired().HasMaxLength(64);
        builder.Property(row => row.SecretHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.ZoneId).IsRequired().HasMaxLength(64);
        builder
            .Property(row => row.ZoneFingerprint)
            .IsRequired()
            .HasMaxLength(64);
        // A presented device secret is found by its hash alone.
        builder.HasIndex(row => row.SecretHash).IsUnique();
        // The cap reads the live grants of one account.
        builder.HasIndex(row => new { row.AccountKey, row.ExpiresUtcTicks });
        // The purge reads what expired or was revoked long ago.
        builder.HasIndex(row => row.ExpiresUtcTicks);
        builder.HasIndex(row => row.RevokedUtcTicks);
    }
}
