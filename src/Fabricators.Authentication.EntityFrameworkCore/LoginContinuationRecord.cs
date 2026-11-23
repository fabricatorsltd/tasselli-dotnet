using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Fabricators.Authentication.EntityFrameworkCore;

/// <summary>One login continuation: the state between a verified primary step and the session that follows it.</summary>
public sealed class LoginContinuationRecord
{
    public Guid Id { get; set; }
    public string TokenHash { get; set; } = "";
    public string AccountKey { get; set; } = "";
    public string BindingHash { get; set; } = "";
    public long Version { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long ExpiresUtcTicks { get; set; }
    public long? ConsumedUtcTicks { get; set; }
    public int Attempts { get; set; }
    public string? ChallengeId { get; set; }
    public string? ReserveRequestHash { get; set; }
    public long? ReserveUtcTicks { get; set; }
    public string? ReceiptRequestHash { get; set; }
    public long? ReceiptUntilUtcTicks { get; set; }
    public string? ProtectedReceipt { get; set; }

    // Written once at create; the reserve and the consume never rewrite it.
    public string ProtectedPayload { get; set; } = "";
}

public sealed class LoginContinuationConfiguration(string? schema = null)
    : IEntityTypeConfiguration<LoginContinuationRecord>
{
    public void Configure(EntityTypeBuilder<LoginContinuationRecord> builder)
    {
        builder.ToTable("authentication_login_continuations", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.TokenHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.AccountKey).IsRequired().HasMaxLength(64);
        builder.Property(row => row.BindingHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.Version).IsConcurrencyToken();
        builder.Property(row => row.ChallengeId).HasMaxLength(128);
        builder.Property(row => row.ReserveRequestHash).HasMaxLength(64);
        builder.Property(row => row.ReceiptRequestHash).HasMaxLength(64);
        builder.Property(row => row.ProtectedReceipt).HasMaxLength(2048);
        builder
            .Property(row => row.ProtectedPayload)
            .IsRequired()
            .HasMaxLength(16384);
        builder.HasIndex(row => row.ExpiresUtcTicks);
        builder
            .HasOne<AuthenticationAccountRecord>()
            .WithMany()
            .HasForeignKey(row => row.AccountKey)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
