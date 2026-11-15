using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Fabricators.Authentication.EntityFrameworkCore;

public sealed class InteractiveSessionTokenConfiguration(string? schema = null)
    : IEntityTypeConfiguration<InteractiveSessionTokenRecord>
{
    public void Configure(
        EntityTypeBuilder<InteractiveSessionTokenRecord> builder
    )
    {
        builder.ToTable("interactive_session_tokens", schema);
        builder.HasKey(value => value.Hash);
        builder.Property(value => value.Hash).HasMaxLength(64);
        builder.Property(value => value.RequestHash).HasMaxLength(64);
        builder.Property(value => value.LoginBindingHash).HasMaxLength(64);
        builder.Property(value => value.SuccessorHash).HasMaxLength(64);
        builder.Property(value => value.ProtectedResponse).HasMaxLength(32768);
        builder.HasIndex(value => value.ExpiresUtcTicks);
        builder.HasIndex(value => value.RetryUntilUtcTicks);
        builder.HasIndex(value => value.SessionId);
        builder
            .HasOne<InteractiveSessionRecord>()
            .WithMany()
            .HasForeignKey(value => value.SessionId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
