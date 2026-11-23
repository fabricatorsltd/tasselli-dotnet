using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Fabricators.Authentication.EntityFrameworkCore;

public sealed class InteractiveSessionConfiguration(string? schema = null)
    : IEntityTypeConfiguration<InteractiveSessionRecord>
{
    public void Configure(EntityTypeBuilder<InteractiveSessionRecord> builder)
    {
        builder.ToTable("interactive_sessions", schema);
        builder.HasKey(value => value.Id);
        builder.Property(value => value.Id).ValueGeneratedNever();
        builder
            .Property(value => value.AccountKey)
            .IsRequired()
            .HasMaxLength(64);
        builder
            .Property(value => value.ApplicationId)
            .IsRequired()
            .HasMaxLength(128);
        builder
            .Property(value => value.ClientId)
            .IsRequired()
            .HasMaxLength(128);
        builder
            .Property(value => value.BindingHash)
            .IsRequired()
            .HasMaxLength(64);
        builder
            .Property(value => value.ProtectedAuthentication)
            .IsRequired()
            .HasMaxLength(16384);
        builder.HasIndex(value => new
        {
            value.AccountKey,
            value.ApplicationId,
            value.RevokedUtcTicks,
        });
        builder.HasIndex(value => value.AbsoluteExpiresUtcTicks);
        builder.Property(value => value.ContextKey).HasMaxLength(128);
        builder.Property(value => value.ActorAccountKey).HasMaxLength(64);
        builder.HasIndex(value => new
        {
            value.ActorAccountKey,
            value.RevokedUtcTicks,
        });
        builder
            .Property(value => value.ProtectedLoginInformation)
            .HasMaxLength(16384);
        builder
            .HasOne<AuthenticationAccountRecord>()
            .WithMany()
            .HasForeignKey(value => value.AccountKey)
            .OnDelete(DeleteBehavior.Restrict);
    }
}
