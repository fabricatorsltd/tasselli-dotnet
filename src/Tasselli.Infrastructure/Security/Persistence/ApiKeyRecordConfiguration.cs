using Fabricators.Application.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Fabricators.Infrastructure.Security.Persistence;

/// <summary>Consumer-owned EF configuration for hashed API-key metadata.</summary>
public sealed class ApiKeyRecordConfiguration(string schema = "security")
    : IEntityTypeConfiguration<ApiKeyRecord>
{
    public void Configure(EntityTypeBuilder<ApiKeyRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.HasAnnotation("Relational:TableName", "ApiKeys");
        builder.HasAnnotation("Relational:Schema", schema);
        builder.HasKey(static key => key.Id);
        builder.Property(static key => key.Id).HasMaxLength(32);
        builder
            .Property(static key => key.ConsumerId)
            .HasMaxLength(128)
            .IsRequired();
        builder
            .Property(static key => key.KeyHash)
            .HasMaxLength(64)
            .IsRequired();
        builder
            .Property(static key => key.Prefix)
            .HasMaxLength(32)
            .IsRequired();
        builder.Property(static key => key.CreatedUtc).IsRequired();
        builder.Property(static key => key.ExpiresUtc).IsRequired();

        builder.HasIndex(static key => key.KeyHash).IsUnique();
        builder.HasIndex(static key => key.Prefix);
        builder.HasIndex(static key => new
        {
            key.ConsumerId,
            key.RevokedUtc,
            key.ExpiresUtc,
        });
        builder
            .HasOne<ApiConsumer>()
            .WithMany()
            .HasForeignKey(static key => key.ConsumerId)
            .OnDelete(DeleteBehavior.Restrict);
    }
}
