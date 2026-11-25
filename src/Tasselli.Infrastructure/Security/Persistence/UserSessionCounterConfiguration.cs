using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Tasselli.Infrastructure.Security.Persistence;

/// <summary>
/// Consumer-owned EF configuration for the session counter. It shares a database
/// with <see cref="RefreshSessionRecordConfiguration"/> by requirement, not by
/// convenience: the counter and the session rows have to be reachable from one
/// transaction, or a revocation can kill a family without moving the counter and
/// leave the access token issued from it valid for the rest of its TTL.
/// </summary>
public sealed class UserSessionCounterConfiguration(string schema = "security")
    : IEntityTypeConfiguration<UserSessionCounter>
{
    public void Configure(EntityTypeBuilder<UserSessionCounter> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.HasAnnotation("Relational:TableName", "UserSessionCounters");
        builder.HasAnnotation("Relational:Schema", schema);
        builder.HasKey(static counter => counter.UserId);
        builder
            .Property(static counter => counter.UserId)
            .HasConversion(UserIdText.Converter)
            .HasMaxLength(128);
        builder.Property(static counter => counter.Version).IsRequired();
    }
}
