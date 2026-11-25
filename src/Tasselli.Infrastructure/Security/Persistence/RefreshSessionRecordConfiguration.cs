using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Tasselli.Application.Security;

namespace Tasselli.Infrastructure.Security.Persistence;

/// <summary>
/// Consumer-owned EF configuration for rotating refresh-token families. Apply it
/// from the product DbContext so the product owns the resulting migration chain.
///
/// The unique index on the token hash is a correctness requirement and not a
/// lookup optimisation: <c>IUserSessionStore.TryRedeemAsync</c> resolves a row by
/// hash alone, so without it the store can consume an arbitrary row and revoke
/// the wrong family.
///
/// The four instants are mapped as <see cref="DateTimeOffset"/>, which SQL Server
/// and PostgreSQL compare natively. A provider that cannot translate a
/// <see cref="DateTimeOffset"/> comparison needs a value converter to a sortable
/// primitive (<c>UtcTicks</c> as a long, plus a nullable counterpart for
/// <c>UsedUtc</c> and <c>RevokedUtc</c>) layered on top of this configuration;
/// without one the compare-and-set in <see cref="EfUserSessionStore{TContext}"/>
/// fails at query-translation time rather than at runtime. SQLite is the known
/// case, and Tasselli's own test fixture applies exactly that converter.
/// The tick column is not shipped here because it would let one provider's
/// limitation pick an unreadable column type for every consumer.
/// </summary>
public sealed class RefreshSessionRecordConfiguration(
    string schema = "security"
) : IEntityTypeConfiguration<RefreshSessionRecord>
{
    public void Configure(EntityTypeBuilder<RefreshSessionRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.HasAnnotation("Relational:TableName", "RefreshSessions");
        builder.HasAnnotation("Relational:Schema", schema);
        builder.HasKey(static session => session.Id);
        builder.Property(static session => session.Id).HasMaxLength(32);
        builder
            .Property(static session => session.UserId)
            .HasConversion(UserIdText.Converter)
            .HasMaxLength(128)
            .IsRequired();
        builder
            .Property(static session => session.TokenHash)
            .HasMaxLength(64)
            .IsRequired();
        builder.Property(static session => session.Family).IsRequired();
        builder.Property(static session => session.CreatedUtc).IsRequired();
        builder.Property(static session => session.ExpiresUtc).IsRequired();

        builder.HasIndex(static session => session.TokenHash).IsUnique();
        builder.HasIndex(static session => session.Family);
        builder.HasIndex(static session => new
        {
            session.UserId,
            session.RevokedUtc,
        });
        builder
            .HasOne<UserSessionCounter>()
            .WithMany()
            .HasForeignKey(static session => session.UserId)
            .OnDelete(DeleteBehavior.Restrict);
    }
}
