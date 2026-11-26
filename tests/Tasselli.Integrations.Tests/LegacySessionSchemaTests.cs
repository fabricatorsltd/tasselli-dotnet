using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Tasselli.Infrastructure.Security.Persistence;

namespace Tasselli.Integrations.Tests;

// The 0.29 Guid user id of the legacy session tables keeps the 0.28 text
// column through a value converter, so a product's migration of these tables
// stays empty. Model only: no server is needed. SQLite is left out because
// its TEXT columns ignore the length, so it cannot show a change.
public sealed class LegacySessionSchemaTests
{
    [Fact]
    public void PostgresNeedsNoMigrationForTheLegacySessionTables() =>
        Assert.Empty(
            Differences(builder =>
                builder.UseNpgsql("Host=postgres.invalid;Database=tasselli")
            )
        );

    [Fact]
    public void SqlServerNeedsNoMigrationForTheLegacySessionTables() =>
        Assert.Empty(
            Differences(builder =>
                builder.UseSqlServer(
                    "Server=sqlserver.invalid;Database=tasselli;Encrypt=True"
                )
            )
        );

    // The diff can see a column change: a 0.28 user id of another length
    // gives an operation on both providers.
    [Fact]
    public void TheDiffSeesAChangedUserIdColumn()
    {
        Assert.NotEmpty(
            Differences(
                builder =>
                    builder.UseNpgsql(
                        "Host=postgres.invalid;Database=tasselli"
                    ),
                userIdLength: 100
            )
        );
        Assert.NotEmpty(
            Differences(
                builder =>
                    builder.UseSqlServer(
                        "Server=sqlserver.invalid;Database=tasselli;Encrypt=True"
                    ),
                userIdLength: 100
            )
        );
    }

    private static IReadOnlyList<MigrationOperation> Differences(
        Action<DbContextOptionsBuilder> provider,
        int userIdLength = 128
    )
    {
        var current = new DbContextOptionsBuilder<CurrentContext>();
        provider(current);
        var legacy = new DbContextOptionsBuilder<Version028Context>();
        provider(legacy);
        legacy.ReplaceService<IModelCacheKeyFactory, LengthCacheKeyFactory>();
        using var now = new CurrentContext(current.Options);
        using var before = new Version028Context(legacy.Options, userIdLength);
        return now.GetService<IMigrationsModelDiffer>()
            .GetDifferences(
                before
                    .GetService<IDesignTimeModel>()
                    .Model.GetRelationalModel(),
                now.GetService<IDesignTimeModel>().Model.GetRelationalModel()
            );
    }

    private sealed class CurrentContext(
        DbContextOptions<CurrentContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new UserSessionCounterConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new RefreshSessionRecordConfiguration()
            );
        }
    }

    // RefreshSessionRecordConfiguration and UserSessionCounterConfiguration
    // as they were at 0.28.0, over the 0.28 entity shape (string user id).
    private sealed class Version028Context(
        DbContextOptions<Version028Context> options,
        int userIdLength
    ) : DbContext(options)
    {
        public int UserIdLength { get; } = userIdLength;

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<Counter028>(builder =>
            {
                builder.HasAnnotation(
                    "Relational:TableName",
                    "UserSessionCounters"
                );
                builder.HasAnnotation("Relational:Schema", "security");
                builder.HasKey(static counter => counter.UserId);
                builder
                    .Property(static counter => counter.UserId)
                    .HasMaxLength(UserIdLength);
                builder
                    .Property(static counter => counter.Version)
                    .IsRequired();
            });
            modelBuilder.Entity<Session028>(builder =>
            {
                builder.HasAnnotation(
                    "Relational:TableName",
                    "RefreshSessions"
                );
                builder.HasAnnotation("Relational:Schema", "security");
                builder.HasKey(static session => session.Id);
                builder.Property(static session => session.Id).HasMaxLength(32);
                builder
                    .Property(static session => session.UserId)
                    .HasMaxLength(UserIdLength)
                    .IsRequired();
                builder
                    .Property(static session => session.TokenHash)
                    .HasMaxLength(64)
                    .IsRequired();
                builder.Property(static session => session.Family).IsRequired();
                builder
                    .Property(static session => session.CreatedUtc)
                    .IsRequired();
                builder
                    .Property(static session => session.ExpiresUtc)
                    .IsRequired();
                builder
                    .HasIndex(static session => session.TokenHash)
                    .IsUnique();
                builder.HasIndex(static session => session.Family);
                builder.HasIndex(static session => new
                {
                    session.UserId,
                    session.RevokedUtc,
                });
                builder
                    .HasOne<Counter028>()
                    .WithMany()
                    .HasForeignKey(static session => session.UserId)
                    .OnDelete(DeleteBehavior.Restrict);
            });
        }
    }

    // One cached model per user id length, so the control model is built.
    private sealed class LengthCacheKeyFactory : IModelCacheKeyFactory
    {
        public object Create(DbContext context, bool designTime) =>
            (
                context.GetType(),
                (context as Version028Context)?.UserIdLength,
                designTime
            );
    }

    // Names match the 0.29 entities so the generated constraint and index
    // names are the same; only the user id type differs.
    private sealed class Counter028
    {
        public string UserId { get; set; } = string.Empty;

        public int Version { get; set; }
    }

    private sealed class Session028
    {
        public string Id { get; set; } = string.Empty;

        public string UserId { get; set; } = string.Empty;

        public string TokenHash { get; set; } = string.Empty;

        public Guid Family { get; set; }

        public DateTimeOffset CreatedUtc { get; set; }

        public DateTimeOffset ExpiresUtc { get; set; }

        public DateTimeOffset? UsedUtc { get; set; }

        public DateTimeOffset? RevokedUtc { get; set; }
    }
}
