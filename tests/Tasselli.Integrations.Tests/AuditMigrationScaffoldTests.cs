using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design.Internal;
using Microsoft.EntityFrameworkCore.Migrations.Design;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class AuditMigrationScaffoldTests
{
    // The generator behind dotnet ef migrations add. It lives here because the
    // analyzer tests of the auditing project load another Roslyn.
    [Fact]
    public void TheMigrationGeneratorWritesAModelWithAuditedRecords()
    {
        using ScaffoldContext context = new();
#pragma warning disable EF1001 // The design services have no public entry.
        IServiceProvider services = new DesignTimeServicesBuilder(
            typeof(ScaffoldContext).Assembly,
            typeof(ScaffoldContext).Assembly,
            new OperationReporter(null),
            []
        ).Build(context);
#pragma warning restore EF1001
        using IServiceScope scope = services.CreateScope();

        ScaffoldedMigration migration = scope
            .ServiceProvider.GetRequiredService<IMigrationsScaffolder>()
            .ScaffoldMigration("Initial", "Tests");

        Assert.Contains(
            "scaffolded_records",
            migration.MigrationCode,
            StringComparison.Ordinal
        );
        Assert.Contains(
            nameof(ScaffoldedRecord),
            migration.SnapshotCode,
            StringComparison.Ordinal
        );
    }

    private sealed class ScaffoldedRecord
    {
        public Guid Id { get; set; }

        public string Title { get; set; } = "";
    }

    private sealed class ScaffoldContext : DbContext
    {
        protected override void OnConfiguring(
            DbContextOptionsBuilder optionsBuilder
        ) => optionsBuilder.UseSqlite("Data Source=:memory:");

        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.Entity<ScaffoldedRecord>(record =>
            {
                record.ToTable("scaffolded_records");
                record.IsAuditedRecord(options =>
                    options.EntityType("record").Exclude(row => row.Title)
                );
            });
    }
}
