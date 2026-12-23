using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Migrations;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class AuditMigrationModelTests
{
    // EF writes each annotation into the migration snapshot as a C# literal
    // and refuses a type it cannot write.
    [Fact]
    public void TheAnnotationOfAnAuditedRecordIsAStringThatNoSettingChanges()
    {
        using AuditMigrationContext plain = new(ledger =>
            ledger.IsAuditedRecord()
        );
        using AuditMigrationContext full = new(Full);

        string marker = Assert.IsType<string>(Annotation(plain));
        Assert.Equal(marker, Assert.IsType<string>(Annotation(full)));
    }

    [Fact]
    public void AuditSettingsCreateNoMigrationOperation()
    {
        using AuditMigrationContext none = new(_ => { });
        using AuditMigrationContext plain = new(ledger =>
            ledger.IsAuditedRecord()
        );
        using AuditMigrationContext full = new(Full);

        AssertNoOperations(none, plain);
        AssertNoOperations(plain, full);
        AssertNoOperations(full, none);
    }

    [Fact]
    public void TheLastConfigurationOfATypeWins()
    {
        using AuditMigrationContext context = new(ledger =>
        {
            ledger.IsAuditedRecord(options => options.EntityType("first"));
            ledger.IsAuditedRecord(options => options.EntityType("second"));
        });

        Assert.StartsWith(
            "second\n",
            AuditModelSnapshot.Describe(context.Model),
            StringComparison.Ordinal
        );
    }

    // A compiled model holds a copy of the annotation without the settings:
    // it must fail, not stop auditing.
    [Fact]
    public void AModelThatLostTheSettingsIsRefused()
    {
        using AuditMigrationContext configured = new(Full);
        string copy = new(Assert.IsType<string>(Annotation(configured)));
        using AuditMigrationContext compiled = new(ledger =>
            ledger.HasAnnotation(AuditModelBuilderExtensions.Annotation, copy)
        );

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                AuditModelSnapshot.Describe(compiled.Model)
            );
        Assert.Contains(
            "compiled model",
            error.Message,
            StringComparison.Ordinal
        );
    }

    private static void Full(EntityTypeBuilder<AuditLedger> ledger) =>
        ledger.IsAuditedRecord(options =>
            LedgerKeys
                .Configure(options)
                .ReasonRequired(AuditReasonRequirement.Always)
                .Exclude(row => row.Title)
        );

    private static object? Annotation(DbContext context) =>
        context
            .GetService<IDesignTimeModel>()
            .Model.FindEntityType(typeof(AuditLedger))!
            .FindAnnotation(AuditModelBuilderExtensions.Annotation)
            ?.Value;

    private static void AssertNoOperations(DbContext before, DbContext after) =>
        Assert.Empty(
            after
                .GetService<IMigrationsModelDiffer>()
                .GetDifferences(
                    before
                        .GetService<IDesignTimeModel>()
                        .Model.GetRelationalModel(),
                    after
                        .GetService<IDesignTimeModel>()
                        .Model.GetRelationalModel()
                )
        );
}

internal sealed class AuditMigrationContext(
    Action<EntityTypeBuilder<AuditLedger>> configure
) : DbContext
{
    protected override void OnConfiguring(
        DbContextOptionsBuilder optionsBuilder
    )
    {
        ArgumentNullException.ThrowIfNull(optionsBuilder);
        optionsBuilder
            .UseSqlite("Data Source=:memory:")
            .ReplaceService<IModelCacheKeyFactory, FreshModelKeyFactory>();
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        modelBuilder.Entity<AuditLedger>(ledger =>
        {
            ledger.ToTable("ledgers");
            ledger.Property(row => row.Version).IsConcurrencyToken();
            configure(ledger);
        });
    }
}
