using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;

namespace Tasselli.Integrations.Tests;

public sealed class PrimitivesSchemaTests
{
    [Fact]
    public Task SqliteMigrationCreatesThePrimitiveTables() =>
        GeneratedAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresMigrationCreatesThePrimitiveTables() =>
        GeneratedAsync(postgres: true);

    [Fact]
    [Trait("Platform", "true")]
    public Task SqliteUpgradeFrom028AddsOnlyTheSubjectIndex() =>
        UpgradeAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresUpgradeFrom028AddsOnlyTheSubjectIndex() =>
        UpgradeAsync(postgres: true);

    // What a product's generated migration holds after the 0.29 upgrade.
    private static async Task UpgradeAsync(bool postgres)
    {
        await using var f = new PrimitivesFixture(postgres);
        await using PrimitivesContext current = f.CreateDbContext();
        await using PrimitivesContext legacy = f.CreateDbContext(
            version028: true
        );
        IReadOnlyList<MigrationOperation> operations = current
            .GetService<IMigrationsModelDiffer>()
            .GetDifferences(
                legacy
                    .GetService<IDesignTimeModel>()
                    .Model.GetRelationalModel(),
                current
                    .GetService<IDesignTimeModel>()
                    .Model.GetRelationalModel()
            );

        CreateIndexOperation index = Assert.IsType<CreateIndexOperation>(
            Assert.Single(operations)
        );
        Assert.Equal("one_time_intents", index.Table);
        Assert.Equal(["Authority", "UserId"], index.Columns);
        Assert.Equal("IX_one_time_intents_Authority_UserId", index.Name);
        Assert.False(index.IsUnique);
    }

    private static async Task GeneratedAsync(bool postgres)
    {
        await using var f = new PrimitivesFixture(postgres);
        await using PrimitivesContext context = f.CreateDbContext();
        IModel model = context.GetService<IDesignTimeModel>().Model;
        IReadOnlyList<MigrationOperation> operations = context
            .GetService<IMigrationsModelDiffer>()
            .GetDifferences(null, model.GetRelationalModel());
        CreateTableOperation[] tables =
        [
            .. operations
                .OfType<CreateTableOperation>()
                .OrderBy(table => table.Name, StringComparer.Ordinal),
        ];

        Assert.Equal(
            ["action_limits", "mail_templates", "one_time_intents"],
            tables.Select(table => table.Name)
        );
        Assert.Equal(["KeyHash"], tables[0].PrimaryKey!.Columns);
        Assert.Equal(["AppId", "Key", "Locale"], tables[1].PrimaryKey!.Columns);
        Assert.Equal(["Id"], tables[2].PrimaryKey!.Columns);
        Assert.True(
            tables[1]
                .Columns.Single(column => column.Name == "HtmlSource")
                .IsNullable
        );
        Assert.Equal(
            2,
            operations
                .OfType<CreateIndexOperation>()
                .Count(index =>
                    index.Columns.SequenceEqual(["ExpiresUtcTicks"])
                )
        );
        Assert.Single(operations.OfType<CreateIndexOperation>(), index =>
            index.Table == "one_time_intents"
            && index.Columns.SequenceEqual(["Authority", "UserId"])
            && !index.IsUnique
        );
        IReadOnlyList<MigrationCommand> commands = context
            .GetService<IMigrationsSqlGenerator>()
            .Generate(operations, model);
        Assert.NotEmpty(commands);
    }
}
