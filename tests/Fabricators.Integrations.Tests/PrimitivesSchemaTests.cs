using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;

namespace Fabricators.Integrations.Tests;

public sealed class PrimitivesSchemaTests
{
    [Fact]
    public Task SqliteMigrationCreatesThePrimitiveTables() =>
        GeneratedAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresMigrationCreatesThePrimitiveTables() =>
        GeneratedAsync(postgres: true);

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
        IReadOnlyList<MigrationCommand> commands = context
            .GetService<IMigrationsSqlGenerator>()
            .Generate(operations, model);
        Assert.NotEmpty(commands);
    }
}
