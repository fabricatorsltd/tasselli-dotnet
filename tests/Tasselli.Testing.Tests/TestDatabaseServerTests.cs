using Microsoft.EntityFrameworkCore;

namespace Tasselli.Testing.Tests;

// Both run in the PostgreSQL and in the SQL Server check, where the one of
// the other server is skipped.
[Collection("Test server variables")]
[Trait("Category", "Postgres")]
public sealed class TestDatabaseServerTests
{
    [PostgresFact]
    public Task Postgres_database_can_be_created_and_dropped() =>
        CreateAndDropAsync(
            new DbContextOptionsBuilder()
                .UseNpgsql(TestDatabase.Postgres("testing").ConnectionString)
                .Options
        );

    [SqlServerFact]
    public Task Sql_server_database_can_be_created_and_dropped() =>
        CreateAndDropAsync(
            new DbContextOptionsBuilder()
                .UseSqlServer(
                    TestDatabase.SqlServer("testing").ConnectionString
                )
                .Options
        );

    private static async Task CreateAndDropAsync(DbContextOptions options)
    {
        await using var context = new DbContext(options);
        Assert.True(await context.Database.EnsureCreatedAsync());
        try
        {
            Assert.True(await context.Database.CanConnectAsync());
        }
        finally
        {
            Assert.True(await context.Database.EnsureDeletedAsync());
        }
    }
}
