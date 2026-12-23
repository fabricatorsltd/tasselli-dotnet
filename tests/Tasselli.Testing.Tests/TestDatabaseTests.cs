using Microsoft.Data.SqlClient;
using Npgsql;

namespace Tasselli.Testing.Tests;

// The tests of this class change the environment variables, so the class that
// reads them for a live server is in the same collection and never overlaps.
[Collection("Test server variables")]
public sealed class TestDatabaseTests : IDisposable
{
    private readonly string? _postgres = Environment.GetEnvironmentVariable(
        TestDatabase.PostgresVariable
    );
    private readonly string? _sqlServer = Environment.GetEnvironmentVariable(
        TestDatabase.SqlServerVariable
    );

    public void Dispose() => Set(_postgres, _sqlServer);

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void Fact_without_its_server_is_skipped_and_names_the_variable(
        string? missing
    )
    {
        Set(missing, "Server=other");
        Assert.Contains(
            "TASSELLI_TEST_POSTGRES",
            new PostgresFactAttribute().Skip,
            StringComparison.Ordinal
        );
        Assert.Null(new SqlServerFactAttribute().Skip);

        Set("Host=other", missing);
        Assert.Null(new PostgresFactAttribute().Skip);
        Assert.Contains(
            "TASSELLI_TEST_SQLSERVER",
            new SqlServerFactAttribute().Skip,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Database_without_its_server_throws_and_names_the_variable()
    {
        Set(null, "Server=other");
        Assert.Contains(
            "TASSELLI_TEST_POSTGRES",
            Assert
                .Throws<InvalidOperationException>(() =>
                    TestDatabase.Postgres("orders")
                )
                .Message,
            StringComparison.Ordinal
        );

        Set("Host=other", null);
        Assert.Contains(
            "TASSELLI_TEST_SQLSERVER",
            Assert
                .Throws<InvalidOperationException>(() =>
                    TestDatabase.SqlServer("orders")
                )
                .Message,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData("Database=shared;")]
    [InlineData("DB=shared;")]
    [InlineData("")]
    public void Postgres_database_replaces_only_the_name(string database)
    {
        Set(database + "Host=db;Username=me;Password='a;b=c'", null);

        var first = TestDatabase.Postgres("orders");
        var second = TestDatabase.Postgres("orders");

        var parsed = new NpgsqlConnectionStringBuilder(first.ConnectionString);
        Assert.Matches("^orders_[0-9a-f]{32}$", first.Name);
        Assert.NotEqual(first.Name, second.Name);
        Assert.Equal(first.Name, parsed.Database);
        Assert.Equal("db", parsed.Host);
        Assert.Equal("me", parsed.Username);
        Assert.Equal("a;b=c", parsed.Password);
    }

    [Theory]
    [InlineData("Database=master;")]
    [InlineData("Initial Catalog=master;")]
    [InlineData("")]
    public void Sql_server_database_replaces_only_the_name(string database)
    {
        Set(null, database + "Server=db,1433;User Id=me;Password='a;b=c'");

        var created = TestDatabase.SqlServer("orders");

        var parsed = new SqlConnectionStringBuilder(created.ConnectionString);
        Assert.Matches("^orders_[0-9a-f]{32}$", created.Name);
        Assert.Equal(created.Name, parsed.InitialCatalog);
        Assert.Equal("db,1433", parsed.DataSource);
        Assert.Equal("me", parsed.UserID);
        Assert.Equal("a;b=c", parsed.Password);
    }

    [Theory]
    [InlineData("")]
    [InlineData("Orders")]
    [InlineData("1orders")]
    [InlineData("_orders")]
    [InlineData("or-ders")]
    [InlineData("or;ders")]
    [InlineData("a234567890123456789012345678901")]
    public void Prefix_that_does_not_fit_a_database_name_is_refused(
        string prefix
    )
    {
        Set("Host=db", "Server=db");

        Assert.Throws<ArgumentException>(() => TestDatabase.Postgres(prefix));
        Assert.Throws<ArgumentException>(() => TestDatabase.SqlServer(prefix));
    }

    [Fact]
    public void Longest_prefix_fits_the_name_limit_of_postgresql()
    {
        Set("Host=db", null);

        Assert.Equal(
            63,
            TestDatabase.Postgres(new string('a', 30)).Name.Length
        );
    }

    private static void Set(string? postgres, string? sqlServer)
    {
        Environment.SetEnvironmentVariable(
            TestDatabase.PostgresVariable,
            postgres
        );
        Environment.SetEnvironmentVariable(
            TestDatabase.SqlServerVariable,
            sqlServer
        );
    }
}
