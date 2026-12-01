using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The disposable database server the Category=Postgres suites run against.
// TASSELLI_TEST_POSTGRES names a PostgreSQL server, TASSELLI_TEST_SQLSERVER a
// SQL Server. Each fixture creates its own uniquely named database on it. When
// both are set PostgreSQL is used, so a developer's PostgreSQL run never
// switches provider by accident; the SQL Server run clears the PostgreSQL one.
internal static class TestServer
{
    public const string PostgresVariable = "TASSELLI_TEST_POSTGRES";
    public const string SqlServerVariable = "TASSELLI_TEST_SQLSERVER";

    public static string? Postgres => Read(PostgresVariable);

    public static string? SqlServer => Read(SqlServerVariable);

    public static bool Configured =>
        Postgres is not null || SqlServer is not null;

    public static bool UsesSqlServer =>
        Postgres is null && SqlServer is not null;

    public static string Provider =>
        UsesSqlServer ? "SQL Server" : "PostgreSQL";

    public static string NewDatabase(string prefix) =>
        "tasselli_" + prefix + "_" + Guid.NewGuid().ToString("N");

    /// <summary>The server connection string with its own database name.</summary>
    public static string ConnectionString(
        string database,
        bool pooling = true,
        bool errorDetail = false
    )
    {
        if (UsesSqlServer)
        {
            return new SqlConnectionStringBuilder(SqlServer!)
            {
                InitialCatalog = database,
                Pooling = pooling,
            }.ConnectionString;
        }
        string server = Postgres
            ?? throw new InvalidOperationException(
                "A disposable PostgreSQL or SQL Server test server is required."
            );
        return new Npgsql.NpgsqlConnectionStringBuilder(server)
        {
            Database = database,
            IncludeErrorDetail = errorDetail,
            Pooling = pooling,
        }.ConnectionString;
    }

    /// <summary>Points the options at a new database on the test server.</summary>
    public static string Use(
        DbContextOptionsBuilder options,
        string prefix,
        bool pooling = true,
        bool retry = false,
        int? retries = null
    )
    {
        string connection = ConnectionString(NewDatabase(prefix), pooling);
        UseConnection(options, connection, retry, retries);
        return connection;
    }

    public static DbContextOptions<T> Options<T>(string connection)
        where T : DbContext
    {
        var options = new DbContextOptionsBuilder<T>();
        UseConnection(options, connection);
        return options.Options;
    }

    /// <summary>Configures the provider the test server runs on.</summary>
    public static void UseConnection(
        DbContextOptionsBuilder options,
        string connection,
        bool retry = false,
        int? retries = null
    )
    {
        if (UsesSqlServer)
        {
            options.UseSqlServer(connection, provider =>
            {
                if (retry && retries is { } count)
                {
                    provider.EnableRetryOnFailure(count);
                }
                else if (retry)
                {
                    provider.EnableRetryOnFailure();
                }
            });
            return;
        }
        options.UseNpgsql(connection, provider =>
        {
            if (retry && retries is { } count)
            {
                provider.EnableRetryOnFailure(count);
            }
            else if (retry)
            {
                provider.EnableRetryOnFailure();
            }
        });
    }

    private static string? Read(string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }
}
