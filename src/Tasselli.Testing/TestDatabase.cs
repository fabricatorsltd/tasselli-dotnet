using System.Data.Common;

namespace Tasselli.Testing;

/// <summary>A new, unique database name on a disposable test server and the connection string for it. It does not connect: the test creates and drops the database.</summary>
public sealed class TestDatabase
{
    /// <summary>The environment variable with the connection string of the PostgreSQL test server.</summary>
    public const string PostgresVariable = "TASSELLI_TEST_POSTGRES";

    /// <summary>The environment variable with the connection string of the SQL Server test server.</summary>
    public const string SqlServerVariable = "TASSELLI_TEST_SQLSERVER";

    // With "_" and 32 digits the name stays within the 63 bytes of a
    // PostgreSQL name. A longer one is cut, and the cut part is the unique one.
    private const int MaximumPrefix = 30;

    /// <summary>The database name: the prefix, an underscore and 32 random hexadecimal digits.</summary>
    public string Name { get; }

    /// <summary>The connection string of the server with this database name. It can contain a password.</summary>
    public string ConnectionString { get; }

    private TestDatabase(string variable, string prefix)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        if (
            prefix.Length is 0 or > MaximumPrefix
            || !char.IsAsciiLetterLower(prefix[0])
            || !prefix.All(character =>
                char.IsAsciiLetterLower(character)
                || char.IsAsciiDigit(character)
                || character == '_'
            )
        )
        {
            throw new ArgumentException(
                "Use 1 to 30 lowercase ASCII letters, digits or underscores, starting with a letter.",
                nameof(prefix)
            );
        }
        string server = Server(variable)
            ?? throw new InvalidOperationException(Missing(variable));
        Name = prefix + "_" + Guid.NewGuid().ToString("N");
        var builder = new DbConnectionStringBuilder
        {
            ConnectionString = server,
        };
        // The names the two providers give the database, so that the one of
        // the server's connection string cannot win.
        builder.Remove("Initial Catalog");
        builder.Remove("DB");
        builder["Database"] = Name;
        ConnectionString = builder.ConnectionString;
    }

    /// <summary>A new name on the server of TASSELLI_TEST_POSTGRES. Throws InvalidOperationException when the variable is not set.</summary>
    /// <param name="prefix">1 to 30 lowercase ASCII letters, digits or underscores, starting with a letter.</param>
    public static TestDatabase Postgres(string prefix) =>
        new(PostgresVariable, prefix);

    /// <summary>A new name on the server of TASSELLI_TEST_SQLSERVER. Throws InvalidOperationException when the variable is not set.</summary>
    /// <param name="prefix">1 to 30 lowercase ASCII letters, digits or underscores, starting with a letter.</param>
    public static TestDatabase SqlServer(string prefix) =>
        new(SqlServerVariable, prefix);

    internal static string? Server(string variable)
    {
        string? value = Environment.GetEnvironmentVariable(variable);
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    internal static string Missing(string variable) =>
        $"Set {variable} to the connection string of a disposable test server.";
}
