using Xunit;

namespace Tasselli.Testing;

/// <summary>A test that needs a SQL Server. It is skipped when TASSELLI_TEST_SQLSERVER is not set.</summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class SqlServerFactAttribute : FactAttribute
{
    /// <summary>Reads the environment variable and sets the skip reason when it is missing.</summary>
    public SqlServerFactAttribute()
    {
        if (TestDatabase.Server(TestDatabase.SqlServerVariable) is null)
        {
            Skip = TestDatabase.Missing(TestDatabase.SqlServerVariable);
        }
    }
}
