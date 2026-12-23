using Xunit;

namespace Tasselli.Testing;

/// <summary>A test that needs a PostgreSQL server. It is skipped when TASSELLI_TEST_POSTGRES is not set.</summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class PostgresFactAttribute : FactAttribute
{
    /// <summary>Reads the environment variable and sets the skip reason when it is missing.</summary>
    public PostgresFactAttribute()
    {
        if (TestDatabase.Server(TestDatabase.PostgresVariable) is null)
        {
            Skip = TestDatabase.Missing(TestDatabase.PostgresVariable);
        }
    }
}
