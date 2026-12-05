namespace Tasselli.Integrations.Tests;

// A load test: minutes of work and hundreds of thousands of rows on the
// PostgreSQL test server, so it runs only with TASSELLI_TEST_LOAD=1 and
// TASSELLI_TEST_POSTGRES (dotnet test --filter Category=Load).
internal sealed class LoadFactAttribute : FactAttribute
{
    public LoadFactAttribute()
    {
        if (
            Environment.GetEnvironmentVariable("TASSELLI_TEST_LOAD") != "1"
            || TestServer.Postgres is null
        )
        {
            Skip =
                "Set TASSELLI_TEST_LOAD=1 and TASSELLI_TEST_POSTGRES to run the load tests (dotnet test --filter Category=Load).";
        }
    }
}
