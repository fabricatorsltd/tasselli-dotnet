namespace Tasselli.Build;

internal static class SqlServerChecks
{
    public static Task VerifyAsync()
    {
        string? configured = Environment.GetEnvironmentVariable(
            "TASSELLI_TEST_SQLSERVER"
        );
        if (string.IsNullOrWhiteSpace(configured))
        {
            throw new InvalidOperationException(
                "Set TASSELLI_TEST_SQLSERVER to the connection string of a disposable SQL Server."
            );
        }
        return Program.RunAsync(
            Program.Dotnet,
            [
                "test",
                "tests/Tasselli.Integrations.Tests",
                "-c",
                "Release",
                "--no-restore",
                "--filter",
                "Category=Postgres",
            ],
            environment: new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["TASSELLI_TEST_SQLSERVER"] = configured,
                ["TASSELLI_TEST_POSTGRES"] = "",
            }
        );
    }
}
