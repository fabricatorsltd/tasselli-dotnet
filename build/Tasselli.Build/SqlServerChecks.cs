namespace Tasselli.Build;

internal static class SqlServerChecks
{
    public static async Task VerifyAsync()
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
        foreach (string project in TestProjects.With(TestProjects.Postgres))
        {
            await Program.RunAsync(
                Program.Dotnet,
                ["restore", project, "--locked-mode"]
            );
            await Program.RunAsync(
                Program.Dotnet,
                [
                    "test",
                    project,
                    "-c",
                    "Release",
                    "--no-restore",
                    // Lint and the build job run the analyzers.
                    "-p:RunAnalyzers=false",
                    "--filter",
                    "Category=Postgres",
                    "--",
                    "RunConfiguration.TreatNoTestsAsError=true",
                ],
                environment: new Dictionary<string, string>(
                    StringComparer.Ordinal
                )
                {
                    ["TASSELLI_TEST_SQLSERVER"] = configured,
                    ["TASSELLI_TEST_POSTGRES"] = "",
                }
            );
        }
    }
}
