using System.Net;
using System.Net.Sockets;

namespace Tasselli.Build;

internal static class PostgresChecks
{
    public static async Task VerifyAsync()
    {
        string? configured = Environment.GetEnvironmentVariable(
            "TASSELLI_TEST_POSTGRES"
        );
        if (!string.IsNullOrWhiteSpace(configured))
        {
            await RunTestsAsync(configured);
            return;
        }
        string binaries = (
            await Program.RunAsync("pg_config", ["--bindir"])
        ).Trim();
        string root = Path.Combine(
            Path.GetTempPath(),
            "tasselli-pg-" + Guid.NewGuid().ToString("N")
        );
        Directory.CreateDirectory(root);
        string data = Path.Combine(root, "data");
        string executable = OperatingSystem.IsWindows() ? ".exe" : "";
        string control = Path.Combine(binaries, "pg_ctl" + executable);
        bool started = false;
        try
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            await Program.RunAsync(
                Path.Combine(binaries, "initdb" + executable),
                [
                    "-D",
                    data,
                    "-U",
                    "tasselli_test",
                    "--auth-local=trust",
                    "--auth-host=trust",
                    "--no-locale",
                    "--encoding=UTF8",
                ]
            );
            await Program.RunAsync(
                control,
                [
                    "-D",
                    data,
                    "-l",
                    Path.Combine(root, "server.log"),
                    "-o",
                    $"-h 127.0.0.1 -p {port} -c unix_socket_directories=",
                    "start",
                ]
            );
            started = true;
            await RunTestsAsync(
                $"Host=127.0.0.1;Port={port};Username=tasselli_test;Database=postgres"
            );
        }
        finally
        {
            if (started)
            {
                await Program.RunAsync(
                    control,
                    ["-D", data, "-m", "immediate", "stop"]
                );
            }
            Directory.Delete(root, recursive: true);
        }
    }

    private static async Task RunTestsAsync(string connection)
    {
        foreach (string project in TestProjects.With(TestProjects.Postgres))
        {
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
                    ["TASSELLI_TEST_POSTGRES"] = connection,
                }
            );
        }
    }
}
