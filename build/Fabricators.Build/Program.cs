using System.Diagnostics;

namespace Fabricators.Build;

internal static class Program
{
    public static string Root { get; } = FindRoot();
    public static string Dotnet { get; } =
        Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";

    public static async Task<int> Main(string[] args)
    {
        try
        {
            switch (args.FirstOrDefault() ?? "verify")
            {
                case "verify":
                    if (
                        args.Length > 2
                        || args.Length == 2 && args[1] != "--skip-documentation"
                    )
                    {
                        throw new ArgumentException(
                            "Usage: verify [--skip-documentation]"
                        );
                    }
                    await SourceChecks.VerifyAsync(
                        includeDocumentation: args.Length < 2
                    );
                    break;
                case "format":
                    await SourceChecks.FormatAsync();
                    break;
                case "postgres":
                    await PostgresChecks.VerifyAsync();
                    break;
                case "packages":
                    await PackageChecks.VerifyAsync(
                        args.Length > 1
                            ? args[1]
                            : Path.Combine(Root, "artifacts", "platform-feed")
                    );
                    break;
                default:
                    await Console.Error.WriteLineAsync(
                        "Usage: verify [--skip-documentation]|format|postgres|packages [feed]"
                    );
                    return 2;
            }
            return 0;
        }
        catch (Exception error)
        {
            await Console.Error.WriteLineAsync(error.Message);
            return 1;
        }
    }

    public static async Task<string> RunAsync(
        string executable,
        IEnumerable<string> arguments,
        string? directory = null,
        IReadOnlyDictionary<string, string>? environment = null,
        int expectedCode = 0,
        string? requiredText = null
    )
    {
        string[] values = [.. arguments];
        Console.WriteLine(
            $"Running: {Path.GetFileName(executable)} "
                + string.Join(' ', values.Take(4))
        );
        var start = new ProcessStartInfo(executable)
        {
            WorkingDirectory = directory ?? Root,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string argument in values)
        {
            start.ArgumentList.Add(argument);
        }
        start.Environment["DOTNET_CLI_UI_LANGUAGE"] = "en";
        if (environment is not null)
        {
            foreach (KeyValuePair<string, string> item in environment)
            {
                start.Environment[item.Key] = item.Value;
            }
        }
        using Process process = Process.Start(start)
            ?? throw new InvalidOperationException(
                "Could not start verification process."
            );
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        string output = await stdout + await stderr;
        if (
            process.ExitCode != expectedCode
            || requiredText is not null
                && !output.Contains(requiredText, StringComparison.Ordinal)
            || expectedCode == 0
                && output.Contains(
                    "warning ",
                    StringComparison.OrdinalIgnoreCase
                )
        )
        {
            throw new InvalidOperationException(output);
        }
        if (expectedCode == 0)
        {
            Console.Write(output);
        }
        else
        {
            Console.WriteLine($"Expected rejection verified: {requiredText}.");
        }
        return output;
    }

    private static string FindRoot()
    {
        for (
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            directory is not null;
            directory = directory.Parent
        )
        {
            if (
                File.Exists(
                    Path.Combine(
                        directory.FullName,
                        "Fabricators.Foundation.slnx"
                    )
                )
            )
            {
                return directory.FullName;
            }
        }
        throw new InvalidOperationException("Foundation checkout required.");
    }
}
