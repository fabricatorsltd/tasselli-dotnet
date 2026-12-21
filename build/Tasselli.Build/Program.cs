using System.Diagnostics;

namespace Tasselli.Build;

internal static class Program
{
    private const string Usage =
        "Usage: verify [--skip-documentation] [--skip-lint] [--platform-tests|--unit-tests-only]"
        + "|lint|format|postgres|sqlserver|packages [feed]"
        + "|argon2 [--missing-runtime]|libsodium [--offline]"
        + "|mutation [--logs] [--since commit [--plan]] [--all-tests] "
        + "[project ... [--mutate glob ...]]";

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
                    string[] options = [.. args.Skip(1)];
                    bool platformTests = options.Contains("--platform-tests");
                    bool unitTestsOnly = options.Contains("--unit-tests-only");
                    if (
                        platformTests && unitTestsOnly
                        || options.Any(option =>
                            option
                                is not (
                                    "--skip-documentation"
                                    or "--skip-lint"
                                    or "--platform-tests"
                                    or "--unit-tests-only"
                                )
                        )
                    )
                    {
                        throw new ArgumentException(Usage);
                    }
                    await SourceChecks.VerifyAsync(
                        includeDocumentation: !options.Contains(
                            "--skip-documentation"
                        ),
                        includeLint: !options.Contains("--skip-lint"),
                        platformTests: platformTests,
                        unitTestsOnly: unitTestsOnly
                    );
                    break;
                case "lint":
                    await SourceChecks.LintAsync();
                    break;
                case "format":
                    await SourceChecks.FormatAsync();
                    break;
                case "postgres":
                    await PostgresChecks.VerifyAsync();
                    break;
                case "sqlserver":
                    await SqlServerChecks.VerifyAsync();
                    break;
                case "argon2" when args.Length == 1:
                    await Argon2Checks.VerifyAsync();
                    break;
                case "argon2" when args[1..] is ["--missing-runtime"]:
                    await Argon2Checks.VerifyMissingRuntimeAsync();
                    break;
                case "libsodium" when args.Length == 1:
                    await LibsodiumChecks.WatchAsync();
                    break;
                case "libsodium" when args[1..] is ["--offline"]:
                    await LibsodiumChecks.VerifyPinAsync();
                    break;
                case "mutation":
                    await MutationChecks.VerifyAsync([.. args.Skip(1)], Usage);
                    break;
                case "packages":
                    await PackageChecks.VerifyAsync(
                        args.Length > 1
                            ? args[1]
                            : Path.Combine(Root, "artifacts", "platform-feed")
                    );
                    break;
                default:
                    await Console.Error.WriteLineAsync(Usage);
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
            if (File.Exists(Path.Combine(directory.FullName, "Tasselli.slnx")))
            {
                return directory.FullName;
            }
        }
        throw new InvalidOperationException("Tasselli checkout required.");
    }
}
