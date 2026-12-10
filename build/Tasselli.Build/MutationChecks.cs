using System.Diagnostics;
using System.Formats.Tar;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;

namespace Tasselli.Build;

// Runs Stryker.NET on one src project at a time, with every test project
// that reaches it. Stryker only mutates a project that a test project
// references directly, so the run works on an export of HEAD whose test
// projects gain the missing references. Reports are kept per commit, and a
// project that already has one is skipped, so an interrupted run resumes.
internal static class MutationChecks
{
    // A mutant that loops while allocating grew a test host past 13 GB and
    // pushed the machine into swap; the cap makes it fail fast instead.
    private const string HeapLimit = "4294967296";

    public static async Task VerifyAsync(string[] options, string usage)
    {
        bool logs = false;
        bool plan = false;
        bool allTests = false;
        string? since = null;
        List<string> names = [];
        List<string> files = [];
        for (int index = 0; index < options.Length; index++)
        {
            switch (options[index])
            {
                case "--logs":
                    logs = true;
                    break;
                case "--plan":
                    plan = true;
                    break;
                case "--all-tests":
                    allTests = true;
                    break;
                case "--since" when index + 1 < options.Length:
                    since = options[++index];
                    break;
                case "--mutate" when index + 1 < options.Length:
                    files.Add(options[++index]);
                    break;
                case string name when !name.StartsWith('-'):
                    names.Add(name);
                    break;
                default:
                    throw new ArgumentException(usage);
            }
        }
        // A file pattern belongs to the project that compiles it.
        bool partial = files.Count > 0 || since is not null;
        if (
            files.Count > 0 && (names.Count == 0 || since is not null)
            || plan && since is null
            || allTests && !partial
        )
        {
            throw new ArgumentException(usage);
        }
        string[] unknown =
        [
            .. names.Where(name =>
                !File.Exists(
                    Path.Combine(Program.Root, "src", name, name + ".csproj")
                )
            ),
        ];
        if (unknown.Length > 0)
        {
            throw new ArgumentException(
                "Not a project under src: " + string.Join(", ", unknown)
            );
        }
        string commit = (
            await Program.RunAsync("git", ["rev-parse", "--short=12", "HEAD"])
        ).Trim();
        if (
            (
                await Program.RunAsync(
                    "git",
                    ["status", "--porcelain", "--untracked-files=no"]
                )
            ).Length > 0
        )
        {
            await Console.Out.WriteLineAsync(
                "Uncommitted changes are not mutated."
            );
        }
        string output = Path.Combine(Program.Root, "artifacts", "mutation");
        // A run on some files is a check, not a result to resume from.
        string results = Path.Combine(
            output,
            partial ? commit + "-files" : commit
        );
        MutationChanges? changes = since is null
            ? null
            : await MutationChanges.LoadAsync(since);
        string snapshot = Path.Combine(output, plan ? "plan" : "snapshot");
        // The package check counts every packable project under the root,
        // so the export does not outlive the run.
        try
        {
            await RunProjectsAsync(
                new(names, files, logs, changes, allTests, plan),
                results,
                snapshot
            );
        }
        finally
        {
            Delete(snapshot);
        }
    }

    private static async Task RunProjectsAsync(
        Run run,
        string results,
        string snapshot
    )
    {
        List<string> names = run.Names;
        List<string> files = run.Files;
        await ExportAsync(snapshot);
        (string Name, string[] Tests)[] plan = Plan(snapshot);
        if (!run.Plan)
        {
            await Program.RunAsync(
                Program.Dotnet,
                ["tool", "restore"],
                snapshot
            );
            Directory.CreateDirectory(results);
        }
        List<string> failed = [];
        bool any = false;
        foreach ((string name, string[] reaching) in plan)
        {
            string report = Report(results, name);
            if (
                names.Count > 0 && !names.Contains(name)
                || files.Count == 0 && run.Changes is null && Readable(report)
            )
            {
                continue;
            }
            List<string> globs = run.Changes?.Globs(snapshot, name) ?? files;
            if (run.Changes is not null && globs.Count == 0)
            {
                continue;
            }
            any = true;
            if (globs.Count > 0 && !run.Plan)
            {
                // Only this project's, so checks of other projects at the
                // same commit keep their reports.
                Delete(Path.Combine(results, name));
            }
            string[] tests =
                globs.Count == 0 || run.AllTests
                    ? reaching
                    : Own(name, reaching);
            if (tests.Length == 0)
            {
                Console.WriteLine($"{name}: no test project, skipped.");
                continue;
            }
            if (run.Changes is not null)
            {
                Console.WriteLine($"{name}: mutate {string.Join(' ', globs)}");
            }
            if (run.Plan)
            {
                continue;
            }
            Console.WriteLine(
                $"{name}: {tests.Length} test projects, started at "
                    + $"{DateTime.Now:HH:mm}."
            );
            List<string> arguments =
            [
                "stryker",
                "--config-file",
                Path.Combine(snapshot, "stryker-config.json"),
                "--output",
                Path.Combine(results, name),
            ];
            foreach (string file in globs)
            {
                arguments.AddRange(["--mutate", file]);
            }
            if (run.Logs)
            {
                arguments.Add("--log-to-file");
            }
            foreach (string test in tests)
            {
                arguments.AddRange(["--test-project", test]);
            }
            // Stryker kills test hosts, which then leave their databases
            // behind. The path is short because Unix sockets need it to be.
            string temp = Path.Combine(
                OperatingSystem.IsWindows() ? Path.GetTempPath() : "/tmp",
                "tasselli-" + Guid.NewGuid().ToString("N")[..8]
            );
            Directory.CreateDirectory(temp);
            int code;
            try
            {
                code = await StrykerAsync(
                    arguments,
                    Path.Combine(snapshot, "src", name),
                    Path.Combine(results, name + ".log"),
                    temp
                );
            }
            finally
            {
                try
                {
                    Delete(temp);
                }
                catch (Exception error)
                    when (error is IOException or UnauthorizedAccessException)
                {
                    Console.WriteLine($"Not deleted: {temp}");
                }
            }
            if (code != 0 || !Readable(report))
            {
                failed.Add(name);
                Delete(Path.Combine(results, name));
            }
            else if (files.Count > 0 && Tested(Counts(report)) == 0)
            {
                // Stryker reports success when the globs match no file.
                await Console.Out.WriteLineAsync(
                    $"{name}: --mutate tested no mutant; globs are relative "
                        + $"to src/{name}."
                );
                failed.Add(name);
                Delete(Path.Combine(results, name));
            }
        }
        if (run.Changes is not null && !any)
        {
            await Console.Out.WriteLineAsync("No changed lines to mutate.");
        }
        if (run.Plan)
        {
            return;
        }
        string scores = Scores(results);
        await File.WriteAllTextAsync(
            Path.Combine(results, "scores.txt"),
            scores
        );
        Console.Write(scores);
        Console.WriteLine($"Reports: {results}");
        if (failed.Count > 0)
        {
            throw new InvalidOperationException(
                "Stryker failed for "
                    + string.Join(", ", failed)
                    + "; see their logs. A new run retries them."
            );
        }
    }

    // The test project named after the project or a parent of it, which kills
    // nearly all its mutants. When none is, those that reach it but the two
    // slowest suites, which add little.
    private static string[] Own(string name, string[] reaching)
    {
        for (string stem = name; stem.Contains('.'); )
        {
            string[] own =
            [
                .. reaching.Where(test =>
                    Path.GetFileNameWithoutExtension(test) == stem + ".Tests"
                ),
            ];
            if (own.Length > 0)
            {
                return own;
            }
            stem = stem[..stem.LastIndexOf('.')];
        }
        string[] quick =
        [
            .. reaching.Where(test =>
                Path.GetFileNameWithoutExtension(test)
                    is not (
                        "Tasselli.Authentication.Tests"
                        or "Tasselli.Detection.Tests"
                    )
            ),
        ];
        return quick.Length > 0 ? quick : reaching;
    }

    private static bool Readable(string report)
    {
        try
        {
            using var document = JsonDocument.Parse(File.ReadAllText(report));
            return true;
        }
        catch (Exception error)
            when (error
                    is IOException
                        or JsonException
                        or UnauthorizedAccessException
            )
        {
            return false;
        }
    }

    private static void Delete(string folder)
    {
        if (Directory.Exists(folder))
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    private static string Report(string results, string name) =>
        Path.Combine(results, name, "reports", "mutation-report.json");

    private static async Task ExportAsync(string snapshot)
    {
        string archive = snapshot + ".tar";
        Delete(snapshot);
        Directory.CreateDirectory(snapshot);
        await Program.RunAsync("git", ["archive", "-o", archive, "HEAD"]);
        await TarFile.ExtractToDirectoryAsync(
            archive,
            snapshot,
            overwriteFiles: false
        );
        File.Delete(archive);
    }

    // Each src project with the test projects that reach it through project
    // references, directly or not. The missing direct references and the
    // heap cap are written into the exported test projects.
    private static (string Name, string[] Tests)[] Plan(string snapshot)
    {
        string[] sources = Projects(snapshot, "src");
        string[] tests = Projects(snapshot, "tests");
        Dictionary<string, string[]> direct = new(StringComparer.Ordinal);
        Dictionary<string, HashSet<string>> reach = tests.ToDictionary(
            test => test,
            test => Closure(test, direct, [])
        );
        foreach (string test in tests)
        {
            string folder = Path.GetDirectoryName(test)!;
            var document = XDocument.Load(test);
            document.Root!.Add(
                new XElement(
                    "ItemGroup",
                    sources
                        .Where(source =>
                            reach[test].Contains(source)
                            && !direct[test].Contains(source)
                        )
                        .Select(source => new XElement(
                            "ProjectReference",
                            new XAttribute(
                                "Include",
                                Path.GetRelativePath(folder, source)
                            )
                        )),
                    new XElement(
                        "RuntimeHostConfigurationOption",
                        new XAttribute("Include", "System.GC.HeapHardLimit"),
                        new XAttribute("Value", HeapLimit)
                    )
                )
            );
            document.Save(test);
        }
        return
        [
            .. sources.Select(source =>
                (
                    Path.GetFileNameWithoutExtension(source),
                    tests.Where(test => reach[test].Contains(source)).ToArray()
                )
            ),
        ];
    }

    private static string[] Projects(string snapshot, string folder) =>
        [
            .. Directory
                .EnumerateDirectories(Path.Combine(snapshot, folder))
                .Select(directory =>
                    Path.Combine(
                        directory,
                        Path.GetFileName(directory) + ".csproj"
                    )
                )
                .Where(File.Exists)
                .Order(StringComparer.Ordinal),
        ];

    private static HashSet<string> Closure(
        string project,
        Dictionary<string, string[]> direct,
        HashSet<string> seen
    )
    {
        if (!direct.TryGetValue(project, out string[]? references))
        {
            references = File.Exists(project) ? References(project) : [];
            direct[project] = references;
        }
        foreach (string reference in references)
        {
            if (seen.Add(reference))
            {
                Closure(reference, direct, seen);
            }
        }
        return seen;
    }

    // Project references that flow the assembly; analyzer-only ones do not.
    private static string[] References(string project) =>
        [
            .. XDocument
                .Load(project)
                .Descendants()
                .Where(element =>
                    element.Name.LocalName == "ProjectReference"
                    && element.Attribute("Include") is not null
                    && !string.Equals(
                        (string?)element.Attribute("ReferenceOutputAssembly")
                            ?? element
                                .Elements()
                                .FirstOrDefault(child =>
                                    child.Name.LocalName
                                    == "ReferenceOutputAssembly"
                                )
                                ?.Value.Trim(),
                        "false",
                        StringComparison.OrdinalIgnoreCase
                    )
                )
                .Select(element =>
                    Path.GetFullPath(
                        Path.Combine(
                            Path.GetDirectoryName(project)!,
                            element
                                .Attribute("Include")!
                                .Value.Replace(
                                    '\\',
                                    Path.DirectorySeparatorChar
                                )
                        )
                    )
                ),
        ];

    // Stryker runs for hours, so its output goes to a file as it comes
    // rather than into memory.
    private static async Task<int> StrykerAsync(
        IEnumerable<string> arguments,
        string directory,
        string log,
        string temp
    )
    {
        var start = new ProcessStartInfo(Program.Dotnet)
        {
            WorkingDirectory = directory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }
        start.Environment["DOTNET_CLI_UI_LANGUAGE"] = "en";
        if (!OperatingSystem.IsWindows())
        {
            start.Environment["TMPDIR"] = temp;
        }
        Console.WriteLine($"Log: {log}");
        await using FileStream file = File.Create(log);
        using Process process = Process.Start(start)
            ?? throw new InvalidOperationException("Could not start Stryker.");
        Task<string> errors = process.StandardError.ReadToEndAsync();
        await process.StandardOutput.BaseStream.CopyToAsync(file);
        await file.WriteAsync(Encoding.UTF8.GetBytes(await errors));
        await process.WaitForExitAsync();
        return process.ExitCode;
    }

    private static string Scores(string results)
    {
        var table = new StringBuilder();
        Row(
            table,
            "project",
            "killed",
            "timeout",
            "surv",
            "nocov",
            "error",
            "ignored",
            "score"
        );
        foreach (
            string folder in Directory
                .EnumerateDirectories(results)
                .Order(StringComparer.Ordinal)
        )
        {
            string name = Path.GetFileName(folder);
            string report = Report(results, name);
            if (!Readable(report))
            {
                continue;
            }
            Dictionary<string, int> counts = Counts(report);
            int Count(string status) => counts.GetValueOrDefault(status);
            int detected = Count("Killed") + Count("Timeout");
            int valid = Tested(counts);
            Row(
                table,
                name,
                Count("Killed"),
                Count("Timeout"),
                Count("Survived"),
                Count("NoCoverage"),
                Count("CompileError") + Count("RuntimeError"),
                Count("Ignored"),
                valid == 0
                    ? "n/a"
                    : (100.0 * detected / valid).ToString(
                        "0.00'%'",
                        CultureInfo.InvariantCulture
                    )
            );
        }
        return table.ToString();
    }

    private static Dictionary<string, int> Counts(string report)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(report));
        return document
            .RootElement.GetProperty("files")
            .EnumerateObject()
            .SelectMany(file =>
                file.Value.GetProperty("mutants").EnumerateArray()
            )
            .GroupBy(mutant => mutant.GetProperty("status").GetString()!)
            .ToDictionary(group => group.Key, group => group.Count());
    }

    private static int Tested(Dictionary<string, int> counts) =>
        counts.GetValueOrDefault("Killed")
        + counts.GetValueOrDefault("Timeout")
        + counts.GetValueOrDefault("Survived")
        + counts.GetValueOrDefault("NoCoverage");

    private static void Row(StringBuilder table, params object[] cells) =>
        table.AppendLine(
            string.Format(
                CultureInfo.InvariantCulture,
                "{0,-48} {1,7} {2,7} {3,7} {4,7} {5,7} {6,7} {7,8}",
                cells
            )
        );

    private sealed record Run(
        List<string> Names,
        List<string> Files,
        bool Logs,
        MutationChanges? Changes,
        bool AllTests,
        bool Plan
    );
}
