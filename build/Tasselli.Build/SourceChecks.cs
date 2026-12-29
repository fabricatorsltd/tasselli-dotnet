using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Tasselli.Build;

internal static partial class SourceChecks
{
    private static readonly string[] VerifyOnly = ["--verify-no-changes"];
    private static readonly string[] Baseline =
    [
        "Tasselli.Kernel",
        "Tasselli.Kernel.AspNetCore",
        "Tasselli.Application",
        "Tasselli.Infrastructure",
    ];

    // Every folder under tests but UncheckedTests joins them
    // (TestProjects.Folders), so a new test project cannot escape the
    // checks.
    // The unit suite predates these checks and has not been brought to
    // them.
    private const string UncheckedTests = "tests/Tasselli.Tests";

    private static readonly string[] ExtraFolders =
    [
        "samples",
        "tools",
        "build",
        "src/Tasselli.Kernel/Common/Pagination",
        "src/Tasselli.Infrastructure/Calendars",
        "src/Tasselli.Infrastructure/Consents",
        "src/Tasselli.Infrastructure/Mailing",
        "src/Tasselli.Infrastructure/Presence",
        "src/Tasselli.Infrastructure/Search",
        "src/Tasselli.Infrastructure/Usage",
    ];
    private static readonly string[] PortFolders =
    [
        "Auditing",
        "Calendars",
        "Localization",
        "Mailing",
        "Notifications",
        "Presence",
        "Scheduling",
        "Scoping",
        "Search",
        "Usage",
        "Security/StrongAuthentication",
        "Security/OpenIdConnect",
        "Security/Credentials",
        "Security/Secrets",
        "Security/OneTimeIntents",
        "Security/ActionLimits",
        "Security/Detection",
        "Security/Erasure",
    ];
    private static readonly string[] CompatibilitySources =
    [
        "src/Tasselli.Infrastructure/Persistence/ModuleDbContextFactory.cs",
        "src/Tasselli.Infrastructure/Persistence/ModuleModelSet.cs",
        "src/Tasselli.Infrastructure/Persistence/ModuleModelCacheKeyFactory.cs",
        "src/Tasselli.Infrastructure/Persistence/ModulePersistenceRegistration.cs",
        "src/Tasselli.Kernel.AspNetCore/PresentationPreferenceError.cs",
        "src/Tasselli.Kernel/Common/TasselliRuntime.cs",
        "src/Tasselli.Kernel/Common/JsonTimeOptions.cs",
        "src/Tasselli.Kernel/Common/OffsetTimestampConverter.cs",
        "src/Tasselli.Kernel.AspNetCore/RequestZoneJsonRegistration.cs",
        "src/Tasselli.Application/Services/PresentationTimeZoneContext.cs",
        "src/Tasselli.Application/Services/ITimeZoneContext.cs",
        "src/Tasselli.Kernel/Common/RequestPresentation.cs",
        "src/Tasselli.Kernel.AspNetCore/PresentationRegistration.cs",
        "src/Tasselli.Application/Services/CacheScope.cs",
        "src/Tasselli.Infrastructure/Caching/FusionCacheService.cs",
        "src/Tasselli.Infrastructure/Persistence/IModuleModel.cs",
        "src/Tasselli.Infrastructure/Persistence/ModuleModelExtensions.cs",
        "src/Tasselli.Kernel.AspNetCore/IEndpoint.cs",
        "src/Tasselli.Kernel.AspNetCore/EndpointExtensions.cs",
        "src/Tasselli.Kernel.AspNetCore/EndpointCatalog.cs",
        "src/Tasselli.Kernel.AspNetCore/ModuleExtensions.cs",
        "src/Tasselli.Kernel.AspNetCore/ModuleOrder.cs",
        "src/Tasselli.Kernel.AspNetCore/TasselliPermissionAuthorization.cs",
        "src/Tasselli.Kernel.AspNetCore/PaginationQuery.cs",
        "tests/Tasselli.Tests/PaginationTests.cs",
        "tests/Tasselli.Tests/EndpointRegistrationTests.cs",
        "tests/Tasselli.Tests/ModuleCompositionTests.cs",
        "tests/Tasselli.Tests/EndpointRegistrationTests.cs",
        "tests/Tasselli.Tests/ModuleCompositionTests.cs",
    ];

    public static async Task LintAsync()
    {
        await RunAsync("restore", "--locked-mode");
        await LintSourceAsync();
        await VerifyAuthoringAsync(noBuild: false);
    }

    public static async Task VerifyAsync(
        bool includeDocumentation,
        bool includeLint,
        bool platformTests,
        bool unitTestsOnly
    )
    {
        await RunAsync("restore", "--locked-mode");
        if (includeLint)
        {
            await LintSourceAsync();
        }
        await RunAsync("build", "-c", "Release", "--no-restore");
        if (includeLint)
        {
            await VerifyAuthoringAsync(noBuild: true);
        }
        if (platformTests || unitTestsOnly)
        {
            await RunAsync(
                "test",
                "tests/Tasselli.Tests",
                "-c",
                "Release",
                "--no-build",
                "--no-restore"
            );
        }
        if (platformTests)
        {
            foreach (string project in TestProjects.With(TestProjects.Platform))
            {
                await RunAsync(
                    "test",
                    project,
                    "-c",
                    "Release",
                    "--no-build",
                    "--no-restore",
                    "--filter",
                    "Platform=true",
                    "--",
                    "RunConfiguration.TreatNoTestsAsError=true"
                );
            }
        }
        else if (!unitTestsOnly)
        {
            // Test projects run side by side; timing tests run after them,
            // one project at a time, so no other suite competes for the
            // cores while a padded path is measured.
            await RunAsync(
                "test",
                "-c",
                "Release",
                "--no-build",
                "--no-restore",
                "--filter",
                "Category!=Timing"
            );
            foreach (string project in TestProjects.With(TestProjects.Timing))
            {
                await RunAsync(
                    "test",
                    project,
                    "-c",
                    "Release",
                    "--no-build",
                    "--no-restore",
                    "--filter",
                    "Category=Timing",
                    "--",
                    "RunConfiguration.TreatNoTestsAsError=true"
                );
            }
        }
        string feed = Path.Combine(Program.Root, "artifacts", "platform-feed");
        Directory.CreateDirectory(feed);
        foreach (string suffix in new[] { "nupkg", "snupkg" })
        {
            foreach (
                string file in Directory.EnumerateFiles(
                    feed,
                    $"*.{Version()}.{suffix}"
                )
            )
            {
                File.Delete(file);
            }
        }
        await RunAsync(
            "pack",
            "-c",
            "Release",
            "--no-build",
            "--no-restore",
            "-o",
            feed
        );
        await PackageChecks.VerifyAsync(feed, includeDocumentation);
        await Console.Out.WriteLineAsync(
            "Build, tests and independent package checks passed."
        );
    }

    public static async Task FormatAsync()
    {
        await RunAsync("tool", "restore");
        await RunAsync("restore", "--locked-mode");
        await UnusedUsingsAsync(verify: false);
        foreach (string category in new[] { "style", "analyzers" })
        {
            await RunAsync([
                "format",
                category,
                "--no-restore",
                "--severity",
                "info",
                "--include",
                .. OwnedFiles(),
            ]);
            await RunAsync(
                "format",
                category,
                "build/Tasselli.Build",
                "--no-restore",
                "--severity",
                "info"
            );
        }
        await RunAsync(["csharpier", "format", .. OwnedFiles()]);
    }

    public static string Version() =>
        XDocument
            .Load(Path.Combine(Program.Root, "Directory.Build.props"))
            .Descendants("Version")
            .Single()
            .Value;

    private static async Task LintSourceAsync()
    {
        VerifyChangelog();
        VerifyNoHandWrittenSql();
        LibsodiumChecks.VerifyList();
        string[] files = OwnedFiles();
        await RunAsync("tool", "restore");
        await UnusedUsingsAsync(verify: true);
        foreach (string category in new[] { "style", "analyzers" })
        {
            await RunAsync([
                "format",
                category,
                "--no-restore",
                "--severity",
                "info",
                "--verify-no-changes",
                "--include",
                .. files,
            ]);
            await Program.RunAsync(
                Program.Dotnet,
                [
                    "format",
                    category,
                    "build/Tasselli.Build",
                    "--no-restore",
                    "--severity",
                    "info",
                    "--verify-no-changes",
                ]
            );
        }
        await RunAsync(["csharpier", "check", .. files]);
    }

    private static Task<string> VerifyAuthoringAsync(bool noBuild) =>
        RunAsync([
            "run",
            "--project",
            "tools/Tasselli.Authoring.Tool",
            "-c",
            "Release",
            "--no-restore",
            .. noBuild ? (string[])["--no-build"] : [],
            "--",
            .. OwnedFiles(),
        ]);

    private static async Task UnusedUsingsAsync(bool verify)
    {
        foreach (
            string workspace in new[]
            {
                "Tasselli.slnx",
                "build/Tasselli.Build",
            }
        )
        {
            await Program.RunAsync(
                Program.Dotnet,
                [
                    "format",
                    "style",
                    workspace,
                    "--no-restore",
                    "--diagnostics",
                    "IDE0005",
                    "--severity",
                    "info",
                    .. verify ? VerifyOnly : [],
                ],
                environment: new Dictionary<string, string>(
                    StringComparer.Ordinal
                )
                {
                    ["GenerateDocumentationFile"] = "true",
                }
            );
        }
    }

    private static Task<string> RunAsync(params string[] args) =>
        Program.RunAsync(Program.Dotnet, args);

    private static string[] OwnedFiles()
    {
        var folders = Directory
            .EnumerateDirectories(Path.Combine(Program.Root, "src"))
            .Where(path =>
                !Baseline.Contains(
                    Path.GetFileName(path),
                    StringComparer.Ordinal
                )
            )
            .ToList();
        folders.AddRange(
            ExtraFolders
                .Concat(
                    TestProjects
                        .Folders()
                        .Where(folder => folder != UncheckedTests)
                )
                .Select(path => Path.Combine(Program.Root, path))
        );
        folders.Add(
            Path.Combine(
                Program.Root,
                "src",
                "Tasselli.Kernel",
                "Security",
                "Authorization"
            )
        );
        folders.AddRange(
            PortFolders.Select(path =>
                Path.Combine(Program.Root, "src", "Tasselli.Application", path)
            )
        );
        IEnumerable<string> files = folders
            .SelectMany(folder =>
                Directory.EnumerateFiles(
                    folder,
                    "*.cs",
                    SearchOption.AllDirectories
                )
            )
            .Where(path =>
                !Path.GetRelativePath(Program.Root, path)
                    .Split(Path.DirectorySeparatorChar)
                    .Any(part => part is "bin" or "obj")
            );
        return
        [
            .. files
                .Concat(
                    CompatibilitySources.Select(path =>
                        Path.Combine(Program.Root, path)
                    )
                )
                .Distinct(StringComparer.Ordinal)
                .Order(StringComparer.Ordinal)
                .Select(path => Path.GetRelativePath(Program.Root, path)),
        ];
    }

    // TAS0002: packages reach the database only through EF Core queries and
    // ExecuteUpdate/ExecuteDelete. A DbCommand parameter, also the last one
    // alone on its line before the closing parenthesis, and an override return
    // type are allowed because EF interceptor overrides receive and return
    // one; reading or building SQL is not. Model
    // APIs that take SQL text are rejected too; HasFilter(null) only removes
    // SQL Server's default unique-index filter.
    private static void VerifyNoHandWrittenSql()
    {
        if (
            RawSqlLines(
                "var sql = db.Database.ExecuteSqlRaw(\"DELETE\");\n"
                    + "entity.HasCheckConstraint(\"ck\", \"x > 0\");\n"
                    + "index.HasFilter(\"[x] IS NOT NULL\");\n"
                    + "index.HasFilter(null);\n"
                    + "column.HasDefaultValueSql();\n"
                    + "public override DbCommand CommandCreated(\n"
                    + "    DbCommand result\n"
                    + ")\n"
                    + "DbCommand made = Build();\n"
                    + "DbCommand cmd\n"
                    + "    = conn.CreateCommand();"
            ).Count != 6
        )
        {
            throw new InvalidOperationException("TAS0002 self-check failed.");
        }
        string[] violations =
        [
            .. Directory
                .EnumerateFiles(
                    Path.Combine(Program.Root, "src"),
                    "*.cs",
                    SearchOption.AllDirectories
                )
                .Where(path =>
                    !Path.GetRelativePath(Program.Root, path)
                        .Split(Path.DirectorySeparatorChar)
                        .Any(part => part is "bin" or "obj")
                )
                .Order(StringComparer.Ordinal)
                .SelectMany(path =>
                    RawSqlLines(File.ReadAllText(path))
                        .Select(line =>
                            $"{Path.GetRelativePath(Program.Root, path)}:{line}: "
                            + "TAS0002: Tasselli packages must not contain hand-written SQL."
                        )
                ),
        ];
        if (violations.Length > 0)
        {
            throw new InvalidOperationException(
                string.Join(Environment.NewLine, violations)
            );
        }
    }

    private static List<int> RawSqlLines(string source)
    {
        var lines = new List<int>();
        string[] text = source.Split('\n');
        for (int i = 0; i < text.Length; i++)
        {
            string line = text[i].TrimStart();
            // A last parameter alone on its line is followed by ")".
            string next =
                i + 1 < text.Length && text[i + 1].TrimStart().StartsWith(')')
                    ? ")"
                    : "";
            if (
                !line.StartsWith("//", StringComparison.Ordinal)
                && RawSql().IsMatch(line.TrimEnd() + next)
            )
            {
                lines.Add(i + 1);
            }
        }
        return lines;
    }

    [GeneratedRegex(
        @"\b(FromSql\w*|ExecuteSql\w*|SqlQuery\w*|ToSqlQuery|HasCheckConstraint|ToFunction|CreateCommand|CommandText|(Npgsql|Sqlite|Sql|MySql|Oracle)Command)\b|(?<!\boverride\s+)\bDbCommand\b(?!\s+\w+\s*[,)])|\b(HasDefaultValueSql|HasComputedColumnSql)\b(?!\s*\(\s*\))|\bHasFilter\b(?!\s*\(\s*null\s*\))"
    )]
    private static partial Regex RawSql();

    private static void VerifyChangelog()
    {
        string prefix = "## " + Version() + " (";
        if (
            !File.ReadLines(Path.Combine(Program.Root, "CHANGELOG.md"))
                .Any(line => line.StartsWith(prefix, StringComparison.Ordinal))
        )
        {
            throw new InvalidOperationException(
                "Add the current release to CHANGELOG.md before verification/publication."
            );
        }
    }
}
