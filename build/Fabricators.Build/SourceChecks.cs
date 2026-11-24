using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Fabricators.Build;

internal static partial class SourceChecks
{
    private static readonly string[] VerifyOnly = ["--verify-no-changes"];
    private static readonly string[] Baseline =
    [
        "Fabricators.Kernel",
        "Fabricators.Kernel.AspNetCore",
        "Fabricators.Application",
        "Fabricators.Infrastructure",
    ];
    private static readonly string[] ExtraFolders =
    [
        "tests/Fabricators.Integrations.Tests",
        "samples",
        "tools",
        "build",
        "src/Fabricators.Kernel/Common/Pagination",
        "src/Fabricators.Infrastructure/Mailing",
    ];
    private static readonly string[] PortFolders =
    [
        "Auditing",
        "Localization",
        "Mailing",
        "Notifications",
        "Scheduling",
        "Security/StrongAuthentication",
        "Security/OpenIdConnect",
        "Security/Credentials",
        "Security/Secrets",
        "Security/OneTimeIntents",
        "Security/ActionLimits",
        "Security/Detection",
    ];
    private static readonly string[] CompatibilitySources =
    [
        "src/Fabricators.Infrastructure/Persistence/ModuleDbContextFactory.cs",
        "src/Fabricators.Infrastructure/Persistence/ModuleModelSet.cs",
        "src/Fabricators.Infrastructure/Persistence/ModuleModelCacheKeyFactory.cs",
        "src/Fabricators.Infrastructure/Persistence/ModulePersistenceRegistration.cs",
        "src/Fabricators.Kernel.AspNetCore/PresentationPreferenceError.cs",
        "src/Fabricators.Kernel/Common/FoundationRuntime.cs",
        "src/Fabricators.Kernel/Common/JsonTimeOptions.cs",
        "src/Fabricators.Kernel/Common/OffsetTimestampConverter.cs",
        "src/Fabricators.Kernel.AspNetCore/RequestZoneJsonRegistration.cs",
        "src/Fabricators.Application/Services/PresentationTimeZoneContext.cs",
        "src/Fabricators.Application/Services/ITimeZoneContext.cs",
        "src/Fabricators.Kernel/Common/RequestPresentation.cs",
        "src/Fabricators.Kernel.AspNetCore/PresentationRegistration.cs",
        "src/Fabricators.Application/Services/CacheScope.cs",
        "src/Fabricators.Infrastructure/Caching/FusionCacheService.cs",
        "src/Fabricators.Infrastructure/Persistence/IModuleModel.cs",
        "src/Fabricators.Infrastructure/Persistence/ModuleModelExtensions.cs",
        "src/Fabricators.Kernel.AspNetCore/IEndpoint.cs",
        "src/Fabricators.Kernel.AspNetCore/EndpointExtensions.cs",
        "src/Fabricators.Kernel.AspNetCore/EndpointCatalog.cs",
        "src/Fabricators.Kernel.AspNetCore/ModuleExtensions.cs",
        "src/Fabricators.Kernel.AspNetCore/ModuleOrder.cs",
        "src/Fabricators.Kernel.AspNetCore/FoundationPermissionAuthorization.cs",
        "src/Fabricators.Kernel.AspNetCore/PaginationQuery.cs",
        "tests/Fabricators.Foundation.Tests/PaginationTests.cs",
        "tests/Fabricators.Foundation.Tests/EndpointRegistrationTests.cs",
        "tests/Fabricators.Foundation.Tests/ModuleCompositionTests.cs",
        "tests/Fabricators.Foundation.Tests/EndpointRegistrationTests.cs",
        "tests/Fabricators.Foundation.Tests/ModuleCompositionTests.cs",
    ];

    public static async Task VerifyAsync(bool includeDocumentation = true)
    {
        VerifyChangelog();
        VerifyNoHandWrittenSql();
        string[] files = OwnedFiles();
        await RunAsync("tool", "restore");
        await RunAsync("restore", "--locked-mode");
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
                    "build/Fabricators.Build",
                    "--no-restore",
                    "--severity",
                    "info",
                    "--verify-no-changes",
                ]
            );
        }
        await RunAsync(["csharpier", "check", .. files]);
        await RunAsync("build", "-c", "Release", "--no-restore");
        await RunAsync([
            "run",
            "--project",
            "tools/Fabricators.Authoring.Tool",
            "-c",
            "Release",
            "--no-build",
            "--",
            .. files,
        ]);
        await RunAsync("test", "-c", "Release", "--no-build", "--no-restore");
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
            "Source, tests and independent package checks passed."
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
                "build/Fabricators.Build",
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

    private static async Task UnusedUsingsAsync(bool verify)
    {
        foreach (
            string workspace in new[]
            {
                "Fabricators.Foundation.slnx",
                "build/Fabricators.Build",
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
            ExtraFolders.Select(path => Path.Combine(Program.Root, path))
        );
        folders.Add(
            Path.Combine(
                Program.Root,
                "src",
                "Fabricators.Kernel",
                "Security",
                "Authorization"
            )
        );
        folders.AddRange(
            PortFolders.Select(path =>
                Path.Combine(
                    Program.Root,
                    "src",
                    "Fabricators.Application",
                    path
                )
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

    // FAB0002: packages reach the database only through EF Core queries and
    // ExecuteUpdate/ExecuteDelete. A DbCommand parameter is allowed because EF
    // interceptor overrides receive one; reading or building SQL is not. Model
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
                    + "column.HasDefaultValueSql();"
            ).Count != 3
        )
        {
            throw new InvalidOperationException("FAB0002 self-check failed.");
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
                            + "FAB0002: Foundation packages must not contain hand-written SQL."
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
            if (
                !line.StartsWith("//", StringComparison.Ordinal)
                && RawSql().IsMatch(line)
            )
            {
                lines.Add(i + 1);
            }
        }
        return lines;
    }

    [GeneratedRegex(
        @"\b(FromSql\w*|ExecuteSql\w*|SqlQuery\w*|ToSqlQuery|HasCheckConstraint|ToFunction|CreateCommand|CommandText|(Npgsql|Sqlite|Sql|MySql|Oracle)Command)\b|\bDbCommand\b(?!\s+\w+\s*[,)])|\b(HasDefaultValueSql|HasComputedColumnSql)\b(?!\s*\(\s*\))|\bHasFilter\b(?!\s*\(\s*null\s*\))"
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
