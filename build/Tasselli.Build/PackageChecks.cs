using System.IO.Compression;
using System.Text.Json;
using System.Xml.Linq;

namespace Tasselli.Build;

internal static class PackageChecks
{
    public static async Task VerifyAsync(
        string feedPath,
        bool includeDocumentation = true
    )
    {
        string feed = Path.GetFullPath(feedPath);
        string version = SourceChecks.Version();
        string pkcsVersion = XDocument
            .Load(Path.Combine(Program.Root, "Directory.Packages.props"))
            .Descendants("PackageVersion")
            .Single(element =>
                (string?)element.Attribute("Include")
                == "System.Security.Cryptography.Pkcs"
            )
            .Attribute("Version")!
            .Value;
        int expected = Directory
            .EnumerateFiles(
                Program.Root,
                "*.csproj",
                SearchOption.AllDirectories
            )
            .Count(path =>
                XDocument
                    .Load(path)
                    .Descendants("IsPackable")
                    .Any(element => element.Value == "true")
            );
        if (Directory.GetFiles(feed, $"*.{version}.nupkg").Length != expected)
        {
            throw new InvalidOperationException(
                $"Expected {expected} package archives."
            );
        }
        await using (
            ZipArchive package = await ZipFile.OpenReadAsync(
                Path.Combine(feed, $"Tasselli.Mailing.MailKit.{version}.nupkg")
            )
        )
        {
            await using Stream nuspec = await package
                .GetEntry("Tasselli.Mailing.MailKit.nuspec")!
                .OpenAsync();
            XDocument metadata = await XDocument.LoadAsync(
                nuspec,
                LoadOptions.None,
                CancellationToken.None
            );
            bool patched = metadata
                .Descendants()
                .Any(element =>
                    element.Name.LocalName == "dependency"
                    && (string?)element.Attribute("id")
                        == "System.Security.Cryptography.Pkcs"
                    && (string?)element.Attribute("version") == pkcsVersion
                );
            if (!patched)
            {
                throw new InvalidOperationException(
                    "Missing promoted PKCS security pin."
                );
            }
        }
        await AnalyzerChecks.VerifyPackagesAsync(feed, version);
        await VerifyDeveloperFilesAsync(feed, version);
        string temporary = Path.Combine(
            Path.GetTempPath(),
            "tasselli-packages-" + Guid.NewGuid().ToString("N")
        );
        Directory.CreateDirectory(temporary);
        try
        {
            await VerifyConsumersAsync(temporary, feed, includeDocumentation);
        }
        finally
        {
            Directory.Delete(temporary, recursive: true);
        }
        await Console.Out.WriteLineAsync(
            $"{expected} packages: external consumers, installed tools and "
                + "negative authoring checks passed."
        );
    }

    // Every library carries its XML documentation, and every assembly under lib
    // or tools has its symbols in the package that goes to the symbol server.
    // Tasselli.Authoring has neither folder: its analyzer embeds the symbols.
    private static async Task VerifyDeveloperFilesAsync(
        string feed,
        string version
    )
    {
        var missing = new List<string>();
        foreach (
            string file in Directory.EnumerateFiles(feed, $"*.{version}.nupkg")
        )
        {
            HashSet<string> entries = await EntriesAsync(file);
            string[] assemblies =
            [
                .. entries.Where(entry =>
                    (
                        entry.StartsWith("lib/", StringComparison.Ordinal)
                        || entry.StartsWith("tools/", StringComparison.Ordinal)
                    )
                    && Path.GetFileName(entry)
                        .StartsWith("Tasselli.", StringComparison.Ordinal)
                    && entry.EndsWith(".dll", StringComparison.Ordinal)
                ),
            ];
            if (assemblies.Length == 0)
            {
                string name = Path.GetFileName(file);
                if (name != $"Tasselli.Authoring.{version}.nupkg")
                {
                    missing.Add($"{name}: no Tasselli assembly");
                }
                continue;
            }
            string symbolPackage = Path.ChangeExtension(file, ".snupkg");
            HashSet<string> symbols = File.Exists(symbolPackage)
                ? await EntriesAsync(symbolPackage)
                : [];
            foreach (string assembly in assemblies)
            {
                string documentation = Path.ChangeExtension(assembly, ".xml");
                if (
                    assembly.StartsWith("lib/", StringComparison.Ordinal)
                    && !entries.Contains(documentation)
                )
                {
                    missing.Add($"{Path.GetFileName(file)}: {documentation}");
                }
                string pdb = Path.ChangeExtension(assembly, ".pdb");
                if (!symbols.Contains(pdb))
                {
                    missing.Add($"{Path.GetFileName(symbolPackage)}: {pdb}");
                }
            }
        }
        if (missing.Count > 0)
        {
            throw new InvalidOperationException(
                "Missing documentation or symbols:"
                    + Environment.NewLine
                    + string.Join(Environment.NewLine, missing)
            );
        }
    }

    private static async Task<HashSet<string>> EntriesAsync(string path)
    {
        await using ZipArchive archive = await ZipFile.OpenReadAsync(path);
        return archive
            .Entries.Select(entry => entry.FullName)
            .ToHashSet(StringComparer.Ordinal);
    }

    private static async Task VerifyConsumersAsync(
        string temporary,
        string feed,
        bool includeDocumentation
    )
    {
        File.Copy(
            Path.Combine(Program.Root, "global.json"),
            Path.Combine(temporary, "global.json")
        );
        var environment = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["NUGET_PACKAGES"] = Path.Combine(temporary, "packages"),
        };
        string config = Path.Combine(temporary, "NuGet.Config");
        new XDocument(
            new XElement(
                "configuration",
                new XElement(
                    "packageSources",
                    new XElement("clear"),
                    Source("local", feed),
                    Source("public", "https://api.nuget.org/v3/index.json")
                ),
                new XElement(
                    "packageSourceMapping",
                    Mapping("local", "Tasselli.*"),
                    Mapping("public", "*")
                )
            )
        ).Save(config);
        string firstApi = CreateProject(
            temporary,
            "first-api",
            [
                "Tasselli.Kernel.AspNetCore",
                "Tasselli.OpenApi",
                "Tasselli.Observability",
            ],
            "FirstApi.cs.txt",
            executable: true,
            web: true
        );
        await Program.RunAsync(
            Program.Dotnet,
            ["build", "-c", "Release"],
            firstApi,
            environment
        );
        await TutorialChecks.VerifyFirstApiAsync(firstApi);
        string cacheQuickstart = CreateProject(
            temporary,
            "cache-quickstart",
            ["Tasselli.Caching.FusionCache"],
            "CacheQuickstart.cs.txt",
            executable: true
        );
        await Program.RunAsync(
            Program.Dotnet,
            ["run", "-c", "Release"],
            cacheQuickstart,
            environment,
            requiredText: "Hello from the cache"
        );
        string pure = CreateProject(
            temporary,
            "pure",
            [
                "Tasselli.Caching.FusionCache",
                "Tasselli.Mcp.Contracts",
                "Tasselli.Application",
            ],
            "Pure.cs.txt",
            executable: true
        );
        await Program.RunAsync(
            Program.Dotnet,
            ["run", "-c", "Release"],
            pure,
            environment
        );
        foreach (
            (string Culture, string Zone) in new[]
            {
                (Culture: "it-IT", Zone: "Europe/Rome"),
                (Culture: "en-US", Zone: "America/Los_Angeles"),
                (Culture: "tr-TR", Zone: "Pacific/Auckland"),
            }
        )
        {
            var isolated = new Dictionary<string, string>(
                environment,
                StringComparer.Ordinal
            )
            {
                ["TZ"] = Zone,
            };
            await Program.RunAsync(
                Program.Dotnet,
                [
                    "run",
                    "-c",
                    "Release",
                    "--no-build",
                    "--no-restore",
                    "--",
                    Culture,
                ],
                pure,
                isolated
            );
        }
        using (
            var assets = JsonDocument.Parse(
                await File.ReadAllTextAsync(
                    Path.Combine(pure, "obj", "project.assets.json")
                )
            )
        )
        {
            if (
                assets
                    .RootElement.GetProperty("libraries")
                    .EnumerateObject()
                    .Any(item =>
                        item.Name.StartsWith(
                            "Microsoft.EntityFrameworkCore",
                            StringComparison.Ordinal
                        )
                        || item.Name.StartsWith(
                            "Microsoft.AspNetCore",
                            StringComparison.Ordinal
                        )
                    )
            )
            {
                throw new InvalidOperationException(
                    "Pure consumer acquired EF/ASP.NET."
                );
            }
        }
        string testing = CreateProject(
            temporary,
            "testing",
            ["Tasselli.Testing"],
            "Testing.cs.txt",
            executable: true
        );
        await Program.RunAsync(
            Program.Dotnet,
            ["run", "-c", "Release"],
            testing,
            environment,
            requiredText: "Test helpers work"
        );
        using (
            var assets = JsonDocument.Parse(
                await File.ReadAllTextAsync(
                    Path.Combine(testing, "obj", "project.assets.json")
                )
            )
        )
        {
            string[] unexpected =
            [
                .. assets
                    .RootElement.GetProperty("libraries")
                    .EnumerateObject()
                    .Select(item => item.Name.Split('/')[0])
                    .Except(
                        [
                            "Tasselli.Testing",
                            "xunit.abstractions",
                            "xunit.extensibility.core",
                        ],
                        StringComparer.Ordinal
                    ),
            ];
            if (unexpected.Length > 0)
            {
                throw new InvalidOperationException(
                    "Tasselli.Testing brings unexpected packages: "
                        + string.Join(", ", unexpected)
                );
            }
        }
        string toolPath = Path.Combine(temporary, "tools");
        string secrets = CreateProject(
            temporary,
            "secrets",
            ["Tasselli.Security.DataProtection"],
            "Secrets.cs.txt",
            executable: true
        );
        string hostingVersion = XDocument
            .Load(Path.Combine(Program.Root, "Directory.Packages.props"))
            .Descendants("PackageVersion")
            .Single(element =>
                (string?)element.Attribute("Include")
                == "Microsoft.Extensions.Hosting"
            )
            .Attribute("Version")!
            .Value;
        string secretsProjectPath = Path.Combine(secrets, "Consumer.csproj");
        var secretsProject = XDocument.Load(secretsProjectPath);
        secretsProject
            .Root!.Element("ItemGroup")!
            .Add(
                new XElement(
                    "PackageReference",
                    new XAttribute("Include", "Microsoft.Extensions.Hosting"),
                    new XAttribute("Version", hostingVersion)
                )
            );
        secretsProject.Save(secretsProjectPath);
        foreach (string mode in new[] { "write", "read" })
        {
            await Program.RunAsync(
                Program.Dotnet,
                [
                    "run",
                    "-c",
                    "Release",
                    "--",
                    mode,
                    Path.Combine(temporary, "secrets-state"),
                ],
                secrets,
                environment
            );
        }
        using (
            var assets = JsonDocument.Parse(
                await File.ReadAllTextAsync(
                    Path.Combine(secrets, "obj", "project.assets.json")
                )
            )
        )
        {
            if (
                assets
                    .RootElement.GetProperty("libraries")
                    .EnumerateObject()
                    .Any(item =>
                        item.Name.StartsWith(
                            "Microsoft.EntityFrameworkCore",
                            StringComparison.Ordinal
                        )
                    )
                || assets
                    .RootElement.GetProperty("project")
                    .GetProperty("frameworks")
                    .GetProperty("net10.0")
                    .GetProperty("frameworkReferences")
                    .EnumerateObject()
                    .Any(item => item.Name != "Microsoft.NETCore.App")
            )
            {
                throw new InvalidOperationException(
                    "Secret-protection worker acquired EF or an HTTP framework reference."
                );
            }
        }
        foreach (
            string package in new[]
            {
                "Tasselli.DeveloperMcp",
                "Tasselli.Authoring.Tool",
                "Tasselli.Documentation.Tool",
                "Tasselli.Auditing.Tool",
                "Tasselli.Detection.Drill.Tool",
            }
        )
        {
            await Program.RunAsync(
                Program.Dotnet,
                [
                    "tool",
                    "install",
                    package,
                    "--version",
                    SourceChecks.Version(),
                    "--tool-path",
                    toolPath,
                    "--configfile",
                    config,
                ],
                temporary,
                environment
            );
        }
        string host = CreateProject(
            temporary,
            "host",
            [
                "Tasselli.Infrastructure",
                "Tasselli.Caching.FusionCache",
                "Tasselli.Mailing.MailKit",
                "Tasselli.Mailing.MicrosoftGraph",
                "Tasselli.Mailing.Google",
                "Tasselli.Calendars.MicrosoftGraph",
                "Tasselli.Calendars.Google",
                "Tasselli.Push",
                "Tasselli.Push.EntityFrameworkCore",
                "Tasselli.Observability.AspNetCore",
                "Tasselli.Observability.EntityFrameworkCore",
                "Tasselli.OpenApi",
                "Tasselli.Realtime.SignalR",
                "Tasselli.Scheduling.Cronos",
                "Tasselli.Templating.Scriban",
                "Tasselli.Validation",
                "Tasselli.Mcp.AspNetCore",
                "Tasselli.Authentication.AspNetCore",
                "Tasselli.Authentication.OpenIdConnect",
                "Tasselli.Authentication.EntityFrameworkCore",
                "Tasselli.Documentation",
                "Tasselli.Security.DataProtection.EntityFrameworkCore",
                "Tasselli.Auditing.EntityFrameworkCore",
                "Tasselli.Auditing.AspNetCore",
                "Tasselli.Tenancy.EntityFrameworkCore",
                "Tasselli.Tenancy.Catalog.EntityFrameworkCore",
                "Tasselli.Tenancy.Rows.EntityFrameworkCore",
                "Tasselli.Recovery",
                "Tasselli.Recovery.EntityFrameworkCore",
                "Tasselli.Notifications.AspNetCore",
                "Tasselli.Push.AspNetCore",
                "Tasselli.Presence.AspNetCore",
                "Tasselli.Search.AspNetCore",
                "Tasselli.Webhooks",
                "Tasselli.Webhooks.EntityFrameworkCore",
                "Tasselli.Webhooks.AspNetCore",
                "Tasselli.Workflows",
                "Tasselli.Workflows.EntityFrameworkCore",
                "Tasselli.Workflows.AspNetCore",
                "Tasselli.Detection",
                "Tasselli.Detection.EntityFrameworkCore",
                "Tasselli.Detection.AspNetCore",
            ],
            "Host.cs.txt",
            executable: true,
            web: true
        );
        string hostOutput = await Program.RunAsync(
            Program.Dotnet,
            ["run", "-c", "Release", "--", Tool(toolPath, "tasselli-mcp")],
            host,
            environment
        );
        if (
            hostOutput
                .Split("sole-console-marker", StringSplitOptions.None)
                .Length != 2
        )
        {
            throw new InvalidOperationException(
                "The consumer console sink must emit exactly once."
            );
        }
        string documentationTool = Tool(toolPath, "tasselli-docs");
        if (includeDocumentation)
        {
            await DocumentationChecks.VerifyAsync(
                documentationTool,
                temporary,
                environment
            );
        }
        else
        {
            await Program.RunAsync(
                documentationTool,
                [],
                temporary,
                environment,
                expectedCode: 2,
                requiredText: "Usage: tasselli-docs"
            );
            await Console.Out.WriteLineAsync(
                "Full documentation export skipped; installed tool verified."
            );
        }
        await Program.RunAsync(
            Tool(toolPath, "tasselli-audit"),
            ["--help"],
            temporary,
            environment,
            requiredText: "Usage: tasselli-audit"
        );
        await AnalyzerChecks.VerifyConsumersAsync(
            temporary,
            environment,
            (parent, name, packages, fixture) =>
                CreateProject(parent, name, packages, fixture)
        );
        string quality = CreateProject(
            temporary,
            "quality",
            ["Tasselli.Authoring"],
            "Good.cs.txt"
        );
        await Program.RunAsync(
            Program.Dotnet,
            ["build", "-c", "Release"],
            quality,
            environment
        );
        string checker = Tool(toolPath, "tasselli-source-check");
        string source = Path.Combine(quality, "Program.cs");
        await Program.RunAsync(checker, [source], temporary, environment);
        CopyFixture("BadLayout.cs.txt", source);
        await Program.RunAsync(
            checker,
            [source],
            temporary,
            environment,
            expectedCode: 1,
            requiredText: "TAS0001"
        );
        CopyFixture("BadField.cs.txt", source);
        await Program.RunAsync(
            Program.Dotnet,
            ["build", "-c", "Release", "--no-restore", "--no-incremental"],
            quality,
            environment,
            expectedCode: 1,
            requiredText: "SA1401"
        );
        CopyFixture("Good.cs.txt", source);
        string goodSource = await File.ReadAllTextAsync(source);
        await File.WriteAllTextAsync(
            source,
            "using System.Text;\n" + goodSource
        );
        var usingEnvironment = new Dictionary<string, string>(
            environment,
            StringComparer.Ordinal
        )
        {
            ["GenerateDocumentationFile"] = "true",
        };
        await Program.RunAsync(
            Program.Dotnet,
            [
                "format",
                "style",
                "--no-restore",
                "--diagnostics",
                "IDE0005",
                "--severity",
                "info",
                "--verify-no-changes",
            ],
            quality,
            usingEnvironment,
            expectedCode: 2,
            requiredText: "IDE0005"
        );
    }

    private static XElement Source(string key, string value) =>
        new("add", new XAttribute("key", key), new XAttribute("value", value));

    private static XElement Mapping(string key, string pattern) =>
        new(
            "packageSource",
            new XAttribute("key", key),
            new XElement("package", new XAttribute("pattern", pattern))
        );

    private static string Tool(string directory, string name) =>
        Path.Combine(
            directory,
            name + (OperatingSystem.IsWindows() ? ".exe" : "")
        );

    private static string CreateProject(
        string parent,
        string name,
        IEnumerable<string> packages,
        string fixture,
        bool executable = false,
        bool web = false
    )
    {
        string directory = Path.Combine(parent, name);
        Directory.CreateDirectory(directory);
        var references = new XElement(
            "ItemGroup",
            packages.Select(package => new XElement(
                "PackageReference",
                new XAttribute("Include", package),
                new XAttribute("Version", SourceChecks.Version())
            ))
        );
        if (web)
        {
            references.Add(
                new XElement(
                    "FrameworkReference",
                    new XAttribute("Include", "Microsoft.AspNetCore.App")
                )
            );
        }
        new XDocument(
            new XElement(
                "Project",
                new XAttribute("Sdk", "Microsoft.NET.Sdk"),
                new XElement(
                    "PropertyGroup",
                    new XElement("TargetFramework", "net10.0"),
                    new XElement("Nullable", "enable"),
                    new XElement("ImplicitUsings", "enable"),
                    new XElement("TreatWarningsAsErrors", "true"),
                    new XElement("UseSharedCompilation", "false"),
                    new XElement("OutputType", executable ? "Exe" : "Library")
                ),
                references
            )
        ).Save(Path.Combine(directory, "Consumer.csproj"));
        CopyFixture(fixture, Path.Combine(directory, "Program.cs"));
        return directory;
    }

    private static void CopyFixture(string name, string target) =>
        File.Copy(
            Path.Combine(
                Program.Root,
                "build",
                "Tasselli.Build",
                "Fixtures",
                name
            ),
            target,
            overwrite: true
        );
}
