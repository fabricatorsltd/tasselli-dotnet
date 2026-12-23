using System.IO.Compression;
using System.Reflection.PortableExecutable;
using System.Text.Json;
using System.Xml.Linq;

namespace Tasselli.Build;

// TAS0101 ships inside Tasselli.Authoring under analyzers/dotnet/cs. Roslyn
// stays a build-time dependency of the analyzer project: it must reach no
// package dependency, no lib folder and no consumer closure.
internal static class AnalyzerChecks
{
    private const string AnalyzerEntry =
        "analyzers/dotnet/cs/Tasselli.Auditing.Analyzers.dll";

    public static async Task VerifyPackagesAsync(string feed, string version)
    {
        foreach (string path in Directory.GetFiles(feed, $"*.{version}.nupkg"))
        {
            string id = Path.GetFileName(path)[..^$".{version}.nupkg".Length];
            await using ZipArchive package = await ZipFile.OpenReadAsync(path);
            ZipArchiveEntry nuspec = package.Entries.Single(entry =>
                entry.FullName.EndsWith(".nuspec", StringComparison.Ordinal)
            );
            await using Stream stream = await nuspec.OpenAsync();
            XDocument metadata = await XDocument.LoadAsync(
                stream,
                LoadOptions.None,
                CancellationToken.None
            );
            if (
                metadata
                    .Descendants()
                    .Any(element =>
                        element.Name.LocalName == "dependency"
                        && ((string?)element.Attribute("id"))?.StartsWith(
                            "Microsoft.CodeAnalysis",
                            StringComparison.Ordinal
                        ) == true
                    )
            )
            {
                throw new InvalidOperationException(
                    $"{id} depends on Microsoft.CodeAnalysis."
                );
            }
            string[] roslyn =
            [
                .. package
                    .Entries.Select(entry => entry.FullName)
                    .Where(IsMisplaced),
            ];
            if (roslyn.Length != 0)
            {
                throw new InvalidOperationException(
                    $"{id} carries Roslyn outside tools/, or the analyzer outside analyzers/: "
                        + string.Join(", ", roslyn)
                );
            }
            bool hasAnalyzer = package.Entries.Any(entry =>
                entry.FullName == AnalyzerEntry
            );
            if (hasAnalyzer != (id == "Tasselli.Authoring"))
            {
                throw new InvalidOperationException(
                    $"{id}: TAS0101 must ship in Tasselli.Authoring and nowhere else."
                );
            }
            if (hasAnalyzer)
            {
                await VerifyEmbeddedSymbolsAsync(
                    package.GetEntry(AnalyzerEntry)!
                );
            }
        }
    }

    public static async Task VerifyConsumersAsync(
        string temporary,
        IReadOnlyDictionary<string, string> environment,
        Func<string, string, string[], string, string> createProject
    )
    {
        string[] packages =
        [
            "Tasselli.Authoring",
            "Tasselli.Auditing.EntityFrameworkCore",
        ];
        string bad = createProject(
            temporary,
            "audited-bulk-write",
            packages,
            "AuditedBulkWrite.cs.txt"
        );
        await Program.RunAsync(
            Program.Dotnet,
            ["build", "-c", "Release"],
            bad,
            environment,
            expectedCode: 1,
            requiredText: "TAS0101"
        );
        string good = createProject(
            temporary,
            "audited-save-changes",
            packages,
            "AuditedSaveChanges.cs.txt"
        );
        await Program.RunAsync(
            Program.Dotnet,
            ["build", "-c", "Release"],
            good,
            environment
        );
        foreach (string project in new[] { bad, good })
        {
            using var assets = JsonDocument.Parse(
                await File.ReadAllTextAsync(
                    Path.Combine(project, "obj", "project.assets.json")
                )
            );
            if (
                assets
                    .RootElement.GetProperty("libraries")
                    .EnumerateObject()
                    .Any(item =>
                        item.Name.StartsWith(
                            "Microsoft.CodeAnalysis",
                            StringComparison.Ordinal
                        )
                    )
            )
            {
                throw new InvalidOperationException(
                    "A consumer closure contains Microsoft.CodeAnalysis."
                );
            }
        }
    }

    // Tasselli.Authoring has no symbol package, so the assembly carries them.
    private static async Task VerifyEmbeddedSymbolsAsync(ZipArchiveEntry entry)
    {
        using var assembly = new MemoryStream();
        await using (Stream stream = await entry.OpenAsync())
        {
            await stream.CopyToAsync(assembly);
        }
        assembly.Position = 0;
        using var reader = new PEReader(assembly);
        if (
            !reader
                .ReadDebugDirectory()
                .Any(item =>
                    item.Type == DebugDirectoryEntryType.EmbeddedPortablePdb
                )
        )
        {
            throw new InvalidOperationException(
                $"{entry.FullName} has no embedded symbols."
            );
        }
    }

    // The installed tools bundle the SDK's Roslyn under tools/; nowhere else
    // may Roslyn or the analyzer dll appear.
    private static bool IsMisplaced(string name)
    {
        if (name.StartsWith("analyzers/", StringComparison.Ordinal))
        {
            return false;
        }
        if (
            name.Contains(
                "/Tasselli.Auditing.Analyzers",
                StringComparison.Ordinal
            )
        )
        {
            return true;
        }
        return !name.StartsWith("tools/", StringComparison.Ordinal)
            && Path.GetFileName(name)
                .StartsWith("Microsoft.CodeAnalysis", StringComparison.Ordinal);
    }
}
