using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Tasselli.Integrations.Tests;

// The table of the guide is written by hand, its packages and links are not
// free to drift from the project files.
[Trait("Platform", "true")]
public sealed partial class PackageMapTests
{
    // They do not ship inside a product, as the page says.
    private static readonly string[] LeftOut =
    [
        "Auditing.Analyzers",
        "Authoring",
        "Testing",
    ];

    [Theory]
    [InlineData("docs/content/package-map.md")]
    [InlineData("docs/translations/it/package-map.md")]
    public void TheMapNamesEveryPackageAndWhatItUses(string page)
    {
        string root = Root();
        string[] projects =
        [
            .. Directory
                .GetDirectories(Path.Combine(root, "src"), "Tasselli.*")
                .Select(path => Short(Path.GetFileName(path)))
                .Except(LeftOut)
                .Select(name => name + ": " + Uses(root, name))
                .Order(StringComparer.Ordinal),
        ];
        string[] rows =
        [
            .. File.ReadLines(Path.Combine(root, page))
                .Where(line => line.StartsWith("| `", StringComparison.Ordinal))
                .Select(line => line.Trim('|', ' ').Split(" | "))
                .Select(cells =>
                    cells[0].Trim('`') + ": " + cells[^1].Replace("`", "")
                )
                .Order(StringComparer.Ordinal),
        ];
        Assert.Equal(projects, rows);
    }

    private static string Uses(string root, string name)
    {
        string project = "Tasselli." + name;
        string[] uses =
        [
            .. XDocument
                .Load(Path.Combine(root, "src", project, project + ".csproj"))
                .Descendants("ProjectReference")
                .Select(reference =>
                    ProjectName()
                        .Match(reference.Attribute("Include")!.Value)
                        .Groups[1]
                        .Value
                )
                .Order(StringComparer.Ordinal),
        ];
        return uses.Length == 0 ? "-" : string.Join(", ", uses);
    }

    private static string Short(string name) => name["Tasselli.".Length..];

    private static string Root()
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);
        while (
            directory is not null
            && !File.Exists(Path.Combine(directory.FullName, "Tasselli.slnx"))
        )
        {
            directory = directory.Parent;
        }
        return directory?.FullName
            ?? throw new InvalidOperationException("No repository root.");
    }

    [GeneratedRegex(@"Tasselli\.([A-Za-z.]+)\.csproj$")]
    private static partial Regex ProjectName();
}
