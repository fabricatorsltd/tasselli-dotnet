using System.Text.RegularExpressions;

namespace Tasselli.Build;

// The test projects whose sources carry a trait. A filtered run asks each of
// them with TreatNoTestsAsError, so a project whose suite filters to nothing
// still fails, and a project without the trait is not asked at all. The
// match ignores whitespace inside the trait, and a [PostgresFact] counts as
// the Postgres trait: a project that uses it without the trait fails its
// filtered run instead of being skipped.
internal static partial class TestProjects
{
    public static Regex Libsodium => LibsodiumTrait();

    public static Regex Platform => PlatformTrait();

    public static Regex Postgres => PostgresTrait();

    public static Regex Timing => TimingTrait();

    // Every folder under tests, a test project or shared sources.
    public static string[] Folders() =>
        [
            .. Directory
                .EnumerateDirectories(Path.Combine(Program.Root, "tests"))
                .Select(folder =>
                    Path.GetRelativePath(Program.Root, folder)
                        .Replace('\\', '/')
                )
                .Order(StringComparer.Ordinal),
        ];

    public static string[] With(Regex trait) =>
        [
            .. Folders()
                .Where(project =>
                    Directory
                        .EnumerateFiles(
                            Path.Combine(Program.Root, project),
                            "*.csproj"
                        )
                        .Any()
                    && Sources(project)
                        .Any(file => trait.IsMatch(File.ReadAllText(file)))
                ),
        ];

    private static IEnumerable<string> Sources(string project) =>
        Directory
            .EnumerateFiles(
                Path.Combine(Program.Root, project),
                "*.cs",
                SearchOption.AllDirectories
            )
            .Where(file =>
                !Path.GetRelativePath(Program.Root, file)
                    .Split('/', '\\')
                    .Any(part => part is "bin" or "obj")
            );

    [GeneratedRegex(@"\bTrait\s*\(\s*""Category""\s*,\s*""Libsodium""\s*\)")]
    private static partial Regex LibsodiumTrait();

    [GeneratedRegex(@"\bTrait\s*\(\s*""Platform""\s*,\s*""true""\s*\)")]
    private static partial Regex PlatformTrait();

    [GeneratedRegex(
        @"\bTrait\s*\(\s*""Category""\s*,\s*""Postgres""\s*\)|\bPostgresFact\b"
    )]
    private static partial Regex PostgresTrait();

    [GeneratedRegex(@"\bTrait\s*\(\s*""Category""\s*,\s*""Timing""\s*\)")]
    private static partial Regex TimingTrait();
}
