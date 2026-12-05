namespace Tasselli.Build;

// The test projects whose sources carry a trait. A filtered run asks each of
// them with TreatNoTestsAsError, so a project whose suite filters to nothing
// still fails, and a project without the trait is not asked at all.
internal static class TestProjects
{
    public const string Platform = "Trait(\"Platform\", \"true\")";
    public const string Postgres = "Trait(\"Category\", \"Postgres\")";

    public static string[] With(string trait) =>
        [
            .. Directory
                .EnumerateDirectories(Path.Combine(Program.Root, "tests"))
                .Where(project =>
                    Directory
                        .EnumerateFiles(
                            project,
                            "*.cs",
                            SearchOption.AllDirectories
                        )
                        .Any(file =>
                            File.ReadAllText(file)
                                .Contains(trait, StringComparison.Ordinal)
                        )
                )
                .Select(project =>
                    Path.GetRelativePath(Program.Root, project)
                        .Replace('\\', '/')
                )
                .Order(StringComparer.Ordinal),
        ];
}
