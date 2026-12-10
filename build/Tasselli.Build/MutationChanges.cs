using System.Globalization;
using System.Text.RegularExpressions;

namespace Tasselli.Build;

// The lines that changed since a commit, as Stryker globs. Stryker's own
// --since finds no changed file in the export of HEAD.
internal sealed partial class MutationChanges
{
    private readonly Dictionary<string, List<(int Start, int Count)>> files =
        new(StringComparer.Ordinal);

    public static async Task<MutationChanges> LoadAsync(string since)
    {
        string path = Path.GetTempFileName();
        string[] diff;
        try
        {
            // The context lines take in an expression that spans several
            // lines. The diff goes to a file: the output of a command that
            // mentions a warning fails it.
            await Program.RunAsync(
                "git",
                [
                    "-c",
                    "core.quotePath=false",
                    "diff",
                    "--output=" + path,
                    "--no-color",
                    "--no-ext-diff",
                    "--no-renames",
                    "--src-prefix=a/",
                    "--dst-prefix=b/",
                    "-U3",
                    since,
                    "HEAD",
                    "--",
                    "src",
                ]
            );
            diff = await File.ReadAllLinesAsync(path);
        }
        finally
        {
            File.Delete(path);
        }
        MutationChanges changes = new();
        List<(int, int)>? hunks = null;
        foreach (string line in diff)
        {
            if (line.StartsWith("+++ b/", StringComparison.Ordinal))
            {
                hunks = [];
                changes.files[line[6..].TrimEnd('\t')] = hunks;
            }
            else if (HunkPattern().Match(line) is { Success: true } hunk)
            {
                Group count = hunk.Groups[2];
                hunks?.Add(
                    (Number(hunk.Groups[1]), count.Success ? Number(count) : 1)
                );
            }
            else if (line.StartsWith("diff ", StringComparison.Ordinal))
            {
                hunks = null;
            }
        }
        return changes;
    }

    // One glob for each changed file of the project that
    // stryker-config.json mutates and that holds code.
    public List<string> Globs(string snapshot, string name)
    {
        string project = "src/" + name + "/";
        return
        [
            .. files
                .Where(file =>
                    file.Value.Count > 0
                    && file.Key.StartsWith(project, StringComparison.Ordinal)
                    && file.Key.EndsWith(".cs", StringComparison.Ordinal)
                    && !file.Key.EndsWith(".g.cs", StringComparison.Ordinal)
                    && !file.Key.EndsWith(
                        "/AssemblyInfo.cs",
                        StringComparison.Ordinal
                    )
                    && !file.Key.Contains(
                        "/Migrations/",
                        StringComparison.Ordinal
                    )
                )
                .Select(file =>
                    file.Key[project.Length..]
                    + Spans(
                        File.ReadAllText(Path.Combine(snapshot, file.Key)),
                        file.Value
                    )
                ),
        ];
    }

    // Stryker's spans are character offsets.
    private static string Spans(string text, List<(int Start, int Count)> hunks)
    {
        List<int> lines = [0];
        for (int index = 0; index < text.Length; index++)
        {
            if (text[index] == '\n')
            {
                lines.Add(index + 1);
            }
        }
        lines.Add(text.Length);
        return string.Concat(
            hunks
                .Where(hunk => hunk.Count > 0)
                .Select(hunk =>
                    $"{{{lines[hunk.Start - 1]}..{lines[hunk.Start + hunk.Count - 1]}}}"
                )
        );
    }

    private static int Number(Group group) =>
        int.Parse(group.ValueSpan, CultureInfo.InvariantCulture);

    [GeneratedRegex(@"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")]
    private static partial Regex HunkPattern();
}
