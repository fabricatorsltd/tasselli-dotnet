using System.Text;

namespace Fabricators.Documentation.Tool;

internal static class Program
{
    public static int Main(string[] args)
    {
        try
        {
            if (
                args.Length is < 3 or > 4
                || args.Length == 4 && args[3] is not ("Release" or "Debug")
            )
            {
                Console.Error.WriteLine(
                    "Usage: fabricators-docs <root> <manifest-relative-path> <new-output-directory> [Release|Debug]"
                );
                return 2;
            }
            string root = Path.GetFullPath(args[0]);
            DocumentationManifest manifest = DocumentationCompiler.ReadManifest(
                root,
                args[1]
            );
            ApiReference[] api = ApiMetadataReader.Read(
                root,
                manifest,
                args.Length == 4 ? args[3] : "Release"
            );
            DocumentationBundle bundle = DocumentationCompiler.Compile(
                root,
                manifest,
                api
            );
            Export(bundle, args[2]);
            Console.WriteLine(
                $"Documentation: {bundle.Entries.Length} pages, {api.Sum(value => value.Symbols.Length)} API symbols; {manifest.Version} ({manifest.Channel})."
            );
            return 0;
        }
        catch (Exception error)
            when (error
                    is IOException
                        or InvalidDataException
                        or ArgumentException
                        or System.Text.Json.JsonException
            )
        {
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }

    private static void Export(DocumentationBundle bundle, string destination)
    {
        string output = Path.GetFullPath(destination);
        // macOS exposes system-owned /var and /tmp aliases. Canonicalize those
        // before rejecting symbolic links in user-selected output directories.
        if (
            OperatingSystem.IsMacOS()
            && (
                output.StartsWith("/var/", StringComparison.Ordinal)
                || output.StartsWith("/tmp/", StringComparison.Ordinal)
            )
        )
        {
            output = "/private" + output;
        }
        if (Directory.Exists(output) || File.Exists(output))
        {
            throw new IOException(
                "Choose a new output directory; existing data is never overwritten."
            );
        }
        string parent = Path.GetDirectoryName(output)!;
        for (
            var directory = new DirectoryInfo(parent);
            directory is not null;
            directory = directory.Parent
        )
        {
            if (directory.Exists && directory.LinkTarget is not null)
            {
                throw new IOException("Output cannot follow symbolic links.");
            }
        }
        Directory.CreateDirectory(parent);
        string staging = Path.Combine(
            parent,
            ".docs-" + Guid.NewGuid().ToString("N")
        );
        try
        {
            foreach (KeyValuePair<string, string> asset in bundle.Assets)
            {
                string path = Path.Combine(staging, asset.Key);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllText(path, asset.Value, new UTF8Encoding(false));
            }
            Directory.Move(staging, output);
        }
        finally
        {
            if (Directory.Exists(staging))
            {
                Directory.Delete(staging, recursive: true);
            }
        }
    }
}
