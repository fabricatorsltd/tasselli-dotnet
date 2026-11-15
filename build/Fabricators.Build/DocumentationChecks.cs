using System.Text.Json;

namespace Fabricators.Build;

internal static class DocumentationChecks
{
    public static async Task VerifyAsync(
        string tool,
        string temporary,
        IReadOnlyDictionary<string, string> environment
    )
    {
        string first = Path.Combine(temporary, "documentation-first");
        string second = Path.Combine(temporary, "documentation-second");
        foreach (string output in new[] { first, second })
        {
            await Program.RunAsync(
                tool,
                [Program.Root, "docs/documentation.json", output],
                temporary,
                environment
            );
        }
        string[] files =
        [
            .. Directory
                .GetFiles(first, "*", SearchOption.AllDirectories)
                .Select(path => Path.GetRelativePath(first, path))
                .Order(StringComparer.Ordinal),
        ];
        foreach (string path in files)
        {
            byte[] left = await File.ReadAllBytesAsync(
                Path.Combine(first, path)
            );
            byte[] right = await File.ReadAllBytesAsync(
                Path.Combine(second, path)
            );
            if (!left.SequenceEqual(right))
            {
                throw new InvalidOperationException(
                    "Documentation export is not deterministic."
                );
            }
        }
        using var catalog = JsonDocument.Parse(
            await File.ReadAllTextAsync(Path.Combine(first, "catalog.json"))
        );
        using var api = JsonDocument.Parse(
            await File.ReadAllTextAsync(Path.Combine(first, "api.json"))
        );
        JsonElement userIdentity = api
            .RootElement.EnumerateArray()
            .Single(package =>
                package.GetProperty("package").GetString()
                == "Fabricators.Kernel"
            )
            .GetProperty("symbols")
            .EnumerateArray()
            .Single(symbol =>
                symbol.GetProperty("id").GetString()
                == "T:Fabricators.Kernel.Security.UserIdentity"
            );
        if (
            !userIdentity
                .GetProperty("summary")
                .GetString()!
                .Contains("ApiKeyIdentity", StringComparison.Ordinal)
        )
        {
            throw new InvalidOperationException(
                "Existing source API documentation was not exported."
            );
        }
        if (
            catalog.RootElement.GetProperty("version").GetString()
                != SourceChecks.Version()
            || catalog.RootElement.GetProperty("pages").GetArrayLength() < 30
        )
        {
            throw new InvalidOperationException(
                "Foundation documentation is incomplete or has the wrong version."
            );
        }
        await Program.RunAsync(
            tool,
            [Program.Root, "docs/documentation.json", first],
            temporary,
            environment,
            expectedCode: 1,
            requiredText: "existing data is never overwritten"
        );
        await Program.RunAsync(
            tool,
            [
                Program.Root,
                "../documentation.json",
                Path.Combine(temporary, "invalid-docs"),
            ],
            temporary,
            environment,
            expectedCode: 1,
            requiredText: "cannot traverse directories"
        );
        string export = Path.Combine(
            Program.Root,
            "artifacts",
            "documentation",
            SourceChecks.Version()
        );
        if (Directory.Exists(export))
        {
            foreach (string path in files)
            {
                byte[] left = await File.ReadAllBytesAsync(
                    Path.Combine(first, path)
                );
                byte[] right = File.Exists(Path.Combine(export, path))
                    ? await File.ReadAllBytesAsync(Path.Combine(export, path))
                    : [];
                if (!left.SequenceEqual(right))
                {
                    // Preserve earlier review artifacts instead of overwriting them.
                    export += "-" + Guid.NewGuid().ToString("N");
                    break;
                }
            }
        }
        if (!Directory.Exists(export))
        {
            // The temporary directory and checkout may be on different drives.
            foreach (string path in files)
            {
                string destination = Path.Combine(export, path);
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                File.Copy(Path.Combine(first, path), destination);
            }
        }
        Console.WriteLine("Verified documentation bundle: " + export);
    }
}
