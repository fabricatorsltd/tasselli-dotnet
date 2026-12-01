using System.Text.Json;

namespace Tasselli.Build;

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
        await VerifyItalianApiTextAsync(first, api.RootElement);
        JsonElement userIdentity = api
            .RootElement.EnumerateArray()
            .Single(package =>
                package.GetProperty("package").GetString() == "Tasselli.Kernel"
            )
            .GetProperty("symbols")
            .EnumerateArray()
            .Single(symbol =>
                symbol.GetProperty("id").GetString()
                == "T:Tasselli.Kernel.Security.UserIdentity"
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
                "Tasselli documentation is incomplete or has the wrong version."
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

    // The docs portal publishes the Italian API reference only when every exported summary, returns and
    // description string and every example title has an entry in docs/translations/it/api-text.json.
    private static async Task VerifyItalianApiTextAsync(
        string bundle,
        JsonElement api
    )
    {
        Dictionary<string, string> dictionary = JsonSerializer.Deserialize<
            Dictionary<string, string>
        >(
            await File.ReadAllTextAsync(
                Path.Combine(
                    Program.Root,
                    "docs",
                    "translations",
                    "it",
                    "api-text.json"
                )
            )
        )!;
        var missing = new SortedSet<string>(StringComparer.Ordinal);
        CollectMissing(api, null, dictionary, missing);
        using var examples = JsonDocument.Parse(
            await File.ReadAllTextAsync(Path.Combine(bundle, "examples.json"))
        );
        foreach (JsonElement example in examples.RootElement.EnumerateArray())
        {
            string? title = example
                .GetProperty("metadata")
                .GetProperty("title")
                .GetString();
            if (!string.IsNullOrEmpty(title) && !dictionary.ContainsKey(title))
            {
                missing.Add(title);
            }
        }
        if (missing.Count > 0)
        {
            throw new InvalidOperationException(
                $"docs/translations/it/api-text.json lacks {missing.Count} Italian API text entries:"
                    + Environment.NewLine
                    + string.Join(
                        Environment.NewLine,
                        missing.Select(text => "- " + text)
                    )
            );
        }
    }

    private static void CollectMissing(
        JsonElement value,
        string? name,
        Dictionary<string, string> dictionary,
        SortedSet<string> missing
    )
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (JsonProperty property in value.EnumerateObject())
                {
                    CollectMissing(
                        property.Value,
                        property.Name,
                        dictionary,
                        missing
                    );
                }
                break;
            case JsonValueKind.Array:
                foreach (JsonElement item in value.EnumerateArray())
                {
                    CollectMissing(item, null, dictionary, missing);
                }
                break;
            case JsonValueKind.String
                when name is "summary" or "returns" or "description":
                string text = value.GetString()!;
                if (text.Length > 0 && !dictionary.ContainsKey(text))
                {
                    missing.Add(text);
                }
                break;
        }
    }
}
