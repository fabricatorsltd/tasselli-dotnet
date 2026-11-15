using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Schema;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;

namespace Fabricators.Documentation;

/// <summary>Compiles reviewed documentation; does not execute source or Markdown.</summary>
public static partial class DocumentationCompiler
{
    private const int MaximumFileBytes = 1_048_576;
    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    )
    {
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    public static DocumentationManifest ReadManifest(string root, string path)
    {
        string content = ReadSource(root, path);
        return JsonSerializer.Deserialize<DocumentationManifest>(content, Json)
            ?? throw Invalid("Manifest is empty.");
    }

    public static DocumentationBundle Compile(
        string root,
        DocumentationManifest manifest,
        IEnumerable<ApiReference> references
    )
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(references);
        Validate(manifest);
        ApiReference[] api =
        [
            .. references.OrderBy(
                value => value.Package,
                StringComparer.Ordinal
            ),
        ];
        if (
            !api.Select(value => value.Package)
                .SequenceEqual(
                    manifest
                        .Packages.Select(value => value.Id)
                        .Order(StringComparer.Ordinal)
                )
        )
        {
            throw Invalid(
                "API references must match the declared packages exactly."
            );
        }
        string prefix =
            $"/{manifest.Product}/{manifest.Version}/{manifest.Locale}/";
        List<DocumentationPage> pages = [.. manifest.Pages];
        var texts = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (DocumentationPage page in pages)
        {
            texts.Add(page.Id, Normalize(ReadSource(root, page.Source)));
        }
        DocumentationExampleContent[] examples =
        [
            .. manifest.Examples.Select(example =>
            {
                string code = Normalize(ReadSource(root, example.Source));
                return new DocumentationExampleContent(
                    example,
                    code,
                    Convert.ToHexStringLower(
                        SHA256.HashData(Encoding.UTF8.GetBytes(code))
                    )
                );
            }),
        ];
        foreach (string id in texts.Keys.ToArray())
        {
            texts[id] = ExampleToken()
                .Replace(
                    texts[id],
                    match =>
                    {
                        DocumentationExampleContent example =
                            examples.SingleOrDefault(value =>
                                value.Metadata.Id == match.Groups[1].Value
                            )
                            ?? throw Invalid("Unknown documentation example.");
                        if (
                            example.Code.Contains(
                                "```",
                                StringComparison.Ordinal
                            )
                        )
                        {
                            throw Invalid(
                                "Examples cannot contain Markdown fence delimiters."
                            );
                        }
                        return "```"
                            + example.Metadata.Language
                            + "\n"
                            + example.Code
                            + "```";
                    }
                );
        }
        foreach (ApiReference reference in api)
        {
            string id = "api." + LowercaseSlug(reference.Package);
            pages.Add(
                new(
                    id,
                    reference.Package,
                    "Public .NET API signatures and documentation coverage.",
                    "API reference",
                    "reference",
                    manifest.Channel == "stable" ? "released" : "preview",
                    manifest
                        .Packages.Single(value => value.Id == reference.Package)
                        .Project,
                    []
                )
            );
            texts.Add(id, ReferenceMarkdown(reference));
        }
        if (
            pages
                .Select(page => page.Id)
                .Distinct(StringComparer.Ordinal)
                .Count() != pages.Count
        )
        {
            throw Invalid(
                "Page IDs must be unique, including generated API pages."
            );
        }
        if (texts.Values.Sum(value => value.Length) > 32 * MaximumFileBytes)
        {
            throw Invalid("Documentation bundle exceeds its content limit.");
        }
        var headings = texts.ToDictionary(
            value => value.Key,
            value => Headings(value.Value),
            StringComparer.Ordinal
        );
        var assets = new SortedDictionary<string, string>(
            StringComparer.Ordinal
        );
        var entries = new List<DocumentationEntry>();
        foreach (DocumentationPage page in pages)
        {
            string content = RewriteLinks(
                texts[page.Id],
                pages,
                headings,
                prefix
            );
            string path = "pages/" + page.Id + ".md";
            string hash = Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(content))
            );
            assets.Add(path, content);
            entries.Add(
                new(
                    page.Id,
                    page.Title,
                    page.Summary,
                    page.Group,
                    page.Kind,
                    page.Status,
                    prefix + page.Id,
                    path,
                    page.Source,
                    hash,
                    headings[page.Id],
                    page.Keywords
                )
            );
        }
        DocumentationSearchEntry[] search =
        [
            .. entries.Select(entry => new DocumentationSearchEntry(
                entry.Id,
                entry.Route,
                entry.Title,
                entry.Summary,
                SearchText(assets[entry.Content]),
                entry.Keywords
            )),
        ];
        assets.Add(
            "catalog.json",
            Serialize(
                new DocumentationCatalog(
                    1,
                    manifest.Product,
                    manifest.Title,
                    manifest.Version,
                    manifest.Channel,
                    manifest.Locale,
                    [.. entries],
                    [
                        .. entries
                            .GroupBy(entry => entry.Group)
                            .Select(group => new DocumentationNavigation(
                                group.Key,
                                [.. group.Select(entry => entry.Id)]
                            )),
                    ],
                    "api.json",
                    "search.json",
                    "examples.json",
                    api.Sum(reference =>
                        reference.Symbols.Count(symbol =>
                            symbol.Summary.Length == 0
                        )
                    )
                )
            )
        );
        assets.Add("search.json", Serialize(search));
        assets.Add("api.json", Serialize(api));
        assets.Add("examples.json", Serialize(examples));
        var schemaOptions = new JsonSerializerOptions(Json)
        {
            TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
        };
        foreach (
            (string name, Type type) in new (string, Type)[]
            {
                ("manifest", typeof(DocumentationManifest)),
                ("catalog", typeof(DocumentationCatalog)),
                ("api", typeof(ApiReference[])),
                ("search", typeof(DocumentationSearchEntry[])),
                ("examples", typeof(DocumentationExampleContent[])),
            }
        )
        {
            assets.Add(
                name + ".schema.json",
                schemaOptions.GetJsonSchemaAsNode(type).ToJsonString(Json)
                    + "\n"
            );
        }
        assets.Add(
            "llms.txt",
            "# "
                + manifest.Title
                + "\n\nVersion: "
                + manifest.Version
                + " ("
                + manifest.Channel
                + ")\n\n"
                + string.Join(
                    '\n',
                    entries.Select(entry =>
                        $"- [{entry.Title}]({entry.Route}): {entry.Summary}"
                    )
                )
                + "\n"
        );
        return new(manifest, [.. entries], search, api, assets);
    }

    /// <summary>Reads only bounded, explicitly declared, non-symlink files below the content root.</summary>
    public static string ReadSource(string root, string relativePath)
    {
        string path = ResolveSource(root, relativePath);
        var info = new FileInfo(path);
        if (info.Length > MaximumFileBytes)
        {
            throw Invalid("Documentation input exceeds its size limit.");
        }
        return File.ReadAllText(path, Encoding.UTF8);
    }

    public static string ResolveSource(string root, string relativePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        ArgumentException.ThrowIfNullOrWhiteSpace(relativePath);
        string[] parts = relativePath.Split('/');
        if (
            Path.IsPathRooted(relativePath)
            || relativePath.Contains('\\')
            || parts.Any(part =>
                part is "" or "." or ".." || part.Contains(':')
            )
        )
        {
            throw Invalid(
                "Documentation paths must be relative and cannot traverse directories."
            );
        }
        string current = Path.GetFullPath(root);
        if (new DirectoryInfo(current).LinkTarget is not null)
        {
            throw Invalid("Documentation roots cannot be symbolic links.");
        }
        foreach (string part in parts)
        {
            current = Path.Combine(current, part);
            if (
                (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0
            )
            {
                throw Invalid(
                    "Documentation inputs cannot follow symbolic links."
                );
            }
        }
        return current;
    }

    private static void Validate(DocumentationManifest manifest)
    {
        if (
            manifest.SchemaVersion != 1
            || !Identifier().IsMatch(manifest.Product)
            || !MyRegex().IsMatch(manifest.Version ?? "")
            || manifest.Channel is not ("stable" or "preview")
            || !MyRegex1().IsMatch(manifest.Locale ?? "")
            || manifest.Pages is not { Length: > 0 and <= 512 }
            || manifest.Packages is not { Length: <= 100 }
            || manifest.Examples is not { Length: <= 100 }
            || string.IsNullOrWhiteSpace(manifest.Title)
        )
        {
            throw Invalid(
                "Invalid documentation identity, version, locale or content limits."
            );
        }
        foreach (DocumentationPage page in manifest.Pages)
        {
            if (
                page is null
                || !Identifier().IsMatch(page.Id)
                || string.IsNullOrWhiteSpace(page.Title)
                || string.IsNullOrWhiteSpace(page.Summary)
                || string.IsNullOrWhiteSpace(page.Group)
                || page.Kind
                    is not (
                        "guide"
                        or "tutorial"
                        or "concept"
                        or "recipe"
                        or "reference"
                    )
                || page.Status is not ("released" or "preview" or "planned")
                || page.Keywords is null
                || !page.Source.EndsWith(".md", StringComparison.Ordinal)
            )
            {
                throw Invalid("Invalid documentation page.");
            }
        }
        if (
            manifest.Packages.Any(package =>
                package is null
                || !MyRegex2().IsMatch(package.Id)
                || !package.Project.EndsWith(
                    ".csproj",
                    StringComparison.Ordinal
                )
            )
            || manifest
                .Packages.Select(package => package.Id)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count() != manifest.Packages.Length
        )
        {
            throw Invalid("Invalid or duplicate API package declaration.");
        }
        if (
            manifest.Examples.Any(example =>
                example is null
                || !Identifier().IsMatch(example.Id)
                || example.Language
                    is not ("csharp" or "xml" or "json" or "text" or "bash")
                || example.Verification
                    is not ("verify-runner" or "illustrative")
                || string.IsNullOrWhiteSpace(example.Title)
            )
            || manifest
                .Examples.Select(example => example.Id)
                .Distinct(StringComparer.Ordinal)
                .Count() != manifest.Examples.Length
        )
        {
            throw Invalid("Invalid or duplicate documentation examples.");
        }
    }

    private static DocumentationHeading[] Headings(string markdown)
    {
        var result = new List<DocumentationHeading>();
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        bool fence = false;
        foreach (string line in markdown.Split('\n'))
        {
            if (line.StartsWith("```", StringComparison.Ordinal))
            {
                fence = !fence;
            }
            if (fence)
            {
                continue;
            }
            Match match = Heading().Match(line);
            if (!match.Success)
            {
                continue;
            }
            string title = match.Groups[2].Value.Trim();
            string slug = MyRegex3()
                .Replace(LowercaseSlug(title), "")
                .Replace(' ', '-');
            counts.TryGetValue(slug, out int count);
            counts[slug] = count + 1;
            string id =
                count == 0
                    ? slug
                    : slug + "-" + count.ToString(CultureInfo.InvariantCulture);
            result.Add(new(id, title, match.Groups[1].Length));
        }
        if (result.Count == 0 || result[0].Level != 1 || fence)
        {
            throw Invalid(
                "Pages require a title and balanced fenced code blocks."
            );
        }
        return [.. result];
    }

    private static string RewriteLinks(
        string text,
        List<DocumentationPage> pages,
        Dictionary<string, DocumentationHeading[]> headings,
        string prefix
    ) =>
        Link()
            .Replace(
                text,
                match =>
                {
                    string target = match.Groups[2].Value;
                    if (
                        target.StartsWith("https://", StringComparison.Ordinal)
                        && Uri.TryCreate(target, UriKind.Absolute, out Uri? uri)
                        && uri.UserInfo.Length == 0
                    )
                    {
                        return match.Value;
                    }
                    if (!target.StartsWith("doc:", StringComparison.Ordinal))
                    {
                        throw Invalid(
                            "Use doc:page-id links or absolute HTTPS URLs."
                        );
                    }
                    string[] parts = target[4..].Split('#', 2);
                    if (
                        !pages.Any(page => page.Id == parts[0])
                        || parts.Length == 2
                            && !headings[parts[0]]
                                .Any(heading => heading.Id == parts[1])
                    )
                    {
                        throw Invalid(
                            "Unresolved documentation link: " + target
                        );
                    }
                    return "["
                        + match.Groups[1].Value
                        + "]("
                        + prefix
                        + target[4..]
                        + ")";
                }
            );

    private static string ReferenceMarkdown(ApiReference reference)
    {
        var text = new StringBuilder("# " + reference.Package + "\n\n");
        text.Append(
            "Generated from compiled public metadata. Missing summaries are explicitly reported in catalog.json.\n\n"
        );
        foreach (
            ApiSymbol symbol in reference.Symbols.OrderBy(
                value => value.Id,
                StringComparer.Ordinal
            )
        )
        {
            text.Append("## ")
                .Append(symbol.Name)
                .Append("\n\n```csharp\n")
                .Append(symbol.Signature)
                .Append("\n```\n\n")
                .Append(
                    symbol.Summary.Length == 0
                        ? "Summary not yet documented."
                        : symbol.Summary
                )
                .Append("\n\n");
        }
        return text.ToString();
    }

    private static string SearchText(string markdown) =>
        MyRegex4().Replace(markdown, "");

    private static string Serialize<T>(T value) =>
        JsonSerializer.Serialize(value, Json) + "\n";

    private static string Normalize(string value) =>
        value.Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd() + "\n";

    // URL slugs deliberately use lowercase; identity comparisons remain ordinal.
    private static string LowercaseSlug(string value) =>
        string.Create(
            value.Length,
            value,
            static (buffer, input) =>
            {
                for (int index = 0; index < input.Length; index++)
                {
                    buffer[index] = char.ToLowerInvariant(input[index]);
                }
            }
        );

    private static InvalidDataException Invalid(string message) => new(message);

    [GeneratedRegex(
        @"^[a-z0-9]+(?:[.-][a-z0-9]+)*$",
        RegexOptions.CultureInvariant
    )]
    private static partial Regex Identifier();

    [GeneratedRegex(@"^(#{1,6}) (.+)$", RegexOptions.CultureInvariant)]
    private static partial Regex Heading();

    [GeneratedRegex(
        @"\[([^\]\n]+)\]\(([^)\s]+)\)",
        RegexOptions.CultureInvariant
    )]
    private static partial Regex Link();

    [GeneratedRegex(
        @"\{\{example:([a-z0-9.-]+)\}\}",
        RegexOptions.CultureInvariant
    )]
    private static partial Regex ExampleToken();

    [GeneratedRegex(
        @"^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$",
        RegexOptions.CultureInvariant
    )]
    private static partial Regex MyRegex();

    [GeneratedRegex(@"^[a-z]{2}(?:-[A-Z]{2})?$", RegexOptions.CultureInvariant)]
    private static partial Regex MyRegex1();

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9.]+$", RegexOptions.CultureInvariant)]
    private static partial Regex MyRegex2();

    [GeneratedRegex(@"[^\p{L}\p{N} -]", RegexOptions.CultureInvariant)]
    private static partial Regex MyRegex3();

    [GeneratedRegex(@"[`#*_\[\]]", RegexOptions.CultureInvariant)]
    private static partial Regex MyRegex4();
}
