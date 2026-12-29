using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tasselli.Documentation;

namespace Tasselli.Integrations.Tests;

[Trait("Platform", "true")]
public sealed class DocumentationTests
{
    [Fact]
    public void BundleIsDeterministicVersionedSearchableAndContainsVerifiedSource()
    {
        using var content = new ContentFixture();
        DocumentationManifest manifest = content.Manifest;
        DocumentationBundle first = DocumentationCompiler.Compile(
            content.Root,
            manifest,
            []
        );
        DocumentationBundle second = DocumentationCompiler.Compile(
            content.Root,
            manifest,
            []
        );
        Assert.Equal(first.Assets, second.Assets);
        DocumentationEntry entry = Assert.Single(first.Entries);
        Assert.Equal("/test-product/1.2.3/en/start", entry.Route);
        Assert.Contains(
            "/test-product/1.2.3/en/start#next",
            first.Assets[entry.Content]
        );
        Assert.Contains("Console.WriteLine", first.Assets[entry.Content]);
        Assert.Contains("Console.WriteLine", Assert.Single(first.Search).Text);
        Assert.Equal(
            Convert.ToHexStringLower(
                SHA256.HashData(
                    Encoding.UTF8.GetBytes(first.Assets[entry.Content])
                )
            ),
            entry.Sha256
        );
        Assert.Contains(
            "\"schemaVersion\"",
            first.Assets["manifest.schema.json"]
        );
        Assert.Contains("\"headings\"", first.Assets["catalog.schema.json"]);
        Assert.Contains("\"assemblySha256\"", first.Assets["api.schema.json"]);
        Assert.Contains("Source.cs.txt", first.Assets["examples.json"]);
        Assert.Contains("1.2.3 (stable)", first.Assets["llms.txt"]);
    }

    [Fact]
    public void ALinkWhoseTextWrapsIsResolved()
    {
        using var content = new ContentFixture();
        File.WriteAllText(
            Path.Combine(content.Root, "start.md"),
            "# Start\n\n[Back to\nthe start](doc:start)\n"
        );
        DocumentationBundle bundle = DocumentationCompiler.Compile(
            content.Root,
            content.Manifest,
            []
        );
        Assert.DoesNotContain("](doc:", string.Concat(bundle.Assets.Values));
    }

    [Fact]
    public void ABracketOfAnotherParagraphIsNotALink()
    {
        using var content = new ContentFixture();
        File.WriteAllText(
            Path.Combine(content.Root, "start.md"),
            "# Start\n\nAn open [ bracket\n\nand text](doc:missing)\n"
        );
        DocumentationBundle bundle = DocumentationCompiler.Compile(
            content.Root,
            content.Manifest,
            []
        );
        Assert.Contains("](doc:missing)", string.Concat(bundle.Assets.Values));
    }

    [Theory]
    [InlineData("[broken](doc:missing)")]
    [InlineData("[broken](doc:start#missing)")]
    [InlineData("[broken\nover two lines](doc:missing)")]
    [InlineData("[broken](javascript:alert)")]
    [InlineData("[broken](../private.txt)")]
    [InlineData("[broken](https://user:password@example.test)")]
    public void InvalidLinksRejectTheWholeBundle(string link)
    {
        using var content = new ContentFixture();
        File.WriteAllText(
            Path.Combine(content.Root, "start.md"),
            "# Start\n\n" + link
        );
        Assert.Throws<InvalidDataException>(() =>
            DocumentationCompiler.Compile(content.Root, content.Manifest, [])
        );
    }

    [Theory]
    [InlineData("../outside.md")]
    [InlineData("/outside.md")]
    [InlineData("a/../outside.md")]
    [InlineData("a\\outside.md")]
    [InlineData("C:/outside.md")]
    public void SourcePathsCannotEscapeTheContentRoot(string source)
    {
        using var content = new ContentFixture();
        Assert.Throws<InvalidDataException>(() =>
            DocumentationCompiler.ReadSource(content.Root, source)
        );
    }

    [Fact]
    public void SymlinkSourceCannotReadAnUnreviewedFile()
    {
        using var content = new ContentFixture();
        string path = Path.Combine(content.Root, "linked.md");
        // Windows requires developer mode for symbolic links; junction/reparse
        // rejection remains enforced by the same production path on that OS.
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        File.CreateSymbolicLink(path, Path.Combine(content.Root, "start.md"));
        Assert.Throws<InvalidDataException>(() =>
            DocumentationCompiler.ReadSource(content.Root, "linked.md")
        );
    }

    [Fact]
    public void UnknownManifestFieldsAndOversizedInputsFailClosed()
    {
        using var content = new ContentFixture();
        File.WriteAllText(
            Path.Combine(content.Root, "manifest.json"),
            "{\"unexpected\":true}"
        );
        Assert.Throws<JsonException>(() =>
            DocumentationCompiler.ReadManifest(content.Root, "manifest.json")
        );
        File.WriteAllText(
            Path.Combine(content.Root, "large.md"),
            new string('a', 1_048_577)
        );
        Assert.Throws<InvalidDataException>(() =>
            DocumentationCompiler.ReadSource(content.Root, "large.md")
        );
    }

    [Fact]
    public void DuplicatePagesMissingExamplesAndWrongPackageReferencesReject()
    {
        using var content = new ContentFixture();
        DocumentationManifest manifest = content.Manifest;
        Assert.Throws<ArgumentException>(() =>
            DocumentationCompiler.Compile(
                content.Root,
                manifest with
                {
                    Pages = [manifest.Pages[0], manifest.Pages[0]],
                },
                []
            )
        );
        Assert.Throws<InvalidDataException>(() =>
            DocumentationCompiler.Compile(
                content.Root,
                manifest with
                {
                    Examples = [],
                },
                []
            )
        );
        Assert.Throws<InvalidDataException>(() =>
            DocumentationCompiler.Compile(
                content.Root,
                manifest,
                [new ApiReference("Unapproved.Package", [])]
            )
        );
    }

    [Fact]
    public void DuplicateHeadingAnchorsAndMissingApiSummariesAreExplicit()
    {
        using var content = new ContentFixture();
        File.WriteAllText(
            Path.Combine(content.Root, "start.md"),
            "# Start\n\n## Next\n\n## Next\n"
        );
        DocumentationManifest manifest = content.Manifest with
        {
            Packages = [new("Example.Library", "Example.Library.csproj")],
        };
        DocumentationBundle bundle = DocumentationCompiler.Compile(
            content.Root,
            manifest,
            [
                new(
                    "Example.Library",
                    [
                        new(
                            "T:Example.Type",
                            "NamedType",
                            "Type",
                            "Type",
                            "",
                            [],
                            ""
                        ),
                    ]
                ),
            ]
        );
        Assert.Equal(
            ["start", "next", "next-1"],
            bundle.Entries[0].Headings.Select(value => value.Id)
        );
        using var catalog = JsonDocument.Parse(bundle.Assets["catalog.json"]);
        Assert.Equal(
            1,
            catalog.RootElement.GetProperty("missingApiSummaries").GetInt32()
        );
        Assert.Contains(bundle.Entries, value =>
            value.Id == "api.example.library"
        );
    }

    private sealed class ContentFixture : IDisposable
    {
        public string Root { get; } =
            Path.Combine(
                Path.GetTempPath(),
                "tasselli-docs-" + Guid.NewGuid().ToString("N")
            );
        public DocumentationManifest Manifest { get; } =
            new(
                1,
                "test-product",
                "Product",
                "1.2.3",
                "stable",
                "en",
                [
                    new(
                        "start",
                        "Start",
                        "Start here",
                        "Start",
                        "tutorial",
                        "released",
                        "start.md",
                        ["install"]
                    ),
                ],
                [],
                [
                    new(
                        "source",
                        "Example",
                        "csharp",
                        "Source.cs.txt",
                        "illustrative"
                    ),
                ]
            );

        public ContentFixture()
        {
            Directory.CreateDirectory(Root);
            File.WriteAllText(
                Path.Combine(Root, "start.md"),
                "# Start\r\n\r\n[Next](doc:start#next)\r\n\r\n{{example:source}}\r\n\r\n## Next\r\n"
            );
            File.WriteAllText(
                Path.Combine(Root, "Source.cs.txt"),
                "Console.WriteLine(\"ok\");\n"
            );
        }

        public void Dispose() => Directory.Delete(Root, recursive: true);
    }
}
