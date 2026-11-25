using System.Collections.Immutable;
using System.Text.Json;
using Fabricators.Application.Mailing;
using Fabricators.Templating.Scriban;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

public sealed class TemplateBatchTests
{
    [Fact]
    public async Task DefaultRendererHandlesLargeDigestsWithoutTheOldModelOrLoopCeiling()
    {
        using var renderer = new ScribanTemplateRenderer();
        string[] lines =
        [
            .. Enumerable
                .Range(0, 1500)
                .Select(index => $"{index}:" + new string('a', 100)),
        ];
        string result = await renderer.RenderAsync(
            "{{ for line in lines }}{{ line }};{{ end }}",
            Model(lines),
            TemplateOutputKind.Text
        );
        Assert.Equal(string.Concat(lines.Select(line => line + ";")), result);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CompositionSplitsActualModelOrEscapedOutputLimitsWithoutLosingOrRepeatingItems(
        bool modelBound
    )
    {
        using var renderer = new ScribanTemplateRenderer(
            Options.Create(new TemplateCacheOptions()),
            Options.Create(
                new TemplateRenderOptions
                {
                    MaximumModelCharacters = modelBound ? 65_536 : 1_048_576,
                    MaximumOutputCharacters = modelBound ? 1_048_576 : 20_000,
                }
            )
        );
        var composer = new TemplateBatchComposer(renderer);
        string[] lines =
        [
            .. Enumerable
                .Range(0, 650)
                .Select(index => $"{index}:" + new string('&', 110)),
        ];
        ImmutableArray<RenderedTemplatePart> parts =
            await composer.ComposeAsync(
                "{{ for line in lines }}{{ line }};{{ end }}",
                lines,
                Model,
                TemplateOutputKind.Html,
                maximumItemsPerPart: 1000
            );
        Assert.True(parts.Length > 1);
        Assert.Equal(lines.Length, parts.Sum(part => part.ItemCount));
        int offset = 0;
        foreach (RenderedTemplatePart part in parts)
        {
            Assert.Equal(offset, part.ItemOffset);
            Assert.Equal(parts.Length, part.Total);
            offset += part.ItemCount;
        }
        string expected = string.Concat(
            lines.Select(line => System.Net.WebUtility.HtmlEncode(line) + ";")
        );
        Assert.Equal(
            expected,
            string.Concat(parts.Select(part => part.Content))
        );
        Assert.Equal(
            Enumerable.Range(1, parts.Length),
            parts.Select(part => part.Number)
        );
        Assert.Equal("[rendered template part]", parts[0].ToString());
    }

    [Fact]
    public async Task OversizedSingleItemSyntaxAndCancellationFailComposition()
    {
        using var renderer = new ScribanTemplateRenderer(
            Options.Create(new TemplateCacheOptions()),
            Options.Create(
                new TemplateRenderOptions { MaximumModelCharacters = 80 }
            )
        );
        var composer = new TemplateBatchComposer(renderer);
        TemplateLimitException failure =
            await Assert.ThrowsAsync<TemplateLimitException>(() =>
                composer.ComposeAsync(
                    "{{ lines }}",
                    ["small", new string('x', 100)],
                    Model,
                    TemplateOutputKind.Text
                )
            );
        Assert.Equal(TemplateLimit.Model, failure.Limit);
        string[] small = ["small"];
        await Assert.ThrowsAsync<ArgumentException>(() =>
            composer.ComposeAsync(
                "{{ if }}",
                small,
                Model,
                TemplateOutputKind.Text
            )
        );
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            composer.ComposeAsync(
                "{{ lines }}",
                small,
                Model,
                TemplateOutputKind.Text,
                cancellationToken: cancellation.Token
            )
        );
    }

    private static JsonElement Model(IReadOnlyList<string> lines) =>
        JsonSerializer.SerializeToElement(new { lines });
}
