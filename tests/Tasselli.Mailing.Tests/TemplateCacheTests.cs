using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Templating.Scriban;
using ZiggyCreatures.Caching.Fusion;

namespace Tasselli.Integrations.Tests;

public sealed class TemplateCacheTests
{
    [Fact]
    public async Task ExplicitEscapingPreservesExistingTemplateOwnershipAndCacheIsolation()
    {
        using var renderer = new ScribanTemplateRenderer();
        const string value = "<script>\"a&b\"</script> &amp;";
        JsonElement data = JsonSerializer.SerializeToElement(new { value });
        const string source = "{{ value | html.escape }}";
        Assert.Equal(
            System.Text.Encodings.Web.HtmlEncoder.Default.Encode(value),
            await renderer.RenderAsync(
                source,
                data,
                TemplateOutputKind.HtmlExplicitEscaping
            )
        );
        Assert.Equal(
            System.Net.WebUtility.HtmlEncode(value),
            await renderer.RenderAsync(
                "{{ value }}",
                data,
                TemplateOutputKind.Html
            )
        );
        Assert.Equal(
            value,
            await renderer.RenderAsync(
                "{{ value }}",
                data,
                TemplateOutputKind.Text
            )
        );
        Assert.Equal(2, renderer.CacheStatistics.ParseCount);
        JsonElement other = JsonSerializer.SerializeToElement(
            new { value = "a&b" }
        );
        Assert.Equal(
            "a&amp;b",
            await renderer.RenderAsync(
                source,
                other,
                TemplateOutputKind.HtmlExplicitEscaping
            )
        );
        Assert.Equal(2, renderer.CacheStatistics.ParseCount);
        Assert.Equal(
            value,
            await renderer.RenderAsync(
                "{{ value }}",
                data,
                TemplateOutputKind.HtmlExplicitEscaping
            )
        );
    }

    // The model limit counts characters, not bytes, as the raw text has them.
    [Theory]
    [InlineData("a")]
    [InlineData("\u00e8")]
    [InlineData("\u20ac")]
    [InlineData("\ud83d\ude80")]
    public async Task TheModelLimitCountsCharacters(string item)
    {
        string json =
            "{\"value\":\""
            + string.Concat(Enumerable.Repeat(item, 5_000))
            + "\"}";
        using var document = JsonDocument.Parse(json);
        Assert.Equal(json.Length, document.RootElement.GetRawText().Length);
        using ScribanTemplateRenderer exact = Limited(json.Length);
        Assert.Equal(
            "ok",
            await exact.RenderAsync(
                "ok",
                document.RootElement,
                TemplateOutputKind.Text
            )
        );
        using ScribanTemplateRenderer below = Limited(json.Length - 1);
        TemplateLimitException error =
            await Assert.ThrowsAsync<TemplateLimitException>(() =>
                below.RenderAsync(
                    "ok",
                    document.RootElement,
                    TemplateOutputKind.Text
                )
            );
        Assert.Equal(TemplateLimit.Model, error.Limit);

        static ScribanTemplateRenderer Limited(int characters) =>
            new(
                Options.Create(new TemplateCacheOptions()),
                Options.Create(
                    new TemplateRenderOptions
                    {
                        MaximumModelCharacters = characters,
                    }
                )
            );
    }

    [Fact]
    public async Task CancellingMidRenderThrowsOperationCanceled()
    {
        using var renderer = new ScribanTemplateRenderer(
            Options.Create(new TemplateCacheOptions()),
            Options.Create(
                new TemplateRenderOptions
                {
                    MaximumLoopIterations = int.MaxValue,
                }
            )
        );
        using var cancellation = new CancellationTokenSource(
            TimeSpan.FromMilliseconds(100)
        );
        OperationCanceledException error =
            await Assert.ThrowsAsync<OperationCanceledException>(() =>
                renderer.RenderAsync(
                    "{{ for i in 1..1000000 }}{{ for j in 1..1000000 }}{{ end }}{{ end }}",
                    JsonDocument.Parse("{}").RootElement,
                    TemplateOutputKind.Text,
                    cancellation.Token
                )
            );
        Assert.Equal(cancellation.Token, error.CancellationToken);
    }

    [Fact]
    public async Task ExpiredSyntaxIsParsedAgain()
    {
        using var renderer = new ScribanTemplateRenderer(
            Options.Create(
                new TemplateCacheOptions { Duration = TimeSpan.FromSeconds(1) }
            )
        );
        JsonElement data = JsonSerializer.SerializeToElement(new { });
        await renderer.RenderAsync("expires", data, TemplateOutputKind.Text);
        await Task.Delay(TimeSpan.FromMilliseconds(1200));
        await renderer.RenderAsync("expires", data, TemplateOutputKind.Text);
        Assert.Equal(2, renderer.CacheStatistics.ParseCount);
    }

    [Fact]
    public async Task ExactSourceKeysAndWarmCacheCancellationArePreserved()
    {
        using var renderer = new ScribanTemplateRenderer();
        JsonElement data = JsonSerializer.SerializeToElement(new { });
        Assert.Equal(
            "\uD800",
            await renderer.RenderAsync("\uD800", data, TemplateOutputKind.Text)
        );
        Assert.Equal(
            "\uD801",
            await renderer.RenderAsync("\uD801", data, TemplateOutputKind.Text)
        );
        Assert.Equal(2, renderer.CacheStatistics.ParseCount);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            renderer.RenderAsync(
                "\uD800",
                data,
                TemplateOutputKind.Text,
                cancelled.Token
            )
        );
        Assert.Equal(2, renderer.CacheStatistics.ParseCount);
    }

    [Fact]
    public async Task ConcurrentRenderingReusesParsingWithoutSharingDataOrContext()
    {
        using var renderer = new ScribanTemplateRenderer();
        Task[] requests =
        [
            .. Enumerable
                .Range(0, 100)
                .Select(index =>
                    Task.Run(async () =>
                    {
                        string name = "person-" + index;
                        string result = await renderer.RenderAsync(
                            "{{ local = name; local }}",
                            JsonSerializer.SerializeToElement(new { name }),
                            TemplateOutputKind.Text
                        );
                        Assert.Equal(name, result);
                    })
                ),
        ];
        await Task.WhenAll(requests);
        Assert.Equal(1, renderer.CacheStatistics.ParseCount);
        Assert.Equal(1, renderer.CacheStatistics.CachedEntries);
        string changed = await renderer.RenderAsync(
            "{{ name }}!",
            JsonSerializer.SerializeToElement(new { name = "changed" }),
            TemplateOutputKind.Text
        );
        Assert.Equal("changed!", changed);
        Assert.Equal(2, renderer.CacheStatistics.ParseCount);
    }

    [Fact]
    public async Task CacheCanBeDisabledAndItsCapacityIsBounded()
    {
        JsonElement data = JsonSerializer.SerializeToElement(new { });
        using var disabled = new ScribanTemplateRenderer(
            Options.Create(new TemplateCacheOptions { Enabled = false })
        );
        await disabled.RenderAsync("same", data, TemplateOutputKind.Text);
        await disabled.RenderAsync("same", data, TemplateOutputKind.Text);
        Assert.Equal(2, disabled.CacheStatistics.ParseCount);
        Assert.Equal(0, disabled.CacheStatistics.CachedEntries);
        using var bounded = new ScribanTemplateRenderer(
            Options.Create(new TemplateCacheOptions { MaximumEntries = 2 })
        );
        for (int index = 0; index < 50; index++)
        {
            await bounded.RenderAsync(
                "template-" + index,
                data,
                TemplateOutputKind.Text
            );
        }
        Assert.InRange(bounded.CacheStatistics.CachedEntries, 0, 2);
    }

    [Fact]
    public async Task ParseFailuresAreNotCachedAndRenderingModeIsNotShared()
    {
        using var renderer = new ScribanTemplateRenderer();
        JsonElement data = JsonSerializer.SerializeToElement(
            new { name = "<private>" }
        );
        for (int index = 0; index < 2; index++)
        {
            await Assert.ThrowsAsync<ArgumentException>(() =>
                renderer.RenderAsync("{{ if }}", data, TemplateOutputKind.Text)
            );
        }
        Assert.Equal(0, renderer.CacheStatistics.CachedEntries);
        Assert.Equal(2, renderer.CacheStatistics.ParseCount);
        Assert.Equal(
            "&lt;private&gt;",
            await renderer.RenderAsync(
                "{{ name }}",
                data,
                TemplateOutputKind.Html
            )
        );
        Assert.Equal(
            "<private>",
            await renderer.RenderAsync(
                "{{ name }}",
                data,
                TemplateOutputKind.Text
            )
        );
        Assert.Equal(3, renderer.CacheStatistics.ParseCount);
    }

    [Fact]
    public async Task HostCacheConfigurationCannotSendCompiledTemplatesToDistributedStorage()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IFusionCache>(_ =>
            throw new InvalidOperationException("Host cache unavailable.")
        );
        services.AddTasselliTemplates();
        using ServiceProvider provider = services.BuildServiceProvider();
        ITemplateRenderer renderer =
            provider.GetRequiredService<ITemplateRenderer>();
        Assert.Equal(
            "real render",
            await renderer.RenderAsync(
                "real render",
                JsonSerializer.SerializeToElement(new { }),
                TemplateOutputKind.Text
            )
        );
    }

    [Theory]
    [InlineData(0, 30)]
    [InlineData(4097, 30)]
    [InlineData(2, 0)]
    [InlineData(2, 86401)]
    public void InvalidCacheBoundsFailBeforeRendering(int entries, int seconds)
    {
        Assert.Throws<OptionsValidationException>(() =>
            new ScribanTemplateRenderer(
                Options.Create(
                    new TemplateCacheOptions
                    {
                        MaximumEntries = entries,
                        Duration = TimeSpan.FromSeconds(seconds),
                    }
                )
            )
        );
    }
}
