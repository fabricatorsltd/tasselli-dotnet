using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Services;
using Tasselli.Caching.FusionCache;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Templating.Scriban;

namespace Tasselli.Integrations.Tests;

public sealed class MailTemplateVariantTests
{
    private static readonly JsonElement Data =
        JsonSerializer.SerializeToElement(new { Name = "Ada" });
    private static readonly MailTemplateVariant Blue = new("1:blue");

    [Theory]
    [InlineData("")]
    [InlineData("tab\there")]
    [InlineData("caf\u00e9")]
    [InlineData("del\u007f")]
    public void AValueOutsidePrintableAsciiIsRefused(string value)
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new MailTemplateVariant(value)
        );

        if (value.Length > 0)
        {
            Assert.DoesNotContain(
                value,
                error.Message,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public void AValueIsBoundedAndNeverPrinted()
    {
        Assert.Equal(128, new MailTemplateVariant(new('~', 128)).Value.Length);
        Assert.Throws<ArgumentException>(() =>
            new MailTemplateVariant(new('a', 129))
        );
        Assert.Equal("[mail template variant]", Blue.ToString());
        Assert.Equal(Blue, new MailTemplateVariant("1:blue"));
    }

    [Theory]
    [InlineData("it", "variant it", "common it", "variant it")]
    [InlineData("it", null, "common it", "common it")]
    [InlineData("it-CH", "variant en", "common it", "common it")]
    [InlineData("it", "variant en", null, "variant en")]
    [InlineData("it", null, null, "common en")]
    public async Task TheReadersLocaleComesBeforeTheVariant(
        string locale,
        string? variant,
        string? commonItalian,
        string expected
    )
    {
        await using Harness h = new();
        h.Store.Add("welcome", "en", "common en");
        if (commonItalian is not null)
        {
            h.Store.Add("welcome", "it", commonItalian);
        }
        if (variant is not null)
        {
            h.Port.Add(Blue, "welcome", variant[^2..], variant);
        }

        LocalizedMail mail = await h.RenderAsync("welcome", locale);

        Assert.Equal(expected, mail.Subject);
        Assert.Equal(
            expected,
            (
                await h.Templates.ResolveAsync(
                    "qa",
                    "welcome",
                    locale,
                    Blue,
                    default
                )
            )!
                .Content
                .SubjectSource
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ALayoutAndItsTextMayComeFromDifferentSides(
        bool variantLayout
    )
    {
        await using Harness h = new();
        h.Store.Add("welcome", "en", "common", layout: "frame");
        h.Store.AddLayout("frame", "en", "common frame");
        if (variantLayout)
        {
            h.Port.AddLayout(Blue, "frame", "en", "variant frame");
        }
        else
        {
            h.Port.Add(Blue, "welcome", "en", "variant", layout: "frame");
        }

        LocalizedMail mail = await h.RenderAsync("welcome", "en");
        MailTemplate template = (
            await h.Templates.ResolveAsync("qa", "welcome", "en", Blue, default)
        )!;
        LocalizedMail rendered = await h.Templates.RenderAsync(
            template,
            Data,
            Blue,
            default
        );
        LocalizedMail wrapped = await h.Templates.ApplyLayoutAsync(
            new("en", null, "variant", "body", "<p>body</p>"),
            "qa",
            "frame",
            Data,
            Blue,
            default
        );

        string expected = variantLayout
            ? "variant frame common"
            : "common frame variant";
        Assert.Equal(expected, mail.Subject);
        Assert.Equal(expected, rendered.Subject);
        Assert.Equal(
            variantLayout ? "variant frame variant" : "common frame variant",
            wrapped.Subject
        );
    }

    [Fact]
    public async Task WithoutAVariantThePortIsNeverCalled()
    {
        await using Harness h = new();
        h.Store.Add("welcome", "en", "common", layout: "frame");
        h.Store.AddLayout("frame", "en", "common frame");
        h.Port.Add(Blue, "welcome", "en", "variant");

        LocalizedMail mail = await h.Templates.RenderAsync(
            "qa",
            "welcome",
            "en",
            Data
        );
        MailTemplate template = (
            await h.Templates.ResolveAsync("qa", "welcome", "en")
        )!;
        await h.Templates.RenderAsync(template, Data);
        await h.Templates.ApplyLayoutAsync(mail, "qa", "frame", Data);

        Assert.Equal("common frame common", mail.Subject);
        Assert.Equal(0, h.Port.Calls);
    }

    [Fact]
    public async Task AVariantWithoutAPortFailsEveryOverload()
    {
        var store = new Texts();
        store.Add("welcome", "en", "common");
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(
            store,
            renderer,
            new(["en"], "en")
        );
        MailTemplate template = (
            await templates.ResolveAsync("qa", "welcome", "en")
        )!;
        LocalizedMail mail = await templates.RenderAsync(template, Data);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            templates.ResolveAsync("qa", "welcome", "en", Blue, default)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            templates.RenderAsync("qa", "welcome", "en", Data, Blue, default)
        );
        // Also without a layout, where nothing would ask the port.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            templates.RenderAsync(template, Data, Blue, default)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            templates.ApplyLayoutAsync(
                mail,
                "qa",
                "welcome",
                Data,
                Blue,
                default
            )
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ValuesKeepTheirOwnTextsThoughRevisionsMatch(bool cached)
    {
        await using Harness h = new(cached);
        var other = new MailTemplateVariant("2:blue");
        h.Port.Add(Blue, "welcome", "en", "first database");
        h.Port.Add(other, "welcome", "en", "second database");

        for (int pass = 0; pass < 2; pass++)
        {
            Assert.Equal(
                "first database",
                (await h.RenderAsync("welcome", "en")).Subject
            );
            Assert.Equal(
                "second database",
                (await h.RenderAsync("welcome", "en", other)).Subject
            );
        }
        Assert.Equal(cached ? 2 : 4, h.Port.Calls);
    }

    [Fact]
    public async Task ANewVersionInTheValueShowsAnEditAtOnce()
    {
        await using Harness h = new();
        h.Port.Add(Blue, "welcome", "en", "before");
        await h.RenderAsync("welcome", "en");
        var next = new MailTemplateVariant("1:blue:2");
        h.Port.Add(Blue, "welcome", "en", "after");
        h.Port.Add(next, "welcome", "en", "after");

        Assert.Equal("before", (await h.RenderAsync("welcome", "en")).Subject);
        Assert.Equal(
            "after",
            (await h.RenderAsync("welcome", "en", next)).Subject
        );
    }

    [Fact]
    public async Task AnEmptyAnswerIsCachedForItsKeyAndLocales()
    {
        await using Harness h = new();
        h.Store.Add("welcome", "en", "common");
        h.Store.Add("welcome", "it", "comune");

        await h.RenderAsync("welcome", "en");
        await h.RenderAsync("welcome", "en");
        Assert.Equal(1, h.Port.Calls);

        await h.RenderAsync("welcome", "it");
        Assert.Equal(2, h.Port.Calls);
    }

    [Theory]
    [InlineData("null")]
    [InlineData("app")]
    [InlineData("key")]
    [InlineData("locale")]
    [InlineData("content")]
    [InlineData("revision")]
    [InlineData("long revision")]
    [InlineData("duplicate")]
    public async Task AnInvalidAnswerFailsTheRenderAndIsNotCached(string fault)
    {
        await using Harness h = new();
        h.Store.Add("welcome", "en", "common");
        MailTemplate good = Texts.Row("welcome", "en", "variant");
        h.Port.Answer = fault switch
        {
            "null" => null!,
            "app" => [good with { AppId = "other" }],
            "key" => [good with { Key = "other" }],
            "locale" => [good with { Locale = "it" }],
            "content" => [good with { Content = new("", "Text") }],
            "revision" => [good with { Revision = "" }],
            "long revision" => [good with { Revision = new('a', 65) }],
            _ => [good, good],
        };

        for (int call = 1; call <= 2; call++)
        {
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    h.RenderAsync("welcome", "en")
                );
            Assert.DoesNotContain(
                Blue.Value,
                error.ToString(),
                StringComparison.Ordinal
            );
            Assert.Equal(call, h.Port.Calls);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task APortRegisteredByHandIsCheckedToo(bool wrongKey)
    {
        var store = new Texts();
        var port = new Port
        {
            Answer =
            [
                Texts.Row(wrongKey ? "other" : "welcome", "en", "x") with
                {
                    Revision = wrongKey ? "1" : "",
                },
            ],
        };
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(
            store,
            renderer,
            new(["en"], "en"),
            port
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            templates.ResolveAsync("qa", "welcome", "en", Blue, default)
        );
    }

    [Fact]
    public async Task AnErrorOfThePortSurfacesAndIsNotCached()
    {
        await using Harness h = new();
        h.Store.Add("welcome", "en", "common");
        h.Port.Error = new TimeoutException("port");

        for (int call = 1; call <= 2; call++)
        {
            Assert.Same(
                h.Port.Error,
                await Assert.ThrowsAsync<TimeoutException>(() =>
                    h.RenderAsync("welcome", "en")
                )
            );
            Assert.Equal(call, h.Port.Calls);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACacheThatFailsCostsACallNotTheMail(bool onRead)
    {
        var cache = new FaultyCache { FailRead = onRead, FailWrite = !onRead };
        await using Harness h = new(cache: cache);
        h.Port.Add(Blue, "welcome", "en", "variant");

        Assert.Equal("variant", (await h.RenderAsync("welcome", "en")).Subject);
        Assert.Equal("variant", (await h.RenderAsync("welcome", "en")).Subject);
        Assert.Equal(2, h.Port.Calls);
        // After a failed read the cache is not asked again.
        Assert.Equal(onRead ? 0 : 2, cache.Writes);

        h.Port.Error = new IOException("port");
        await Assert.ThrowsAsync<IOException>(() =>
            h.RenderAsync("welcome", "en")
        );
    }

    [Fact]
    public async Task ACacheThatNeverAnswersDoesNotHoldTheMail()
    {
        var cache = new FaultyCache { Hang = true };
        await using Harness h = new(cache: cache);
        h.Port.Add(Blue, "welcome", "en", "variant");

        LocalizedMail mail = await h.RenderAsync("welcome", "en")
            .WaitAsync(TimeSpan.FromSeconds(20));

        Assert.Equal("variant", mail.Subject);
        Assert.Equal(0, cache.Writes);
    }

    [Fact]
    public async Task AnInvalidCachedEntryIsReadAgain()
    {
        var cache = new FaultyCache
        {
            Entry = [Texts.Row("other", "en", "forged")],
        };
        await using Harness h = new(cache: cache);
        h.Port.Add(Blue, "welcome", "en", "variant");

        Assert.Equal("variant", (await h.RenderAsync("welcome", "en")).Subject);
        Assert.Equal(1, h.Port.Calls);
    }

    [Fact]
    public async Task TheCacheKeyIsAHashAndTheEntryLastsAsConfigured()
    {
        var cache = new FaultyCache();
        await using Harness h = new(cache: cache, configure: options =>
            options.CacheDuration = TimeSpan.FromMinutes(5)
        );
        h.Port.Add(Blue, "welcome", "en", "variant");

        await h.RenderAsync("welcome", "en");

        Assert.Equal(TimeSpan.FromMinutes(5), cache.Duration);
        Assert.Matches(
            "^tasselli:mail-template-variant:[0-9a-f]{64}$",
            cache.Key
        );
    }

    [Fact]
    public async Task WithTheCacheOffItIsNeverAsked()
    {
        var cache = new FaultyCache();
        await using Harness h = new(cache: cache, configure: options =>
            options.Cache = false
        );
        h.Port.Add(Blue, "welcome", "en", "variant");

        await h.RenderAsync("welcome", "en");
        await h.RenderAsync("welcome", "en");

        Assert.Equal(2, h.Port.Calls);
        Assert.Equal((0, 0), (cache.Reads, cache.Writes));
    }

    [Fact]
    public async Task ACallerThatGivesUpDuringTheCacheReadNeverReachesThePort()
    {
        using var caller = new CancellationTokenSource();
        var cache = new FaultyCache { Hang = true, OnRead = caller.Cancel };
        await using Harness h = new(cache: cache);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            h.Templates.ResolveAsync("qa", "welcome", "en", Blue, caller.Token)
        );
        Assert.Equal(0, h.Port.Calls);
    }

    [Fact]
    public async Task ACallerThatGivesUpDuringThePortLeavesNothingCached()
    {
        using var caller = new CancellationTokenSource();
        var cache = new FaultyCache();
        await using Harness h = new(cache: cache);
        h.Port.OnRead = caller.Cancel;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            h.Templates.ResolveAsync("qa", "welcome", "en", Blue, caller.Token)
        );
        Assert.Equal(0, cache.Writes);
    }

    [Fact]
    public void RegistrationKeepsOnePortAndChecksTheDuration()
    {
        IServiceCollection services =
            new ServiceCollection().AddTasselliMailTemplateVariants<Port>(
                options => options.CacheDuration = TimeSpan.Zero
            );

        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliMailTemplateVariants<Port>()
        );
        using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() =>
            provider
                .GetRequiredService<IOptions<MailTemplateVariantOptions>>()
                .Value
        );
        Assert.Equal(
            TimeSpan.FromHours(1),
            new MailTemplateVariantOptions().CacheDuration
        );
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task TheOutboxAndItsPreviewUseTheVariantOfTheResolver(
        bool resolved,
        bool layoutImages
    )
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        var port = new Port();
        port.Add(Blue, "welcome", "en", "Blue {{ Name }}");
        var resolver = new Resolver();
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            previews: options =>
            {
                options.Enabled = true;
                options.MaskPersonalData = false;
            },
            extra: services =>
            {
                services.AddSingleton(port);
                services.AddTasselliMailTemplateVariants<Port>();
                if (resolved)
                {
                    services.AddSingleton<IMailOutboxVariantResolver>(resolver);
                }
                if (layoutImages)
                {
                    services.AddSingleton<IMailLayoutImages>(new NoImages());
                }
            }
        );

        MailEnqueueResult queued = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item(model: new { Name = "Ada" }) with
                {
                    Context = Blue.Value,
                }
            );
        await provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();

        string subject = Assert.Single(transport.Sent).Subject;
        LocalizedMail? preview = await provider
            .GetRequiredService<IMailPreviewReader>()
            .ReadAsync(queued.ItemId);
        Assert.Equal(subject, preview!.Subject);
        Assert.Equal(resolved, subject == "Blue Ada");
        Assert.Equal(
            resolved ? [Blue.Value, Blue.Value] : [],
            resolver.Contexts
        );
        Assert.Equal(resolved, port.Calls > 0);
    }

    private sealed class Harness : IAsyncDisposable
    {
        private readonly ServiceProvider _provider;
        private readonly AsyncServiceScope _scope;

        public Texts Store { get; } = new();

        public Port Port { get; } = new();

        public LocalizedMailTemplates Templates { get; }

        public Harness(
            bool cached = true,
            ICacheService? cache = null,
            Action<MailTemplateVariantOptions>? configure = null
        )
        {
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<IMailTemplateStore>(Store);
            services.AddSingleton(Port);
            services.AddTasselliMailTemplates(options =>
            {
                options.Locales.Add("en");
                options.Locales.Add("it");
                options.Locales.Add("it-CH");
                options.DefaultLocale = "en";
            });
            if (cache is not null)
            {
                services.AddSingleton(cache);
            }
            else if (cached)
            {
                services.AddTasselliCache();
            }
            services.AddTasselliMailTemplateVariants<Port>(
                configure ?? (static _ => { })
            );
            _provider = services.BuildServiceProvider(validateScopes: true);
            _scope = _provider.CreateAsyncScope();
            Templates =
                _scope.ServiceProvider.GetRequiredService<LocalizedMailTemplates>();
        }

        public Task<LocalizedMail> RenderAsync(
            string key,
            string locale,
            MailTemplateVariant? variant = null
        ) =>
            Templates.RenderAsync(
                "qa",
                key,
                locale,
                Data,
                variant ?? Blue,
                default
            );

        public async ValueTask DisposeAsync()
        {
            await _scope.DisposeAsync();
            await _provider.DisposeAsync();
        }
    }

    private sealed class Texts : IMailTemplateStore
    {
        private readonly List<MailTemplate> _rows = [];

        public static MailTemplate Row(
            string key,
            string locale,
            string subject,
            string? layout = null
        ) =>
            new(
                "qa",
                key,
                locale,
                new(subject, "Text") { LayoutKey = layout },
                "1",
                DateTimeOffset.UnixEpoch
            );

        public static MailTemplate Layout(
            string key,
            string locale,
            string name
        ) =>
            Row(key, locale, name + " {{ subject }}") with
            {
                Content = new(
                    name + " {{ subject }}",
                    "{{ text }}",
                    "{{ body }}"
                )
                {
                    HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
                },
            };

        public void Add(
            string key,
            string locale,
            string subject,
            string? layout = null
        ) => _rows.Add(Row(key, locale, subject, layout));

        public void AddLayout(string key, string locale, string name) =>
            _rows.Add(Layout(key, locale, name));

        public Task<IReadOnlyList<MailTemplate>> ReadAsync(
            string appId,
            string key,
            IReadOnlyList<string> locales,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<IReadOnlyList<MailTemplate>>([
                .. _rows.Where(row =>
                    row.Key == key && locales.Contains(row.Locale)
                ),
            ]);

        public Task<MailTemplate?> SaveAsync(
            string appId,
            string key,
            string locale,
            MailTemplateContent content,
            string? expectedRevision,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> DeleteAsync(
            string appId,
            string key,
            string locale,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class Port : IMailTemplateVariants
    {
        private readonly Dictionary<
            (MailTemplateVariant, string, string),
            MailTemplate
        > _rows = [];

        public int Calls { get; private set; }

        private bool _fixed;
        private IReadOnlyList<MailTemplate>? _answer;

        public IReadOnlyList<MailTemplate> Answer
        {
            set
            {
                _answer = value;
                _fixed = true;
            }
        }

        public Exception? Error { get; set; }

        public Action? OnRead { get; set; }

        public void Add(
            MailTemplateVariant variant,
            string key,
            string locale,
            string subject,
            string? layout = null
        ) =>
            _rows[(variant, key, locale)] = Texts.Row(
                key,
                locale,
                subject,
                layout
            );

        public void AddLayout(
            MailTemplateVariant variant,
            string key,
            string locale,
            string name
        ) => _rows[(variant, key, locale)] = Texts.Layout(key, locale, name);

        public Task<IReadOnlyList<MailTemplate>> ReadAsync(
            string appId,
            string key,
            IReadOnlyList<string> locales,
            MailTemplateVariant variant,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            OnRead?.Invoke();
            cancellationToken.ThrowIfCancellationRequested();
            if (Error is not null)
            {
                throw Error;
            }
            return Task.FromResult<IReadOnlyList<MailTemplate>>(
                _fixed
                    ? _answer!
                    :
                    [
                        .. locales
                            .Select(locale =>
                                _rows.GetValueOrDefault((variant, key, locale))
                            )
                            .OfType<MailTemplate>(),
                    ]
            );
        }
    }

    private sealed class Resolver : IMailOutboxVariantResolver
    {
        public List<string?> Contexts { get; } = [];

        public MailTemplateVariant? Resolve(MailOutboxEntry entry)
        {
            Contexts.Add(entry.Context);
            return new(entry.Context!);
        }
    }

    private sealed class NoImages : IMailLayoutImages
    {
        public ImmutableArray<MailInlineImage> For(
            string appId,
            string layoutKey
        ) => [];
    }

    private sealed class FaultyCache : ICacheService
    {
        public bool FailRead { get; init; }

        public bool FailWrite { get; init; }

        public bool Hang { get; init; }

        public Action? OnRead { get; init; }

        public MailTemplate[]? Entry { get; init; }

        public int Reads { get; private set; }

        public int Writes { get; private set; }

        public string? Key { get; private set; }

        public TimeSpan Duration { get; private set; }

        public Task<T?> GetOrSetAsync<T>(
            string key,
            Func<CancellationToken, Task<T>> factory,
            TimeSpan duration,
            CancellationToken token = default
        ) => throw new NotSupportedException();

        public Task<T?> GetOrDefaultAsync<T>(
            string key,
            CancellationToken token = default
        )
        {
            Reads++;
            OnRead?.Invoke();
            if (FailRead)
            {
                throw new TimeoutException();
            }
            return Hang
                ? new TaskCompletionSource<T?>().Task
                : Task.FromResult((T?)(object?)Entry);
        }

        public Task SetAsync<T>(
            string key,
            T value,
            TimeSpan duration,
            CancellationToken token = default
        )
        {
            Writes++;
            Key = key;
            Duration = duration;
            return FailWrite
                ? throw new TimeoutException()
                : Task.CompletedTask;
        }

        public Task RemoveAsync(
            string key,
            CancellationToken token = default
        ) => throw new NotSupportedException();
    }
}
