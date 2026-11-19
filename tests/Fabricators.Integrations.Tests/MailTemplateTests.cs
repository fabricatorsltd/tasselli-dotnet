using System.Collections.Immutable;
using System.Text.Json;
using Fabricators.Application.Mailing;
using Fabricators.Infrastructure.Mailing;
using Fabricators.Mailing;
using Fabricators.Templating.Scriban;
using Microsoft.Extensions.DependencyInjection;
using MimeKit;

namespace Fabricators.Integrations.Tests;

public sealed class MailTemplateTests
{
    private static readonly DateTimeOffset Now = new(
        2026,
        11,
        19,
        9,
        0,
        0,
        TimeSpan.Zero
    );
    private static readonly MailTemplateLocales Locales = new(
        ["en", "it", "it-CH", "de"],
        "en"
    );
    private static readonly JsonElement Data =
        JsonSerializer.SerializeToElement(
            new { Name = "Ada <admin>", Link = "https://app.example/r?t=1" }
        );

    [Fact]
    public void FallbackChainWalksParentsThenDefault()
    {
        Assert.Equal(["it-CH", "it", "en"], Locales.Chain("it-CH"));
        Assert.Equal(["it-CH", "it", "en"], Locales.Chain("IT-ch"));
        Assert.Equal(["it", "en"], Locales.Chain("it-IT"));
        Assert.Equal(["de", "en"], Locales.Chain("de-AT-1996"));
        Assert.Equal(["en"], Locales.Chain("en-GB"));
        Assert.Equal(["en"], Locales.Chain("fr-FR"));
        Assert.Equal(["en"], Locales.Chain(null));
    }

    [Fact]
    public async Task ResolutionPicksTheFirstExistingRowInTheChain()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new RecordingStore(
            new EfMailTemplateStore<PrimitivesContext>(f)
        );
        await SaveAsync(store, "en", "Hello {{ Name }}");
        await SaveAsync(store, "it", "Ciao {{ Name }}");
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(store, renderer, Locales);

        Assert.Equal(
            "it",
            (await templates.ResolveAsync("qa", "welcome", "it-CH"))!.Locale
        );
        Assert.Equal(
            "en",
            (await templates.ResolveAsync("qa", "welcome", "fr"))!.Locale
        );
        Assert.Equal(
            "en",
            (await templates.ResolveAsync("qa", "welcome", "de-AT"))!.Locale
        );
        Assert.Null(await templates.ResolveAsync("qa", "missing", "it"));
        Assert.Null(await templates.ResolveAsync("lab", "welcome", "it"));
        await Assert.ThrowsAsync<MailTemplateNotFoundException>(() =>
            templates.RenderAsync("qa", "missing", "it", Data)
        );
        Assert.Equal(["it-CH", "it", "en"], store.Reads[0]);
    }

    [Fact]
    public async Task AllowlistBoundsEveryLookup()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new RecordingStore(
            new EfMailTemplateStore<PrimitivesContext>(f)
        );
        await SaveAsync(store, "en", "Hello");
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(store, renderer, Locales);
        string[] hostile =
        [
            "xx",
            "it;drop",
            "it-CH-" + new string('a', 40),
            "it\nCH",
            "",
            "zh-Hant-TW",
            "../it",
        ];

        foreach (string locale in hostile)
        {
            Assert.Equal(
                "en",
                (await templates.ResolveAsync("qa", "welcome", locale))!.Locale
            );
        }
        Assert.All(store.Reads.SelectMany(read => read), locale =>
            Assert.Contains(locale, Locales.Allowed)
        );
        Assert.Throws<ArgumentException>(() =>
            new MailTemplateLocales(["en", "it"], "de")
        );
        Assert.Throws<ArgumentException>(() =>
            new MailTemplateLocales(["en", "EN"], "en")
        );
        Assert.Throws<ArgumentException>(() =>
            new MailTemplateLocales(["en", "e n"], "en")
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            templates.ResolveAsync("QA", "welcome", "en")
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            templates.ResolveAsync("qa", "welcome\n", "en")
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            templates.SaveAsync("qa", "welcome", "fr", new("S", "T"), null, Now)
        );
        Assert.Equal(
            "it-CH",
            (
                await templates.SaveAsync(
                    "qa",
                    "welcome",
                    "IT-ch",
                    new("S", "T"),
                    null,
                    Now
                )
            )!.Locale
        );
        Assert.False(MailTemplateLocales.IsLocale("it\n"));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.SaveAsync(
                "qa",
                "welcome",
                "it;drop",
                new("Subject", "Text"),
                null,
                Now,
                default
            )
        );
    }

    [Fact]
    public async Task RevisionChangesOnEditAndTheNextRenderUsesTheNewSource()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new EfMailTemplateStore<PrimitivesContext>(f);
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(store, renderer, Locales);
        MailTemplate first = (
            await SaveAsync(store, "en", "Hello {{ Name }}")
        )!;

        LocalizedMail before = await templates.RenderAsync(
            "qa",
            "welcome",
            "en",
            Data
        );
        long parsed = renderer.CacheStatistics.ParseCount;
        await templates.RenderAsync("qa", "welcome", "en", Data);
        Assert.Equal(parsed, renderer.CacheStatistics.ParseCount);
        Assert.Null(
            await store.SaveAsync(
                "qa",
                "welcome",
                "en",
                new("Stale {{ Name }}", "Text"),
                new string('0', 64),
                Now,
                default
            )
        );
        MailTemplate edited = (
            await store.SaveAsync(
                "qa",
                "welcome",
                "en",
                first.Content with
                {
                    SubjectSource = "Welcome back {{ Name }}",
                },
                first.Revision,
                Now.AddMinutes(1),
                default
            )
        )!;
        LocalizedMail after = await templates.RenderAsync(
            "qa",
            "welcome",
            "en",
            Data
        );

        Assert.Equal("Hello Ada <admin>", before.Subject);
        Assert.Equal("Welcome back Ada <admin>", after.Subject);
        Assert.NotEqual(first.Revision, edited.Revision);
        Assert.Equal(edited.Revision, after.Revision);
        Assert.Equal(edited.Content.ComputeRevision(), edited.Revision);
        Assert.Equal(parsed + 1, renderer.CacheStatistics.ParseCount);
        Assert.Equal(first.Revision, first.Content.ComputeRevision());
        Assert.NotEqual(
            first.Revision,
            (
                first.Content with
                {
                    HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
                }
            ).ComputeRevision()
        );
    }

    [Fact]
    public Task SqliteLocalizedRowAddedAfterAFallbackRenderIsPickedUp() =>
        LocalizedPickupAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresLocalizedRowAddedAfterAFallbackRenderIsPickedUp() =>
        LocalizedPickupAsync(postgres: true);

    [Fact]
    public async Task RenderedTemplateBecomesAnOutgoingMailWithInlineImages()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new EfMailTemplateStore<PrimitivesContext>(f);
        await store.SaveAsync(
            "qa",
            "welcome",
            "it",
            new(
                "Benvenuta {{ Name }}",
                "Ciao {{ Name }}, apri {{ Link }}",
                "<img src=\"cid:logo\"><p>Ciao {{ Name }}</p><a href=\"{{ Link }}\">apri</a>"
            ),
            null,
            Now,
            default
        );
        await store.SaveAsync(
            "qa",
            "explicit",
            "it",
            new("Oggetto", "Testo", "<p>{{ html.escape Name }}</p>")
            {
                HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
            },
            null,
            Now,
            default
        );
        await store.SaveAsync(
            "qa",
            "broken",
            "it",
            new("Line {{ Link }}\r\nBcc: x@example.com", "Text"),
            null,
            Now,
            default
        );
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(store, renderer, Locales);
        ImmutableArray<byte> png =
        [
            0x89,
            0x50,
            0x4E,
            0x47,
            0x0D,
            0x0A,
            0x1A,
            0x0A,
            .. new byte[64],
        ];

        LocalizedMail rendered = await templates.RenderAsync(
            "qa",
            "welcome",
            "it-CH",
            Data
        );
        var mail = rendered.ToOutgoingMail(
            "<welcome-1@app.example>",
            "noreply@app.example",
            ["ada@example.com"],
            [new MailInlineImage("logo", "image/png", png)]
        );

        Assert.Equal("it", rendered.Locale);
        Assert.Equal("Benvenuta Ada <admin>", mail.Subject);
        Assert.Equal(
            "Ciao Ada <admin>, apri https://app.example/r?t=1",
            mail.TextBody
        );
        Assert.Equal(
            "<img src=\"cid:logo\"><p>Ciao Ada &lt;admin&gt;</p><a href=\"https://app.example/r?t=1\">apri</a>",
            mail.HtmlBody
        );
        Assert.Equal("logo", Assert.Single(mail.InlineImages).ContentId);
        Assert.Equal("[localized mail]", rendered.ToString());
        using MimeMessage mime = MailMessageComposer.Create(mail);
        Assert.Equal("Benvenuta Ada <admin>", mime.Subject);
        Assert.Equal(
            "<p>Ada &lt;admin&gt;</p>",
            (await templates.RenderAsync("qa", "explicit", "it", Data)).HtmlBody
        );
        Assert.Empty(
            (await templates.RenderAsync("qa", "explicit", "it", Data))
                .ToOutgoingMail(
                    "<x@app.example>",
                    "a@app.example",
                    ["b@app.example"]
                )
                .InlineImages
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            templates.RenderAsync("qa", "broken", "it", Data)
        );
        await templates.SaveAsync(
            "qa",
            "injected",
            "IT",
            new("Hi {{ Name }}", "Text"),
            null,
            Now
        );
        foreach (
            string name in new[]
            {
                "Ada\r\nBcc: x@example.com",
                "Ada\u202Egnp.exe",
                "Ada\u2028next",
                new string('a', 996),
            }
        )
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                templates.RenderAsync(
                    "qa",
                    "injected",
                    "it",
                    JsonSerializer.SerializeToElement(new { Name = name })
                )
            );
        }
    }

    [Fact]
    public async Task RegistrationValidatesTheLocaleAllowlist()
    {
        var services = new ServiceCollection();
        services.AddFoundationMailTemplates(options =>
        {
            options.Locales.Add("en");
            options.Locales.Add("it");
            options.DefaultLocale = "en";
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Equal(
            ["it", "en"],
            provider.GetRequiredService<MailTemplateLocales>().Chain("it-CH")
        );

        var invalid = new ServiceCollection();
        invalid.AddFoundationMailTemplates(options =>
            options.DefaultLocale = "en"
        );
        await using ServiceProvider broken = invalid.BuildServiceProvider();
        Assert.ThrowsAny<Exception>(() =>
            broken.GetRequiredService<MailTemplateLocales>()
        );
    }

    [Fact]
    public void SecondMailTemplateRegistrationFailsBeforeConfiguring()
    {
        var services = new ServiceCollection();
        int configured = 0;
        services.AddFoundationMailTemplates(options =>
        {
            configured++;
            options.Locales.Add("en");
            options.DefaultLocale = "en";
        });
        int registrations = services.Count;

        Assert.Throws<InvalidOperationException>(() =>
            services.AddFoundationMailTemplates(options =>
            {
                configured++;
                options.Locales.Add("it");
                options.DefaultLocale = "it";
            })
        );
        Assert.Equal(registrations, services.Count);
        using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Equal(
            "en",
            provider.GetRequiredService<MailTemplateLocales>().Default
        );
        Assert.Equal(1, configured);
    }

    private static async Task LocalizedPickupAsync(bool postgres)
    {
        await using var f = new PrimitivesFixture(postgres);
        await f.InitializeAsync();
        var store = new EfMailTemplateStore<PrimitivesContext>(f);
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(store, renderer, Locales);
        await SaveAsync(store, "it", "Ciao {{ Name }}");

        LocalizedMail fallback = await templates.RenderAsync(
            "qa",
            "welcome",
            "it-CH",
            Data
        );
        await SaveAsync(store, "it-CH", "Grüezi {{ Name }}");
        LocalizedMail localized = await templates.RenderAsync(
            "qa",
            "welcome",
            "it-CH",
            Data
        );

        Assert.Equal("it", fallback.Locale);
        Assert.Equal("Ciao Ada <admin>", fallback.Subject);
        Assert.Equal("it-CH", localized.Locale);
        Assert.Equal("Grüezi Ada <admin>", localized.Subject);
        Assert.Equal(
            "Ciao Ada <admin>",
            (await templates.RenderAsync("qa", "welcome", "it", Data)).Subject
        );
        Assert.True(await store.DeleteAsync("qa", "welcome", "it-CH", default));
        Assert.Equal(
            "it",
            (await templates.RenderAsync("qa", "welcome", "it-CH", Data)).Locale
        );
    }

    private static Task<MailTemplate?> SaveAsync(
        IMailTemplateStore store,
        string locale,
        string subject
    ) =>
        store.SaveAsync(
            "qa",
            "welcome",
            locale,
            new(subject, "Text for {{ Name }}", "<p>{{ Name }}</p>"),
            null,
            Now,
            default
        );

    private sealed class RecordingStore(IMailTemplateStore inner)
        : IMailTemplateStore
    {
        public List<string[]> Reads { get; } = [];

        public Task<IReadOnlyList<MailTemplate>> ReadAsync(
            string appId,
            string key,
            IReadOnlyList<string> locales,
            CancellationToken cancellationToken
        )
        {
            Reads.Add([.. locales]);
            return inner.ReadAsync(appId, key, locales, cancellationToken);
        }

        public Task<MailTemplate?> SaveAsync(
            string appId,
            string key,
            string locale,
            MailTemplateContent content,
            string? expectedRevision,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            inner.SaveAsync(
                appId,
                key,
                locale,
                content,
                expectedRevision,
                now,
                cancellationToken
            );

        public Task<bool> DeleteAsync(
            string appId,
            string key,
            string locale,
            CancellationToken cancellationToken
        ) => inner.DeleteAsync(appId, key, locale, cancellationToken);
    }
}
