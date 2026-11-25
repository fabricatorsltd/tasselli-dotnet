using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Mailing;
using Tasselli.Templating.Scriban;

namespace Tasselli.Integrations.Tests;

public sealed class MailLayoutTests
{
    private static readonly MailTemplateLocales Locales = new(
        ["en", "it"],
        "en"
    );
    private static readonly string[] Links =
    [
        "javascript:alert(1)",
        "data:text/html,x",
    ];
    private static readonly JsonElement Data =
        JsonSerializer.SerializeToElement(new { Name = "Ada <admin>" });

    [Fact]
    public void VersionOneRevisionsStayByteIdentical()
    {
        Assert.Equal(
            "78991c0313e7a783ff2f702b875d8b28bd660ea0737e20e0f2dfee9f0a90858d",
            new MailTemplateContent(
                "Ciao {{ Name }}",
                "Testo {{ Name }}"
            ).ComputeRevision()
        );
        Assert.Equal(
            "d14d74694d0d2b9ea037e4508ceb6f6027bc5bf23f20e5a33fee79ae80a4c8db",
            new MailTemplateContent(
                "Hi",
                "Text",
                "<p>{{ html.escape Name }}</p>"
            )
            {
                HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
            }.ComputeRevision()
        );
        string layout = new MailTemplateContent("Hi", "Text")
        {
            LayoutKey = "frame",
        }.ComputeRevision();
        string derived = new MailTemplateContent(
            "Hi",
            null,
            "<p>Text</p>"
        ).ComputeRevision();
        Assert.NotEqual(
            new MailTemplateContent("Hi", "Text").ComputeRevision(),
            layout
        );
        Assert.NotEqual(layout, derived);
        Assert.Throws<ArgumentException>(() =>
            new MailTemplateContent("Hi", null).Validate()
        );
        Assert.Throws<ArgumentException>(() =>
            new MailTemplateContent("Hi", "Text")
            {
                LayoutKey = "Frame!",
            }.Validate()
        );
    }

    [Fact]
    public void TheDeriverKeepsVisibleTextAndLinks()
    {
        var deriver = new HtmlMailTextDeriver();
        string text = deriver.Derive(
            """
            <html><head><title>T</title><style>p{}</style></head><body>
            <div data-mail-text="skip">Preheader <b>hidden</b></div>
            <a href="https://app.example" data-mail-text="skip"><img src="cid:logo"></a>
            <p>Hello&nbsp;Ada &amp; <b>team</b></p>
            <p hidden>secret</p><span style="display: none">gone</span>
            <script>alert(1)</script>
            <p><a href="https://app.example/r?t=1&amp;x=2">Reset</a>
            <a href="https://app.example">https://app.example</a>
            <a href="mailto:help@app.example">Help</a> <a href="#top">Top</a>
            <a href="https://app.example/img"><img src="cid:x"></a></p>
            <ul><li>One</li><li>Two</li></ul><br><br><br><br><p>End</p>
            </body></html>
            """
        );
        Assert.Equal(
            "Hello Ada & team\n\nReset (https://app.example/r?t=1&x=2) https://app.example Help Top\n\n- One\n- Two\n\nEnd",
            text
        );
        Assert.DoesNotContain("Preheader", text, StringComparison.Ordinal);
        Assert.DoesNotContain("secret", text, StringComparison.Ordinal);
        Assert.DoesNotContain(
            "app.example/img",
            text,
            StringComparison.Ordinal
        );
        Assert.Throws<TemplateLimitException>(() =>
            deriver.Derive(
                new string('a', HtmlMailTextDeriver.MaximumInputLength + 1)
            )
        );
        Assert.Equal(
            "After",
            deriver.Derive(
                "<div data-mail-text=\"skip\">x<p>y</div><p>After</p>"
            )
        );
        Assert.Throws<TemplateLimitException>(() =>
            deriver.Derive(
                "<div hidden>" + string.Concat(Enumerable.Repeat("<div>", 300))
            )
        );
    }

    [Fact]
    public async Task LayoutsWrapTheRenderedPartsAndDeriveMissingText()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new EfMailTemplateStore<PrimitivesContext>(f);
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(
            store,
            renderer,
            Locales,
            new HtmlMailTextDeriver()
        );
        DateTimeOffset now = MailOutboxFixture.Start;
        await templates.SaveAsync(
            "qa",
            "frame",
            "en",
            new MailTemplateContent(
                "[App] {{ subject }}",
                null,
                "<div data-mail-text=\"skip\">Preview</div><main>{{ body }}</main><footer>Bye {{ html.escape data.Name }}</footer>"
            )
            {
                HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
            },
            null,
            now
        );
        MailTemplate? saved = await templates.SaveAsync(
            "qa",
            "welcome",
            "it",
            new MailTemplateContent(
                "Ciao {{ Name }}",
                null,
                "<p>Ciao {{ html.escape Name }}</p>"
            )
            {
                HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
                LayoutKey = "frame",
            },
            null,
            now
        );
        MailTemplate read = Assert.Single(
            await store.ReadAsync("qa", "welcome", ["it"], default)
        );
        Assert.Null(read.Content.TextSource);
        Assert.Equal("frame", read.Content.LayoutKey);
        Assert.Equal(saved!.Revision, read.Revision);

        LocalizedMail mail = await templates.RenderAsync(
            "qa",
            "welcome",
            "it",
            Data
        );
        Assert.Equal("it", mail.Locale);
        Assert.Equal("[App] Ciao Ada <admin>", mail.Subject);
        Assert.Equal(
            "<div data-mail-text=\"skip\">Preview</div><main><p>Ciao Ada &lt;admin&gt;</p></main><footer>Bye Ada &lt;admin&gt;</footer>",
            mail.HtmlBody
        );
        Assert.Equal("Ciao Ada <admin>\n\nBye Ada <admin>", mail.TextBody);
        Assert.Equal("frame", mail.LayoutKey);
        Assert.NotNull(mail.LayoutRevision);

        LocalizedMail part = await templates.ApplyLayoutAsync(
            new LocalizedMail("en", null, "Digest 1/2", "Part", "<p>Part</p>"),
            "qa",
            "frame",
            Data
        );
        Assert.Equal("[App] Digest 1/2", part.Subject);
        Assert.Contains(
            "<main><p>Part</p></main>",
            part.HtmlBody,
            StringComparison.Ordinal
        );

        await templates.SaveAsync(
            "qa",
            "orphan",
            "en",
            new MailTemplateContent("S", "T") { LayoutKey = "absent" },
            null,
            now
        );
        await Assert.ThrowsAsync<MailTemplateNotFoundException>(() =>
            templates.RenderAsync("qa", "orphan", "en", Data)
        );
        await templates.SaveAsync(
            "qa",
            "frame",
            "it",
            new MailTemplateContent(
                "{{ subject }}",
                "{{ text }}",
                "{{ body }}"
            ),
            null,
            now
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            templates.RenderAsync("qa", "welcome", "it", Data)
        );
        await templates.SaveAsync(
            "qa",
            "bare",
            "en",
            new MailTemplateContent("S", null, "<p>Body</p>"),
            null,
            now
        );
        var noDeriver = new LocalizedMailTemplates(store, renderer, Locales);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            noDeriver.RenderAsync("qa", "bare", "en", Data)
        );
        Assert.Equal(
            "Body",
            (await templates.RenderAsync("qa", "bare", "en", Data)).TextBody
        );
    }

    [Fact]
    public async Task ALayoutEscapesTheSubjectItPrintsInHtml()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new EfMailTemplateStore<PrimitivesContext>(f);
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(
            store,
            renderer,
            Locales,
            new HtmlMailTextDeriver()
        );
        await templates.SaveAsync(
            "qa",
            "frame",
            "en",
            new MailTemplateContent(
                "[App] {{ subject }}",
                null,
                "<div data-mail-text=\"skip\">{{ html.escape subject }}</div><main>{{ body }}</main>"
            )
            {
                HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
            },
            null,
            MailOutboxFixture.Start
        );
        LocalizedMail mail = await templates.ApplyLayoutAsync(
            new LocalizedMail(
                "en",
                null,
                "Offer <img src=x onerror=alert(1)>",
                "Part",
                "<p>Part</p>"
            ),
            "qa",
            "frame",
            Data
        );
        Assert.Equal("[App] Offer <img src=x onerror=alert(1)>", mail.Subject);
        Assert.Equal(
            "<div data-mail-text=\"skip\">Offer &lt;img src=x onerror=alert(1)&gt;</div><main><p>Part</p></main>",
            mail.HtmlBody
        );
        Assert.DoesNotContain("<img", mail.HtmlBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheDefaultRendererAttachesOnlyReferencedLayoutImages()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            var store = new EfMailTemplateStore<MailOutboxContext>(fixture);
            await store.SaveAsync(
                "qa",
                "frame",
                "en",
                new MailTemplateContent(
                    "{{ subject }}",
                    "{{ text }}",
                    "<img src=\"cid:logo\">{{ body }}"
                )
                {
                    HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
                },
                null,
                MailOutboxFixture.Start,
                default
            );
            await store.SaveAsync(
                "qa",
                "welcome",
                "en",
                new MailTemplateContent("Hi", "Hi", "<p>Hi</p>")
                {
                    LayoutKey = "frame",
                },
                null,
                MailOutboxFixture.Start,
                default
            );
        }
        var transport = new RecordingTransport();
        await using ServiceProvider provider = fixture.Services(
            transport,
            extra: services =>
                services.AddSingleton<IMailLayoutImages>(new LayoutImages())
        );
        await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(MailOutboxFixture.Item());
        await provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();
        OutgoingMail sent = Assert.Single(transport.Sent);
        Assert.Equal("logo", Assert.Single(sent.InlineImages).ContentId);
        using IServiceScope scope = provider.CreateScope();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            scope
                .ServiceProvider.GetRequiredService<IMailOutboxRenderer>()
                .RenderAsync(
                    new(
                        Guid.NewGuid(),
                        "qa",
                        "welcome",
                        "ada@example.test",
                        null,
                        null,
                        "x@mail.test",
                        MailOutboxState.Leased,
                        1,
                        null,
                        null,
                        MailOutboxFixture.Start
                    ),
                    Data,
                    null,
                    [LayoutImages.Png("LOGO")],
                    default
                )
        );
    }

    [Fact]
    public void RedactionFailsClosedOnLinksTokensAndSecretNames()
    {
        // Secrets only: personal masking is tested with the erasure.
        var options = new MailPreviewOptions { MaskPersonalData = false };
        var redactor = new MailModelRedactor(options);
        MailRedaction redaction = redactor.Mask(
            JsonSerializer.SerializeToElement(
                new
                {
                    Name = "Ada",
                    Email = "ada@example.test",
                    Note = "see https://evil.example/r/tok3n0123456789ab and more",
                    Phone = "tel:+390000",
                    Contact = "mailto:help@app.example",
                    Plain = "www.app.example/path",
                    Path = "/orders/abc123def456ghi789/view?ref=short",
                    Nested = new { ResetToken = "s3cr", Code = 123456 },
                    Items = Links,
                }
            ),
            "LINK",
            "TEXT"
        );
        JsonElement masked = redaction.Masked;
        Assert.Equal("Ada", masked.GetProperty("Name").GetString());
        Assert.Equal(
            "ada@example.test",
            masked.GetProperty("Email").GetString()
        );
        Assert.Equal("LINK", masked.GetProperty("Note").GetString());
        Assert.Equal("LINK", masked.GetProperty("Phone").GetString());
        Assert.Equal("LINK", masked.GetProperty("Contact").GetString());
        Assert.Equal("LINK", masked.GetProperty("Plain").GetString());
        Assert.Equal(
            "/orders/abc123def456ghi789/view?ref=short",
            masked.GetProperty("Path").GetString()
        );
        Assert.Equal(
            "TEXT",
            masked.GetProperty("Nested").GetProperty("ResetToken").GetString()
        );
        Assert.Equal(
            0,
            masked.GetProperty("Nested").GetProperty("Code").GetInt32()
        );
        Assert.All(masked.GetProperty("Items").EnumerateArray(), item =>
            Assert.Equal("LINK", item.GetString())
        );
        Assert.DoesNotContain("abc123def456ghi789", redaction.Secrets);
        Assert.Contains("tok3n0123456789ab", redaction.Secrets);
        Assert.Contains("s3cr", redaction.Secrets);
        Assert.Contains("123456", redaction.Secrets);
        Assert.Contains(
            "see https://evil.example/r/tok3n0123456789ab and more",
            redaction.Secrets
        );
        Assert.DoesNotContain("mailto:help@app.example", redaction.Secrets);
        Assert.True(
            MailModelRedactor.Leaks(redaction, "<a href=\"x\">S3CR</a>")
        );
        Assert.True(
            MailModelRedactor.Leaks(
                redaction,
                "x "
                    + Uri.EscapeDataString(
                        "see https://evil.example/r/tok3n0123456789ab and more"
                    )
            )
        );
        Assert.True(
            MailModelRedactor.Leaks(
                redaction,
                System.Net.WebUtility.HtmlEncode(
                    "see https://evil.example/r/tok3n0123456789ab and more"
                )
            )
        );
        Assert.True(MailModelRedactor.Leaks(redaction, "<b>&#x73;3cr</b>"));
        Assert.True(
            MailModelRedactor.Leaks(redaction, "?t=TOK%33N0123456789AB")
        );
        Assert.True(
            MailModelRedactor.Leaks(redaction, "?t=tok&#51;n%30123456789ab")
        );
        Assert.False(MailModelRedactor.Leaks(redaction, "help@app.example"));
        Assert.Equal(
            "#",
            redactor
                .Mask(
                    JsonSerializer.SerializeToElement(
                        new { Url = "https://a.example" }
                    )
                )
                .Masked.GetProperty("Url")
                .GetString()
        );
    }

    [Fact]
    public async Task PreviewsAreOffByDefaultAndStoreOnlyRedactedContent()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await fixture.SeedTemplatesAsync();
        object model = new
        {
            Name = "Ada",
            ResetUrl = "https://app.example/reset?t=0123456789abcdef0123",
            Code = "771199",
            Note = "order 4f9c2a77b1e04d5aa1 is ready",
        };
        var transport = new RecordingTransport();
        await using (ServiceProvider off = fixture.Services(transport))
        {
            MailEnqueueResult item = await off.GetRequiredService<IMailOutbox>()
                .EnqueueAndSaveAsync(
                    MailOutboxFixture.Item(key: "reset", model: model)
                );
            await off.GetRequiredService<
                MailOutboxDispatcher<MailOutboxContext>
            >()
                .DispatchOnceAsync();
            Assert.Null(
                await off.GetRequiredService<IMailPreviewReader>()
                    .ReadAsync(item.ItemId)
            );
        }
        await using ServiceProvider provider = fixture.Services(
            transport,
            previews: options =>
            {
                options.Enabled = true;
                // Secrets only: personal masking has its own tests.
                options.MaskPersonalData = false;
                options.MaskedLinkText = new Dictionary<string, string>
                {
                    ["en"] = "[hidden link]",
                };
            }
        );
        MailEnqueueResult queued = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item(key: "reset", model: model)
            );
        await provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();
        OutgoingMail sent = transport.Sent.Last();
        Assert.Contains(
            "0123456789abcdef0123",
            sent.HtmlBody,
            StringComparison.Ordinal
        );
        LocalizedMail? preview = await provider
            .GetRequiredService<IMailPreviewReader>()
            .ReadAsync(queued.ItemId);
        Assert.NotNull(preview);
        Assert.Equal(
            "<p>Hi Ada</p><p><a href=\"#\">Reset</a> code [redacted]</p><p>order 4f9c2a77b1e04d5aa1 is ready</p>",
            preview.HtmlBody
        );
        Assert.DoesNotContain(
            "771199",
            preview.TextBody,
            StringComparison.Ordinal
        );
        Assert.Equal("Reset for Ada", preview.Subject);
        await using MailOutboxContext context = fixture.CreateDbContext();
        MailPreviewRecord row = await context
            .Set<MailPreviewRecord>()
            .SingleAsync(record => record.ItemId == queued.ItemId);
        Assert.Equal("reset", row.TemplateKey);
        Assert.DoesNotContain(
            "Ada",
            System.Text.Encoding.UTF8.GetString(row.Ciphertext),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task APreviewThatStillShowsASecretIsRefused()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        await using (MailOutboxContext context = fixture.CreateDbContext())
        {
            await new EfMailTemplateStore<MailOutboxContext>(fixture).SaveAsync(
                "qa",
                "leaky",
                "en",
                new MailTemplateContent("Code", "Your code is {{ Copy }}"),
                null,
                MailOutboxFixture.Start,
                default
            );
        }
        await using ServiceProvider provider = fixture.Services(
            new(),
            previews: options => options.Enabled = true
        );
        MailEnqueueResult queued = await provider
            .GetRequiredService<IMailOutbox>()
            .EnqueueAndSaveAsync(
                MailOutboxFixture.Item(
                    key: "leaky",
                    model: new { Code = "abcd", Copy = "abcd" }
                )
            );
        await provider
            .GetRequiredService<MailOutboxDispatcher<MailOutboxContext>>()
            .DispatchOnceAsync();
        Assert.Null(
            await provider
                .GetRequiredService<IMailPreviewReader>()
                .ReadAsync(queued.ItemId)
        );
        await using MailOutboxContext check = fixture.CreateDbContext();
        Assert.Equal(
            MailOutboxState.Accepted,
            (await check.Set<MailOutboxRecord>().SingleAsync()).State
        );
    }

    private sealed class LayoutImages : IMailLayoutImages
    {
        public ImmutableArray<MailInlineImage> For(
            string appId,
            string layoutKey
        ) => [Png("logo"), Png("mascot")];

        public static MailInlineImage Png(string id) =>
            new(id, "image/png", [0x89, 0x50, 0x4e, 0x47]);
    }
}
