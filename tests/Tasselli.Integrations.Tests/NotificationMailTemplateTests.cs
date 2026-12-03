using System.Text.Json;
using Tasselli.Application.Mailing;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Templating.Scriban;

namespace Tasselli.Integrations.Tests;

public sealed class NotificationMailTemplateTests
{
    private static readonly DateTimeOffset Now = new(
        2026,
        12,
        3,
        8,
        0,
        0,
        TimeSpan.Zero
    );
    private static readonly MailTemplateLocales Locales = new(
        ["en", "it", "de"],
        "en"
    );
    private static readonly JsonElement Model =
        JsonSerializer.SerializeToElement(
            new Dictionary<string, string?>
            {
                ["Title"] = "Ticket <1>",
                ["Text"] = "Ada has a ticket.",
                ["Link"] = "https://app.example.com/tickets/1",
                ["Tone"] = "info",
                ["ProductName"] = "Helpdesk",
            }
        );

    [Fact]
    public async Task ThePackagedTemplatesRenderInBothLocales()
    {
        PackagedMailTemplates packaged = NotificationMailTemplates.Packaged;
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(
            new PackagedMailTemplateStore(packaged),
            renderer,
            Locales
        );

        LocalizedMail english = await templates.RenderAsync(
            NotificationMailTemplates.AppId,
            NotificationMailTemplates.NotificationKey,
            "en",
            Model
        );
        LocalizedMail italian = await templates.RenderAsync(
            NotificationMailTemplates.AppId,
            NotificationMailTemplates.NotificationKey,
            "it",
            Model
        );

        Assert.Equal(4, packaged.Templates.Count);
        Assert.Equal("Helpdesk: Ticket <1>", english.Subject);
        Assert.Contains(
            "Ticket &lt;1&gt;",
            english.HtmlBody,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Open the notification",
            english.TextBody,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Apri la notifica",
            italian.TextBody,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task TheDigestTemplateListsItsItemsAndCountsTheRest()
    {
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(
            new PackagedMailTemplateStore(NotificationMailTemplates.Packaged),
            renderer,
            Locales
        );
        JsonElement model = JsonSerializer.SerializeToElement(
            new
            {
                ProductName = "Helpdesk",
                Count = 53,
                More = 51,
                Items = new[]
                {
                    new Dictionary<string, string?>
                    {
                        ["Title"] = "Ticket <1>",
                        ["Text"] = "Ada has a ticket.",
                        ["Link"] = "https://app.example.com/tickets/1",
                        ["Tone"] = "info",
                    },
                    new Dictionary<string, string?>
                    {
                        ["Title"] = "Closed",
                        ["Text"] = "A ticket was closed.",
                        ["Link"] = null,
                        ["Tone"] = "success",
                    },
                },
            }
        );

        LocalizedMail english = await templates.RenderAsync(
            NotificationMailTemplates.AppId,
            NotificationMailTemplates.DigestKey,
            "en",
            model
        );
        LocalizedMail italian = await templates.RenderAsync(
            NotificationMailTemplates.AppId,
            NotificationMailTemplates.DigestKey,
            "it",
            model
        );

        Assert.Equal("Helpdesk: 53 new notifications", english.Subject);
        Assert.Contains(
            "Ticket &lt;1&gt;",
            english.HtmlBody,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Open the notification: https://app.example.com/tickets/1",
            english.TextBody,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "51 more in the app.",
            english.TextBody,
            StringComparison.Ordinal
        );
        Assert.Equal("Helpdesk: 53 nuove notifiche", italian.Subject);
        Assert.Contains(
            "Altre 51 nell'app.",
            italian.TextBody,
            StringComparison.Ordinal
        );
    }

    // One store answers; each locale of the chain is looked up in it in
    // order. A stored row survives InsertMissing and wins for its locale;
    // locales without one get the packaged row; ReplaceChanged restores it.
    [Fact]
    public async Task PackagedAndStoredTemplatesOrderForOneKey()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        var store = new EfMailTemplateStore<PrimitivesContext>(f);
        await store.SaveAsync(
            NotificationMailTemplates.AppId,
            NotificationMailTemplates.NotificationKey,
            "it",
            new("Stored {{ Title }}", "Stored"),
            null,
            Now,
            default
        );
        using var renderer = new ScribanTemplateRenderer();
        var templates = new LocalizedMailTemplates(store, renderer, Locales);

        MailTemplateSyncResult inserted = await store.SyncAsync(
            NotificationMailTemplates.Packaged,
            MailTemplateSyncMode.InsertMissing,
            Now,
            default
        );
        LocalizedMail italian = await templates.RenderAsync(
            NotificationMailTemplates.AppId,
            NotificationMailTemplates.NotificationKey,
            "it",
            Model
        );
        LocalizedMail german = await templates.RenderAsync(
            NotificationMailTemplates.AppId,
            NotificationMailTemplates.NotificationKey,
            "de",
            Model
        );

        // The digest template in both locales and the English notification.
        Assert.Equal(3, inserted.Added);
        Assert.Equal("Stored Ticket <1>", italian.Subject);
        Assert.Equal("en", german.Locale);
        Assert.Equal("Helpdesk: Ticket <1>", german.Subject);

        await store.SyncAsync(
            NotificationMailTemplates.Packaged,
            MailTemplateSyncMode.ReplaceChanged,
            Now.AddHours(1),
            default
        );
        LocalizedMail replaced = await templates.RenderAsync(
            NotificationMailTemplates.AppId,
            NotificationMailTemplates.NotificationKey,
            "it",
            Model
        );
        Assert.Equal("Helpdesk: Ticket <1>", replaced.Subject);
        Assert.Contains(
            "Apri la notifica",
            replaced.TextBody,
            StringComparison.Ordinal
        );
    }
}
