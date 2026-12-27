using System.Collections.Immutable;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// A type registered with PublisherTexts: the publication carries the texts,
// no catalog is read, and every channel works as for any type.
public sealed class PublisherTextTests
{
    private const string FlowType = "helpdesk.workflow.moved";
    private const string FlowDigestType = "helpdesk.workflow.summarized";
    private static readonly TenantDatabase Database = new(0);

    [Fact]
    public async Task ThePublicationStoresItsOwnTextsAndReadsNoCatalog()
    {
        await using NotificationStoreFixture fixture = await FlowAsync();
        fixture.CatalogTenants["a/1"] = "acme";
        fixture.Catalog.Failing = true;
        int calls = fixture.Directory.Calls;

        await fixture.PublishAsync(
            Moved(
                "s-1",
                [
                    new("en", "Closed: {name}", "It's done, {name}."),
                    new("IT", "Chiuso", "Fatto."),
                ]
            )
        );

        NotificationTextRecord[] stored = await TextsAsync(fixture);
        Assert.Equal(["en", "it"], stored.Select(text => text.Locale));
        // Plain text: neither the placeholder nor the apostrophe is read.
        Assert.Equal("Closed: {name}", stored[0].Title);
        Assert.Equal("It's done, {name}.", stored[0].Text);
        Assert.Equal("Chiuso", stored[1].Title);
        Assert.All(stored, text => Assert.Null(text.CatalogRevision));
        Assert.Equal(0, fixture.Catalog.Reads);
        Assert.Equal(calls, fixture.Directory.Calls);
    }

    [Fact]
    public async Task CarriedTextsKeepTheLimitsOfAFormattedPattern()
    {
        await using NotificationStoreFixture fixture = await FlowAsync();

        await fixture.PublishAsync(
            Moved(
                "s-1",
                [
                    new(
                        "en",
                        "One\ntwo\u202e " + new string('a', 200),
                        "One\ntwo " + new string('b', 1200)
                    ),
                ]
            )
        );

        NotificationTextRecord stored = Assert.Single(
            await TextsAsync(fixture)
        );
        Assert.Equal(NotificationKeys.MaximumTitleLength, stored.Title.Length);
        Assert.StartsWith("One two a", stored.Title, StringComparison.Ordinal);
        Assert.EndsWith("a...", stored.Title, StringComparison.Ordinal);
        Assert.Equal(NotificationKeys.MaximumTextLength, stored.Text.Length);
        Assert.StartsWith("One\ntwo b", stored.Text, StringComparison.Ordinal);
        Assert.EndsWith("b...", stored.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("none", "carries no texts")]
    [InlineData("unset", "carries no texts")]
    [InlineData("default", "default locale")]
    [InlineData("unknown", "NotificationOptions.Locales")]
    [InlineData("twice", "at most one text")]
    [InlineData("title", "not blank")]
    [InlineData("text", "not null")]
    [InlineData("null", "not null")]
    [InlineData("catalog", "from a catalog")]
    public async Task TextsThatDoNotFitTheTypeAreRefusedAndAddNothing(
        string error,
        string reason
    )
    {
        await using NotificationStoreFixture fixture = await FlowAsync();
        InboxPublicationText english = new("en", "Closed", "Done.");
        InboxPublication publication = error switch
        {
            "none" => Moved("s-1", []),
            "unset" => Moved("s-1", []) with { Texts = default },
            "default" => Moved("s-1", [new("it", "Chiuso", "Fatto.")]),
            "unknown" => Moved("s-1", [english, new("fr", "Clos", "Fini.")]),
            "twice" => Moved("s-1", [english, new("EN", "Closed", "Again.")]),
            "title" => Moved("s-1", [new("en", " \n", "Done.")]),
            "text" => Moved("s-1", [new("en", "Closed", null!)]),
            "null" => Moved("s-1", [english, null!]),
            _ => Publication("a/1", "s-1") with { Texts = [english] },
        };
        await using DbContext context = fixture.Open(0);

        ArgumentException refused = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                fixture.Writer.PublishAsync(publication, context)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Writer.PrepareAsync(publication)
        );

        Assert.Contains(reason, refused.Message, StringComparison.Ordinal);
        Assert.Empty(context.ChangeTracker.Entries());
        Assert.Equal(0, fixture.Catalog.Reads);
    }

    [Fact]
    public async Task APreparedPublicationKeepsItsTextsAfterItsMinute()
    {
        await using NotificationStoreFixture fixture = await FlowAsync();
        PreparedInboxPublication prepared = await fixture.Writer.PrepareAsync(
            Moved("s-1", [new("en", "Closed", "Done.")])
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(2));

        await using DbContext context = fixture.Open(0);
        await fixture.Writer.PublishAsync(prepared, context);
        await context.SaveChangesAsync();

        Assert.Equal("Closed", Assert.Single(await TextsAsync(fixture)).Title);
        Assert.Equal(0, fixture.Catalog.Reads);
    }

    [Fact]
    public async Task TheStartCheckLooksForNoPatternOfTheType()
    {
        await using NotificationStoreFixture fixture = await FlowAsync();
        using IHost host = fixture.Build(extra: AddFlow);

        await host.StartAsync();
        await host.StopAsync();
    }

    [Fact]
    public async Task InboxRealtimeAndMailUseTheTextOfTheReader()
    {
        await using NotificationStoreFixture fixture = await FlowAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        fixture.Directory.Locales[Subject(1)] = "it-CH";
        ClaimsPrincipal ada = fixture.Access.Reader("ada", "a/1", Subject(1));
        await fixture.PublishAsync(
            Moved(
                "s-1",
                [new("en", "Closed", "Done."), new("it", "Chiuso", "Fatto.")]
            )
        );

        await DrainAsync(fixture);

        Assert.Single(fixture.Channel.Notices);
        MailOutboxItem mail = Assert.Single(fixture.Outbox.Items);
        Assert.Equal("it", mail.Locale);
        Assert.Equal("Chiuso", mail.Model.GetProperty("Title").GetString());
        Assert.Equal("Fatto.", mail.Model.GetProperty("Text").GetString());
        // The reader of the inbox has no locale here: the default answers.
        InboxPage page = await fixture.Inbox.ListAsync(ada, "a/1", null, 50);
        Assert.Equal("Closed", Assert.Single(page.Items).Title);
    }

    [Fact]
    public async Task APreferenceTurnsTheMailOfTheTypeOff()
    {
        await using NotificationStoreFixture fixture = await FlowAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        fixture.Access.VisibleTypes = [FlowType];
        ClaimsPrincipal ada = fixture.Access.Reader("ada", "a/1", Subject(1));
        await fixture.Inbox.SetPreferenceAsync(
            ada,
            "a/1",
            FlowType,
            InboxChannel.Mail,
            InboxSetting.Off
        );
        await fixture.PublishAsync(
            Moved("s-1", [new("en", "Closed", "Done.")])
        );

        await DrainAsync(fixture);

        Assert.Empty(fixture.Outbox.Items);
        Assert.Equal(
            InboxSetting.Off,
            Assert
                .Single(
                    (await fixture.Inbox.PreferencesAsync(ada, "a/1")).Types
                )
                .Mail
        );
    }

    [Fact]
    public async Task ADigestShowsTheTextOfThePublication()
    {
        await using NotificationStoreFixture fixture = await FlowAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        fixture.Directory.Locales[Subject(1)] = "it";
        await fixture.PublishAsync(
            Moved(
                "s-1",
                [
                    new("en", "Closed", "Done."),
                    new("it", "Chiuso dal flusso", "Fatto."),
                ]
            ) with
            {
                Type = FlowDigestType,
            }
        );
        await DrainAsync(fixture);
        Assert.Empty(fixture.Outbox.Items);

        fixture.Clock.Now = new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero);
        await DrainAsync(fixture);

        MailOutboxItem mail = Assert.Single(fixture.Outbox.Items);
        Assert.Equal(NotificationMailTemplates.DigestKey, mail.TemplateKey);
        Assert.Equal(
            "Chiuso dal flusso",
            Assert
                .Single(mail.Model.GetProperty("Items").EnumerateArray())
                .GetProperty("Title")
                .GetString()
        );
    }

    private static Task<NotificationStoreFixture> FlowAsync() =>
        CreateAsync(extra: AddFlow);

    private static void AddFlow(IServiceCollection services) =>
        services.AddTasselliNotificationTypes(types =>
            types
                .Add(FlowType, type =>
                    type.PublisherTexts()
                        .Allow(InboxChannel.InApp, InboxChannel.Mail)
                )
                .Add(FlowDigestType, type =>
                    type.PublisherTexts()
                        .Defaults(InboxSetting.On, InboxSetting.Daily)
                        .Allow(InboxChannel.InApp, InboxChannel.Mail)
                )
        );

    private static InboxPublication Moved(
        string source,
        ImmutableArray<InboxPublicationText> texts
    ) => Publication("a/1", source, type: FlowType) with { Texts = texts };

    private static async Task<NotificationTextRecord[]> TextsAsync(
        NotificationStoreFixture fixture
    )
    {
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationTextRecord>()
            .AsNoTracking()
            .OrderBy(text => text.Locale)
            .ToArrayAsync();
    }

    // Passes the database until it reports no work.
    private static async Task DrainAsync(NotificationStoreFixture fixture)
    {
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        for (int round = 0; round < 1000; round++)
        {
            if (!await dispatcher.PassAsync(Database, default))
            {
                return;
            }
        }
        throw new InvalidOperationException("The dispatcher never went idle.");
    }
}
