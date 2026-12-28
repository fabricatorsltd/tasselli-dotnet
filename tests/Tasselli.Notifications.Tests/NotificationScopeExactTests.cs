using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// A scope is compared exactly, also where the database compares two names as
// equal: SQL Server, and here SQLite with the collation that ignores the case.
public sealed class NotificationScopeExactTests
{
    private const string Own = "acme";
    private const string Other = "ACME";

    private static readonly ClaimsPrincipal Ada = new(
        new ClaimsIdentity([new Claim(ClaimTypes.Name, "ada")], "tests")
    );

    [Fact]
    public Task AnInboxShowsItsScopeOnly() => InboxAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAnInboxShowsItsScopeOnly() => InboxAsync(server: true);

    [Fact]
    public Task AnInboxShowsTheGroupsOfItsReaderOnly() =>
        GroupsAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAnInboxShowsTheGroupsOfItsReaderOnly() =>
        GroupsAsync(server: true);

    [Fact]
    public Task SettingsBelongToOneScope() => SettingsAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerSettingsBelongToOneScope() => SettingsAsync(server: true);

    [Fact]
    public Task ASourceKeyBelongsToOneScope() => SourceAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerASourceKeyBelongsToOneScope() =>
        SourceAsync(server: true);

    [Fact]
    public Task MailFollowsTheSettingsOfItsScope() => MailAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerMailFollowsTheSettingsOfItsScope() =>
        MailAsync(server: true);

    [Fact]
    public Task ADigestHoldsTheItemsOfOneScope() => DigestAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerADigestHoldsTheItemsOfOneScope() =>
        DigestAsync(server: true);

    private static async Task InboxAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        InboxPublishResult mine = await fixture.PublishAsync(
            Publication(Own, "mine")
        );
        InboxPublishResult team = await fixture.PublishAsync(
            Publication(Own, "team", InboxAudience.ForGroup("team"))
        );
        // Newer than the own ones, so they fill the first page.
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        InboxPublishResult theirs = await fixture.PublishAsync(
            Publication(Other, "one")
        );
        await fixture.PublishAsync(Publication(Other, "two"));

        InboxPage first = await fixture.Inbox.ListAsync(Ada, Own, null, 1);
        InboxPage second = await fixture.Inbox.ListAsync(
            Ada,
            Own,
            first.NextAfter,
            1
        );

        Assert.Equal(2, first.Unread);
        Assert.Equal(
            new[] { mine.NotificationId, team.NotificationId }.Order(),
            new[]
            {
                Assert.Single(first.Items).Id,
                Assert.Single(second.Items).Id,
            }.Order()
        );
        Assert.Null(second.NextAfter);
        Assert.Equal(2, (await fixture.Inbox.UnreadAsync(Ada, Own)).Unread);
        NotificationException missing =
            await Assert.ThrowsAsync<NotificationException>(() =>
                fixture.Inbox.MarkReadAsync(Ada, Own, theirs.NotificationId)
            );
        Assert.Equal(NotificationErrors.NotFound, missing.Code);

        await fixture.Inbox.ReadAllAsync(Ada, Own);
        await using (DbContext context = fixture.Open(0))
        {
            NotificationReadMarkRecord mark = await context
                .Set<NotificationReadMarkRecord>()
                .SingleAsync();
            NotificationRecord[] own = await context
                .Set<NotificationRecord>()
                .Where(row =>
                    row.SourceKey == "mine" || row.SourceKey == "team"
                )
                .ToArrayAsync();
            Assert.Equal(Own, mark.Scope);
            Assert.All(own, row =>
                Assert.Equal(row.CreatedUtcTicks, mark.ReadBeforeUtcTicks)
            );
        }
        await RefusedAsync<InvalidOperationException>(server, () =>
            fixture.Inbox.ReadAllAsync(Ada, Other)
        );
    }

    // Ada is in "team" since ever and in "Crew" since a minute after the start.
    // SQL Server ignores the case, so there the rows are told apart in memory.
    // PostgreSQL already does it in the query: there the test proves only that
    // the check in memory takes away no row of the reader.
    private static async Task GroupsAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        DateTimeOffset start = fixture.Clock.GetUtcNow();
        fixture.Access.Readers["ada|" + Own] = new(
            Subject(1),
            [
                new("team", DateTimeOffset.UnixEpoch),
                new("Crew", start + TimeSpan.FromMinutes(1)),
                new("crew", DateTimeOffset.UnixEpoch),
            ],
            "en"
        );
        async Task<Guid> SendAsync(string source, string group) =>
            (
                await fixture.PublishAsync(
                    Publication(Own, source, InboxAudience.ForGroup(group))
                )
            ).NotificationId;
        // Before she joined this group, and after she joined the other one.
        await SendAsync("early", "Crew");
        Guid mine = await SendAsync("mine", "team");
        // Newer than the own one, so they fill the first page.
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        Guid theirs = await SendAsync("one", "TEAM");
        await SendAsync("two", "Team");

        InboxPage page = await fixture.Inbox.ListAsync(Ada, Own, null, 1);

        Assert.Equal(mine, Assert.Single(page.Items).Id);
        Assert.Null(page.NextAfter);
        Assert.Equal(1, page.Unread);
        Assert.Equal(1, (await fixture.Inbox.UnreadAsync(Ada, Own)).Unread);
        NotificationException missing =
            await Assert.ThrowsAsync<NotificationException>(() =>
                fixture.Inbox.MarkReadAsync(Ada, Own, theirs)
            );
        Assert.Equal(NotificationErrors.NotFound, missing.Code);

        await fixture.Inbox.ReadAllAsync(Ada, Own);
        await using DbContext context = fixture.Open(0);
        Assert.Equal(
            start.UtcTicks,
            (
                await context.Set<NotificationReadMarkRecord>().SingleAsync()
            ).ReadBeforeUtcTicks
        );
        Assert.Equal(0, (await fixture.Inbox.UnreadAsync(Ada, Own)).Unread);
    }

    private static async Task SettingsAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        var weekly = new InboxDigestSettings(false, 9, 5);
        await fixture.Inbox.SetPreferenceAsync(
            Ada,
            Own,
            TicketType,
            InboxChannel.InApp,
            InboxSetting.Off
        );
        await fixture.Inbox.SetDigestAsync(Ada, Own, weekly);

        InboxPreferences own = await fixture.Inbox.PreferencesAsync(Ada, Own);

        Assert.Equal(weekly, own.Digest);
        Assert.Equal(InboxSetting.Off, InApp(own));
        // The defaults would hide that the person muted the type.
        await RefusedAsync<InvalidOperationException>(server, () =>
            fixture.Inbox.PreferencesAsync(Ada, Other)
        );
        await RefusedAsync<InvalidOperationException>(server, () =>
            fixture.Inbox.SetPreferenceAsync(
                Ada,
                Other,
                TicketType,
                InboxChannel.InApp,
                InboxSetting.On
            )
        );
        await RefusedAsync<InvalidOperationException>(server, () =>
            fixture.Inbox.SetDigestAsync(
                Ada,
                Other,
                InboxDigestSettings.Default
            )
        );
        own = await fixture.Inbox.PreferencesAsync(Ada, Own);
        Assert.Equal(weekly, own.Digest);
        Assert.Equal(InboxSetting.Off, InApp(own));
    }

    private static async Task SourceAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        await fixture.PublishAsync(Publication(Own, "one"));

        await RefusedAsync<DbUpdateException>(server, async () =>
            Assert.False(
                (
                    await fixture.PublishAsync(Publication(Other, "one"))
                ).Duplicate
            )
        );
        Assert.True(
            (await fixture.PublishAsync(Publication(Own, "one"))).Duplicate
        );
    }

    private static async Task MailAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        await fixture.Inbox.SetPreferenceAsync(
            Ada,
            Own,
            TicketType,
            InboxChannel.Mail,
            InboxSetting.Off
        );
        await fixture.PublishAsync(Publication(Own, "one", type: MailType));
        await fixture.PublishAsync(Publication(Own, "two"));
        await DrainAsync(fixture);
        // The type of the first mail, then nothing for the type turned off.
        Assert.Single(fixture.Outbox.Items);

        // Where the setting cannot be told apart, no mail goes past it. The link
        // to unsubscribe belongs to one scope too.
        await fixture.PublishAsync(Publication(Other, "three"));
        await fixture.PublishAsync(Publication(Other, "four", type: MailType));
        await DrainAsync(fixture);
        Assert.Equal(IgnoresCase(server) ? 1 : 3, fixture.Outbox.Items.Count);

        var target = Guid.NewGuid();
        await using (DbContext context = fixture.Open(0))
        {
            // The mail above left one where the two scopes are apart.
            await context
                .Set<NotificationUnsubscribeTargetRecord>()
                .Where(row => row.Type == TicketType)
                .ExecuteDeleteAsync();
            context.Add(
                new NotificationUnsubscribeTargetRecord
                {
                    Id = target,
                    SubjectKey = NotificationSubjects.Key(Subject(1)),
                    Scope = Other,
                    Kind = NotificationUnsubscribeKind.Type,
                    Type = TicketType,
                    ExpiresUtcTicks = fixture.Clock.Now.AddDays(90).UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }
        await RefusedAsync<InvalidOperationException>(server, () =>
            fixture
                .Services.GetRequiredService<INotificationUnsubscriber>()
                .UnsubscribeAsync(
                    NotificationUnsubscribeTokens.Issue(
                        UnsubscribeKey,
                        0,
                        target,
                        fixture.Clock.Now.ToUnixTimeSeconds()
                    )
                )
        );
        await using DbContext stored = fixture.Open(0);
        Assert.Single(
            await stored
                .Set<NotificationPreferenceRecord>()
                .AsNoTracking()
                .ToArrayAsync(),
            row => row.Scope == Own
        );
    }

    private static async Task DigestAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        await fixture.PublishAsync(Publication(Own, "one", type: DigestType));
        await DrainAsync(fixture);
        await fixture.PublishAsync(Publication(Other, "two", type: DigestType));
        await DrainAsync(fixture);

        await using DbContext context = fixture.Open(0);
        var items = await (
            from recipient in context.Set<NotificationRecipientRecord>()
            where recipient.DigestId != null
            join digest in context.Set<NotificationDigestRecord>()
                on recipient.DigestId equals digest.Id
            join delivery in context.Set<NotificationDeliveryRecord>()
                on recipient.DeliveryId equals delivery.Id
            join notification in context.Set<NotificationRecord>()
                on delivery.NotificationId equals notification.Id
            select new { Digest = digest.Scope, Item = notification.Scope }
        ).ToArrayAsync();
        Assert.Contains(items, item => item.Digest == Own);
        Assert.All(items, item => Assert.Equal(item.Item, item.Digest));
        Assert.Equal(IgnoresCase(server) ? 1 : 2, items.Length);

        // The type is off in the other scope only.
        context.Add(
            new NotificationPreferenceRecord
            {
                SubjectKey = NotificationSubjects.Key(Subject(1)),
                Scope = Other,
                Type = DigestType,
                Channel = InboxChannel.Mail,
                Setting = InboxSetting.Off,
            }
        );
        await context.SaveChangesAsync();
        fixture.Clock.Advance(TimeSpan.FromDays(8));
        await DrainAsync(fixture);
        NotificationDigestRecord own = Assert.Single(
            await context
                .Set<NotificationDigestRecord>()
                .AsNoTracking()
                .ToArrayAsync(),
            digest => digest.Scope == Own
        );
        // Where the setting cannot be told apart, the digest waits.
        Assert.Equal(
            IgnoresCase(server)
                ? NotificationDigestState.Leased
                : NotificationDigestState.Done,
            own.State
        );
    }

    private static InboxSetting InApp(InboxPreferences preferences) =>
        preferences.Types.Single(type => type.Type == TicketType).InApp;

    private static bool IgnoresCase(bool server) =>
        !server || TestServer.UsesSqlServer;

    // Where the database keeps the two scopes apart, the call simply works.
    private static async Task RefusedAsync<T>(bool server, Func<Task> call)
        where T : Exception
    {
        if (IgnoresCase(server))
        {
            await Assert.ThrowsAsync<T>(call);
        }
        else
        {
            await call();
        }
    }

    private static async Task DrainAsync(NotificationStoreFixture fixture)
    {
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        for (int round = 0; round < 1000; round++)
        {
            if (!await dispatcher.PassAsync(new TenantDatabase(0), default))
            {
                return;
            }
        }
        throw new InvalidOperationException("The dispatcher never went idle.");
    }

    private static async Task<NotificationStoreFixture> CreateAsync(bool server)
    {
        NotificationStoreFixture fixture =
            await NotificationStoreFixture.CreateAsync(
                server,
                context: options =>
                    server
                        ? new TenantStoreContext(options)
                        : new CaselessContext(options)
            );
        AuthenticationSubject ada = Subject(1);
        fixture.Directory.Addresses[ada] = "ada@example.com";
        foreach (string scope in new[] { Own, Other })
        {
            fixture.Access.Readers["ada|" + scope] = new(
                ada,
                [new("team", DateTimeOffset.UnixEpoch)],
                "en"
            );
        }
        return fixture;
    }

    private sealed class CaselessContext(
        DbContextOptions<TenantStoreContext> options
    ) : TenantStoreContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            foreach (
                IMutableEntityType entity in modelBuilder.Model.GetEntityTypes()
            )
            {
                entity.FindProperty("Scope")?.SetCollation("NOCASE");
                entity.FindProperty("AudienceKey")?.SetCollation("NOCASE");
            }
        }
    }
}
