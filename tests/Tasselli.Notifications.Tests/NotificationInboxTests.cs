using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Notifications;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The inbox reads (NT 5.2, 8, 9.1): visibility with JoinedAt, the keyset,
// the account merge and its cursor, mark read and read-all in either store,
// the unread cap, 256 group pairs, the reader resolved before any store
// opens, and preferences and digest settings storage.
public sealed class NotificationInboxTests
{
    private static readonly TimeSpan Minute = TimeSpan.FromMinutes(1);

    [Fact]
    public Task VisibilityFollowsAudienceJoinedAtActorExpiryAndMutesOnSqlite() =>
        VisibilityAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task VisibilityFollowsAudienceJoinedAtActorExpiryAndMutesOnTheTestServer() =>
        VisibilityAsync(server: true);

    [Fact]
    public Task TheKeysetPagesEveryRowOnceNewestFirstOnSqlite() =>
        KeysetAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheKeysetPagesEveryRowOnceNewestFirstOnTheTestServer() =>
        KeysetAsync(server: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheAccountStoreIsMergedWithOnePositionPerStoreOnSqlite(
        bool catalog
    ) => MergedAsync(server: false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheAccountStoreIsMergedWithOnePositionPerStoreOnTheTestServer() =>
        MergedAsync(server: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task MarkReadAndReadAllWriteInTheStoreThatHoldsTheRowOnSqlite(
        bool catalog
    ) => ReadsAsync(server: false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task MarkReadAndReadAllWriteInTheStoreThatHoldsTheRowOnTheTestServer() =>
        ReadsAsync(server: true);

    [Fact]
    public Task TwoHundredFiftySixGroupPairsAreOnePredicateOnSqlite() =>
        GroupPairsAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TwoHundredFiftySixGroupPairsAreOnePredicateOnTheTestServer() =>
        GroupPairsAsync(server: true);

    [Fact]
    public Task APageOf256GroupsCarriesTheReadFlagsOnSqlite() =>
        GroupReadFlagsAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task APageOf256GroupsCarriesTheReadFlagsOnTheTestServer() =>
        GroupReadFlagsAsync(server: true);

    [Fact]
    public Task PreferencesAndDigestSettingsAreStoredPerScopeOnSqlite() =>
        PreferencesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PreferencesAndDigestSettingsAreStoredPerScopeOnTheTestServer() =>
        PreferencesAsync(server: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheReaderIsResolvedBeforeAnyStoreOpens(bool catalog)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: catalog
        );
        var stranger = new ClaimsPrincipal(new ClaimsIdentity());

        foreach (
            Func<Task> call in new Func<Task>[]
            {
                () => fixture.Inbox.ListAsync(stranger, "a/1", null, 10),
                () => fixture.Inbox.UnreadAsync(stranger, "a/1"),
                () =>
                    fixture.Inbox.MarkReadAsync(
                        stranger,
                        "a/1",
                        Guid.NewGuid()
                    ),
                () => fixture.Inbox.ReadAllAsync(stranger, "a/1"),
                () => fixture.Inbox.PreferencesAsync(stranger, "a/1"),
                () =>
                    fixture.Inbox.SetDigestAsync(
                        stranger,
                        "a/1",
                        InboxDigestSettings.Default
                    ),
            }
        )
        {
            NotificationException error =
                await Assert.ThrowsAsync<NotificationException>(call);
            Assert.Equal(NotificationErrors.NotFound, error.Code);
        }
        Assert.Equal(0, fixture.Opened);

        // A known reader of a scope without a database never opens one either.
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "missing/1",
            Subject(1)
        );
        await Assert.ThrowsAsync<NotificationException>(() =>
            fixture.Inbox.ListAsync(reader, "missing/1", null, 10)
        );
        // Tasselli scopes are reached only through the merge.
        await Assert.ThrowsAsync<NotificationException>(() =>
            fixture.Inbox.ListAsync(
                reader,
                NotificationKeys.AccountScope,
                null,
                10
            )
        );
        Assert.Equal(0, fixture.Opened);
        Assert.Equal(1, fixture.Access.ReaderCalls - 6);
    }

    [Fact]
    public async Task AGroupRowInTheAccountScopeIsNeverVisible()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        long now = fixture.Clock.Now.UtcTicks;
        await using (DbContext context = fixture.Open(0))
        {
            // Written outside the writer, which refuses it.
            context
                .Set<NotificationRecord>()
                .Add(
                    new()
                    {
                        Id = Guid.NewGuid(),
                        Scope = NotificationKeys.AccountScope,
                        PublisherApp = "tasselli",
                        Type = SecurityType,
                        AudienceKind = InboxAudienceKind.Group,
                        AudienceKey = "staff",
                        SourceKey = "forged",
                        Mandatory = true,
                        CreatedUtcTicks = now,
                        ExpiresUtcTicks = now + TimeSpan.TicksPerDay,
                    }
                );
            await context.SaveChangesAsync();
        }
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1),
            null,
            new InboxGroup("staff", DateTimeOffset.UnixEpoch)
        );

        InboxPage page = await fixture.Inbox.ListAsync(reader, "a/1", null, 10);

        Assert.Empty(page.Items);
        Assert.Equal(0, page.Unread);
    }

    [Fact]
    public async Task UnreadIsCappedAt999()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        string key = NotificationSubjects.Key(Subject(1));
        long now = fixture.Clock.Now.UtcTicks;
        await using (DbContext context = fixture.Open(0))
        {
            context
                .Set<NotificationRecord>()
                .AddRange(
                    Enumerable
                        .Range(0, 1000)
                        .Select(index => new NotificationRecord
                        {
                            Id = Guid.NewGuid(),
                            Scope = "a/1",
                            PublisherApp = App,
                            Type = TicketType,
                            AudienceKind = InboxAudienceKind.Subject,
                            AudienceKey = key,
                            SourceKey = "s-" + index,
                            CreatedUtcTicks = now - index,
                            ExpiresUtcTicks = now + TimeSpan.TicksPerDay,
                        })
                );
            await context.SaveChangesAsync();
        }
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );

        InboxUnread unread = await fixture.Inbox.UnreadAsync(reader, "a/1");

        Assert.Equal(new InboxUnread(999, true), unread);
    }

    [Fact]
    public async Task MalformedCursorsAndLimitsAreInvalidSettings()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );

        foreach (
            (string? after, int limit) in new (string?, int)[]
            {
                (null, 0),
                (null, 51),
                ("not a cursor", 10),
                ("MTox", 10),
            }
        )
        {
            NotificationException error =
                await Assert.ThrowsAsync<NotificationException>(() =>
                    fixture.Inbox.ListAsync(reader, "a/1", after, limit)
                );
            Assert.Equal(NotificationErrors.InvalidSetting, error.Code);
        }
    }

    [Fact]
    public async Task MoreThan256GroupsIsAProductError()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1),
            null,
            [
                .. Enumerable
                    .Range(0, 257)
                    .Select(index => new InboxGroup(
                        "g" + index,
                        DateTimeOffset.UnixEpoch
                    )),
            ]
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Inbox.ListAsync(reader, "a/1", null, 10)
        );
    }

    private static async Task VisibilityAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        fixture.Directory.Locales[Subject(1)] = "it";
        fixture.Access.GroupLocales.Add("it");
        DateTimeOffset joined = fixture.Clock.Now;
        // Before the reader joined "staff": hidden.
        await fixture.PublishAsync(
            Publication("a/1", "early", InboxAudience.ForGroup("staff"))
        );
        fixture.Clock.Advance(Minute);
        await fixture.PublishAsync(
            Publication("a/1", "late", InboxAudience.ForGroup("staff"))
        );
        await fixture.PublishAsync(Publication("a/1", "mine"));
        await fixture.PublishAsync(
            Publication("a/1", "authored") with
            {
                Actor = Subject(1),
            }
        );
        await fixture.PublishAsync(
            Publication("a/1", "other", InboxAudience.ForSubject(Subject(2)))
        );
        await fixture.PublishAsync(Publication("a/2", "elsewhere"));
        await fixture.PublishAsync(
            Publication("a/1", "short") with
            {
                Lifetime = TimeSpan.FromDays(1),
            }
        );
        await fixture.PublishAsync(
            Publication("a/1", "mail-only", type: MailType) with
            {
                Params = default,
            }
        );
        await fixture.PublishAsync(
            Publication("a/1", "quiet", type: QuietType) with
            {
                Params = default,
            }
        );
        await fixture.PublishAsync(
            Publication("a/1", "muted-mandatory", type: MandatoryType) with
            {
                Params = default,
            }
        );
        await using (DbContext context = fixture.Open(0))
        {
            // A stored Off cannot mute a mandatory type.
            context
                .Set<NotificationPreferenceRecord>()
                .Add(
                    new()
                    {
                        SubjectKey = NotificationSubjects.Key(Subject(1)),
                        Scope = "a/1",
                        Type = MandatoryType,
                        Channel = InboxChannel.InApp,
                        Setting = InboxSetting.Off,
                    }
                );
            await context.SaveChangesAsync();
        }
        fixture.Clock.Advance(TimeSpan.FromDays(2));
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1),
            "it",
            new InboxGroup("staff", joined + TimeSpan.FromSeconds(1))
        );

        InboxPage page = await fixture.Inbox.ListAsync(reader, "a/1", null, 50);

        Assert.Equal(
            ["Chiuso", "Ticket per Ada", "Ticket per Ada"],
            page.Items.Select(item => item.Title).Order(StringComparer.Ordinal)
        );
        Assert.All(page.Items, item => Assert.Equal("it", item.Locale));
        Assert.Equal(3, page.Unread);
        Assert.Null(page.NextAfter);

        // Muting the regular type hides it; turning the quiet type on shows it.
        await fixture.Inbox.SetPreferenceAsync(
            reader,
            "a/1",
            TicketType,
            InboxChannel.InApp,
            InboxSetting.Off
        );
        await fixture.Inbox.SetPreferenceAsync(
            reader,
            "a/1",
            QuietType,
            InboxChannel.InApp,
            InboxSetting.On
        );
        page = await fixture.Inbox.ListAsync(reader, "a/1", null, 50);
        Assert.Equal(
            [MandatoryType, QuietType],
            page.Items.Select(item => item.Type).Order(StringComparer.Ordinal)
        );
    }

    private static async Task KeysetAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        // Five rows share one instant, so only the id breaks the tie.
        for (int index = 0; index < 7; index++)
        {
            if (index is 0 or 5 or 6)
            {
                fixture.Clock.Advance(Minute);
            }
            await fixture.PublishAsync(Publication("a/1", "s-" + index));
        }
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );

        var seen = new List<InboxItem>();
        string? after = null;
        int pages = 0;
        do
        {
            InboxPage page = await fixture.Inbox.ListAsync(
                reader,
                "a/1",
                after,
                3
            );
            seen.AddRange(page.Items);
            after = page.NextAfter;
            pages++;
        } while (after is not null && pages < 10);

        Assert.Equal(3, pages);
        Assert.Equal(7, seen.Select(item => item.Id).Distinct().Count());
        Assert.Equal(
            seen.Select(item => item.CreatedAt).OrderDescending(),
            seen.Select(item => item.CreatedAt)
        );
    }

    private static async Task MergedAsync(bool server, bool catalog = false)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server,
            tenants: true,
            catalog: catalog
        );
        ITasselliInboxPublisher tasselli =
            fixture.Services.GetRequiredService<ITasselliInboxPublisher>();
        for (int index = 0; index < 4; index++)
        {
            fixture.Clock.Advance(Minute);
            await fixture.PublishAsync(Publication("a/1", "p-" + index));
            fixture.Clock.Advance(Minute);
            await tasselli.PublishTasselliAndSaveAsync(
                Publication(
                    NotificationKeys.AccountScope,
                    "t-" + index,
                    type: SecurityType
                ) with
                {
                    PublisherApp = "tasselli",
                    Params = default,
                },
                default
            );
        }
        // Another scope in another database never shows.
        await fixture.PublishAsync(Publication("b/1", "elsewhere"));
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );

        var seen = new List<InboxItem>();
        string? after = null;
        do
        {
            InboxPage page = await fixture.Inbox.ListAsync(
                reader,
                "a/1",
                after,
                3
            );
            seen.AddRange(page.Items);
            after = page.NextAfter;
            Assert.Equal(8, page.Unread);
        } while (after is not null && seen.Count < 20);

        Assert.Equal(8, seen.Count);
        Assert.Equal(
            seen.Select(item => item.CreatedAt).OrderDescending(),
            seen.Select(item => item.CreatedAt)
        );
        Assert.Equal(4, seen.Count(item => item.Type == SecurityType));
        Assert.Equal(1, await fixture.CountAsync<NotificationRecord>(2));
    }

    private static async Task ReadsAsync(bool server, bool catalog = false)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server,
            tenants: true,
            catalog: catalog
        );
        ITasselliInboxPublisher tasselli =
            fixture.Services.GetRequiredService<ITasselliInboxPublisher>();
        InboxPublishResult product = await fixture.PublishAsync(
            Publication("a/1", "p-1")
        );
        fixture.Clock.Advance(Minute);
        InboxPublishResult account = await tasselli.PublishTasselliAndSaveAsync(
            Publication(
                NotificationKeys.AccountScope,
                "t-1",
                type: SecurityType
            ) with
            {
                PublisherApp = "tasselli",
                Params = default,
            },
            default
        );
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );
        ClaimsPrincipal elsewhere = fixture.Access.Reader(
            "ada",
            "b/1",
            Subject(1)
        );

        await fixture.Inbox.MarkReadAsync(
            reader,
            "a/1",
            account.NotificationId
        );
        await fixture.Inbox.MarkReadAsync(
            reader,
            "a/1",
            account.NotificationId
        );
        Assert.Equal(1, await fixture.CountAsync<NotificationReadRecord>(0));
        Assert.Equal(0, await fixture.CountAsync<NotificationReadRecord>(1));
        // An account item read in one scope is read in every scope.
        Assert.Equal(
            0,
            (await fixture.Inbox.UnreadAsync(elsewhere, "b/1")).Unread
        );
        await fixture.Inbox.MarkReadAsync(
            reader,
            "a/1",
            product.NotificationId
        );
        Assert.Equal(1, await fixture.CountAsync<NotificationReadRecord>(1));
        // A row of another scope is not visible here.
        NotificationException hidden =
            await Assert.ThrowsAsync<NotificationException>(() =>
                fixture.Inbox.MarkReadAsync(
                    elsewhere,
                    "b/1",
                    product.NotificationId
                )
            );
        Assert.Equal(NotificationErrors.NotFound, hidden.Code);

        fixture.Clock.Advance(Minute);
        await fixture.PublishAsync(Publication("a/1", "p-2"));
        fixture.Clock.Advance(Minute);
        await tasselli.PublishTasselliAndSaveAsync(
            Publication(
                NotificationKeys.AccountScope,
                "t-2",
                type: SecurityType
            ) with
            {
                PublisherApp = "tasselli",
                Params = default,
            },
            default
        );
        Assert.Equal(
            2,
            (await fixture.Inbox.UnreadAsync(reader, "a/1")).Unread
        );

        await fixture.Inbox.ReadAllAsync(reader, "a/1");
        await fixture.Inbox.ReadAllAsync(reader, "a/1");

        Assert.Equal(
            0,
            (await fixture.Inbox.UnreadAsync(reader, "a/1")).Unread
        );
        Assert.Equal(
            1,
            await fixture.CountAsync<NotificationReadMarkRecord>(0)
        );
        Assert.Equal(
            1,
            await fixture.CountAsync<NotificationReadMarkRecord>(1)
        );
        InboxPage page = await fixture.Inbox.ListAsync(reader, "a/1", null, 10);
        Assert.All(page.Items, item => Assert.True(item.Read));

        fixture.Clock.Advance(Minute);
        await fixture.PublishAsync(Publication("a/1", "p-3"));
        Assert.Equal(
            1,
            (await fixture.Inbox.UnreadAsync(reader, "a/1")).Unread
        );
    }

    private static async Task GroupPairsAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        DateTimeOffset start = fixture.Clock.Now;
        for (int index = 0; index < 256; index += 51)
        {
            fixture.Clock.Advance(Minute);
            await fixture.PublishAsync(
                Publication(
                    "a/1",
                    "g-" + index,
                    InboxAudience.ForGroup("group-" + index)
                )
            );
        }
        // Joined after the last publication: that group shows nothing.
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1),
            null,
            [
                .. Enumerable
                    .Range(0, 256)
                    .Select(index => new InboxGroup(
                        "group-" + index,
                        index == 255 ? start + TimeSpan.FromDays(1) : start
                    )),
            ]
        );

        InboxPage page = await fixture.Inbox.ListAsync(reader, "a/1", null, 50);

        Assert.Equal(5, page.Items.Length);
        Assert.Equal(
            5,
            (await fixture.Inbox.UnreadAsync(reader, "a/1")).Unread
        );
    }

    private static async Task GroupReadFlagsAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        DateTimeOffset start = fixture.Clock.Now;
        var ids = new List<Guid>();
        foreach (int index in new[] { 0, 90, 180, 255 })
        {
            fixture.Clock.Advance(Minute);
            ids.Add(
                (
                    await fixture.PublishAsync(
                        Publication(
                            "a/1",
                            "g-" + index,
                            InboxAudience.ForGroup("group-" + index)
                        )
                    )
                ).NotificationId
            );
        }
        InboxGroup[] groups =
        [
            .. Enumerable
                .Range(0, 256)
                .Select(index => new InboxGroup("group-" + index, start)),
        ];
        ClaimsPrincipal ada = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1),
            null,
            groups
        );
        ClaimsPrincipal bob = fixture.Access.Reader(
            "bob",
            "a/1",
            Subject(2),
            null,
            groups
        );
        await fixture.Inbox.MarkReadAsync(ada, "a/1", ids[0]);
        await fixture.Inbox.MarkReadAsync(ada, "a/1", ids[2]);
        await fixture.Inbox.MarkReadAsync(bob, "a/1", ids[1]);

        InboxPage page = await fixture.Inbox.ListAsync(ada, "a/1", null, 50);

        Assert.Equal(
            [(ids[3], false), (ids[2], true), (ids[1], false), (ids[0], true)],
            page.Items.Select(item => (item.Id, item.Read))
        );
        Assert.Equal(2, (await fixture.Inbox.UnreadAsync(ada, "a/1")).Unread);
    }

    private static async Task PreferencesAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );
        fixture.Access.VisibleTypes = [TicketType, MandatoryType, QuietType];

        InboxPreferences initial = await fixture.Inbox.PreferencesAsync(
            reader,
            "a/1"
        );
        Assert.Equal(InboxDigestSettings.Default, initial.Digest);
        Assert.Equal(
            [TicketType, MandatoryType, QuietType],
            initial.Types.Select(type => type.Type)
        );
        Assert.Equal(
            new InboxTypePreference(
                TicketType,
                null,
                false,
                InboxSetting.On,
                InboxSetting.Immediate
            ),
            initial.Types[0]
        );

        await fixture.Inbox.SetPreferenceAsync(
            reader,
            "a/1",
            TicketType,
            InboxChannel.Mail,
            InboxSetting.Daily
        );
        await fixture.Inbox.SetPreferenceAsync(
            reader,
            "a/1",
            TicketType,
            InboxChannel.Mail,
            InboxSetting.Weekly
        );
        await Expect(
            NotificationErrors.Mandatory,
            fixture.Inbox.SetPreferenceAsync(
                reader,
                "a/1",
                MandatoryType,
                InboxChannel.Mail,
                InboxSetting.Off
            )
        );
        await Expect(
            NotificationErrors.InvalidSetting,
            fixture.Inbox.SetPreferenceAsync(
                reader,
                "a/1",
                TicketType,
                InboxChannel.InApp,
                InboxSetting.Daily
            )
        );
        await Expect(
            NotificationErrors.NotFound,
            fixture.Inbox.SetPreferenceAsync(
                reader,
                "a/1",
                MailType,
                InboxChannel.Mail,
                InboxSetting.Off
            )
        );
        await Expect(
            NotificationErrors.NotFound,
            fixture.Inbox.SetPreferenceAsync(
                reader,
                "a/1",
                SecurityType,
                InboxChannel.InApp,
                InboxSetting.Off
            )
        );

        await fixture.Inbox.SetDigestAsync(reader, "a/1", new(true, 18, 5));
        await using (DbContext context = fixture.Open(0))
        {
            NotificationDigestSettingRecord row = await context
                .Set<NotificationDigestSettingRecord>()
                .SingleAsync();
            Assert.Null(row.EnabledChangedUtcTicks);
        }
        fixture.Clock.Advance(Minute);
        await fixture.Inbox.SetDigestAsync(reader, "a/1", new(false, 18, 5));
        await Expect(
            NotificationErrors.InvalidSetting,
            fixture.Inbox.SetDigestAsync(reader, "a/1", new(true, 24, 1))
        );
        await Expect(
            NotificationErrors.InvalidSetting,
            fixture.Inbox.SetDigestAsync(reader, "a/1", new(true, 8, 0))
        );

        InboxPreferences stored = await fixture.Inbox.PreferencesAsync(
            reader,
            "a/1"
        );
        Assert.Equal(new InboxDigestSettings(false, 18, 5), stored.Digest);
        Assert.Equal(InboxSetting.Weekly, stored.Types[0].Mail);
        await using (DbContext context = fixture.Open(0))
        {
            Assert.Equal(
                fixture.Clock.Now.UtcTicks,
                (
                    await context
                        .Set<NotificationDigestSettingRecord>()
                        .SingleAsync()
                ).EnabledChangedUtcTicks
            );
            Assert.Equal(
                1,
                await context.Set<NotificationPreferenceRecord>().CountAsync()
            );
        }
        // Another scope keeps its own settings.
        ClaimsPrincipal other = fixture.Access.Reader("ada", "a/2", Subject(1));
        Assert.Equal(
            InboxDigestSettings.Default,
            (await fixture.Inbox.PreferencesAsync(other, "a/2")).Digest
        );
    }

    private static async Task Expect(string code, Task call)
    {
        NotificationException error =
            await Assert.ThrowsAsync<NotificationException>(() => call);
        Assert.Equal(code, error.Code);
    }
}
