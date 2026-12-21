using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// Counts the commands of the fan-out and the inbox so a read that is not
// needed shows up as a failing number.
public sealed class NotificationQueryCountTests
{
    private static readonly TenantDatabase Database = new(0);

    [Fact]
    public async Task AMandatoryTypeReadsNeitherPreferencesNorDigestSettings()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(
            Publication("a/1", "s-1", type: MandatoryType)
        );
        fixture.Commands.Recording = true;

        await DrainAsync(fixture);

        Assert.Single(fixture.Outbox.Items);
        Assert.Empty(Reads(fixture, "notification_preferences"));
        Assert.Empty(Reads(fixture, "notification_digest_settings"));
    }

    [Fact]
    public async Task DigestSettingsAreReadOnlyForARecipientWhoWantsADigest()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1", type: MailType));
        fixture.Commands.Recording = true;

        await DrainAsync(fixture);

        Assert.Single(fixture.Outbox.Items);
        Assert.NotEmpty(Reads(fixture, "notification_preferences"));
        Assert.Empty(Reads(fixture, "notification_digest_settings"));
    }

    [Fact]
    public async Task ADigestRecipientStillReadsItsDigestSettings()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1", type: DigestType));
        fixture.Commands.Recording = true;

        await DrainAsync(fixture);

        Assert.NotEmpty(Reads(fixture, "notification_digest_settings"));
    }

    [Fact]
    public async Task ASingleSubjectFanOutCountsNoRecipientRows()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1", type: MailType));
        fixture.Commands.Recording = true;

        await DrainAsync(fixture);

        Assert.Empty(Counts(fixture));
    }

    [Fact]
    public async Task AGroupPageCountsTheRowsOutsideThePageOnce()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 5).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] =
                "u" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        await fixture.PublishAsync(
            Publication(
                "a/1",
                "s-1",
                InboxAudience.ForGroup("team"),
                type: MailType
            )
        );
        fixture.Commands.Recording = true;

        await DrainAsync(fixture);

        Assert.Equal(5, fixture.Outbox.Items.Count);
        Assert.Single(Counts(fixture));
    }

    [Fact]
    public async Task MarkReadIsOneReadAndOneInsert()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        InboxPublishResult published = await fixture.PublishAsync(
            Publication("a/1", "s-1")
        );
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );
        fixture.Commands.Recording = true;

        await fixture.Inbox.MarkReadAsync(
            reader,
            "a/1",
            published.NotificationId
        );

        // One read of visibility and the read row together, then the insert.
        Assert.Equal(2, fixture.Commands.Executed.Count);
        Assert.Equal(1, await fixture.CountAsync<NotificationReadRecord>(0));
    }

    [Fact]
    public async Task AListPageIsThreeCommandsWithTheReadFlagInThePageQuery()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        InboxPublishResult published = await fixture.PublishAsync(
            Publication("a/1", "s-1")
        );
        await fixture.PublishAsync(Publication("a/1", "s-2"));
        ClaimsPrincipal reader = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );
        await fixture.Inbox.MarkReadAsync(
            reader,
            "a/1",
            published.NotificationId
        );
        fixture.Commands.Recording = true;

        InboxPage page = await fixture.Inbox.ListAsync(reader, "a/1", null, 10);

        Assert.Equal(2, page.Items.Length);
        Assert.Single(page.Items, item => item.Read);
        Assert.Equal(3, fixture.Commands.Executed.Count);
    }

    [Fact]
    public async Task RetentionRunsNoChildDeletesWhenNothingExpiredAndPurgesReadRowsOncePerDay()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await fixture.PublishAsync(Publication("a/1", "s-1"));
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        fixture.Commands.Recording = true;

        await dispatcher.MaintainAsync(Database, default);

        Assert.DoesNotContain(fixture.Commands.Executed, command =>
            command.Text.StartsWith("DELETE", StringComparison.Ordinal)
            && command.Text.Contains(
                "notification_texts",
                StringComparison.Ordinal
            )
        );
        Assert.Contains(fixture.Commands.Executed, command =>
            command.Text.Contains(
                "notification_reads",
                StringComparison.Ordinal
            )
        );
        Assert.Equal(10, fixture.Commands.Executed.Count);
        while (fixture.Commands.Executed.TryDequeue(out _)) { }

        await dispatcher.MaintainAsync(Database, default);

        // The figure the guide gives for an idle database.
        Assert.Equal(8, fixture.Commands.Executed.Count);
        Assert.DoesNotContain(fixture.Commands.Executed, command =>
            command.Text.Contains(
                "notification_reads",
                StringComparison.Ordinal
            )
        );
        fixture.Clock.Advance(TimeSpan.FromDays(1) + TimeSpan.FromMinutes(1));
        await dispatcher.MaintainAsync(Database, default);
        Assert.Contains(fixture.Commands.Executed, command =>
            command.Text.Contains(
                "notification_reads",
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task AFailedReadPurgeIsRetriedAtTheNextMaintenance()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        int purges = 0;
        fixture.Commands.AfterReader = command =>
            command.CommandText.Contains(
                "notification_reads",
                StringComparison.Ordinal
            )
            && ++purges == 1
                ? throw new TimeoutException()
                : Task.CompletedTask;

        await Assert.ThrowsAsync<TimeoutException>(() =>
            dispatcher.MaintainAsync(Database, default)
        );
        await dispatcher.MaintainAsync(Database, default);
        Assert.Equal(2, purges);

        // The retry succeeded, so the day starts there.
        await dispatcher.MaintainAsync(Database, default);
        Assert.Equal(2, purges);
    }

    [Fact]
    public async Task TheCatalogCacheIsBoundedAndKeepsTheEntriesInUse()
    {
        var catalog = new NotificationStoreFixture.FakeCatalog();
        var clock = new NotificationStoreFixture.ManualClock();
        var cache = new NotificationCatalogCache(
            catalog,
            Microsoft.Extensions.Options.Options.Create(
                new NotificationOptions
                {
                    CatalogCacheDuration = TimeSpan.FromHours(1),
                }
            ),
            clock,
            Microsoft
                .Extensions
                .Logging
                .Abstractions
                .NullLogger<NotificationCatalogCache>
                .Instance
        );
        await cache.ReadAsync("hot", null, "en", default);
        for (
            int tenant = 0;
            tenant < NotificationCatalogCache.MaximumEntries + 50;
            tenant++
        )
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            await cache.ReadAsync("hot", null, "en", default);
            await cache.ReadAsync("app", "t" + tenant, "en", default);
        }

        Assert.True(cache.Count <= NotificationCatalogCache.MaximumEntries);
        int reads = catalog.Reads;
        await cache.ReadAsync("hot", null, "en", default);
        Assert.Equal(reads, catalog.Reads);
        await cache.ReadAsync("app", "t0", "en", default);
        Assert.Equal(reads + 1, catalog.Reads);
    }

    [Fact]
    public async Task TheCatalogCacheDropsTheLeastRecentlyUsedEntryFirst()
    {
        var catalog = new NotificationStoreFixture.FakeCatalog();
        var clock = new NotificationStoreFixture.ManualClock();
        var cache = new NotificationCatalogCache(
            catalog,
            Microsoft.Extensions.Options.Options.Create(
                new NotificationOptions
                {
                    CatalogCacheDuration = TimeSpan.FromHours(1),
                }
            ),
            clock,
            Microsoft
                .Extensions
                .Logging
                .Abstractions
                .NullLogger<NotificationCatalogCache>
                .Instance
        );
        async Task ReadAsync(int tenant)
        {
            clock.Advance(TimeSpan.FromMilliseconds(100));
            await cache.ReadAsync("app", "t" + tenant, "en", default);
        }
        // All within the idle limit, so only the order of use decides.
        for (
            int tenant = 0;
            tenant < NotificationCatalogCache.MaximumEntries;
            tenant++
        )
        {
            await ReadAsync(tenant);
        }
        await ReadAsync(0);

        await ReadAsync(NotificationCatalogCache.MaximumEntries);

        int reads = catalog.Reads;
        await ReadAsync(0);
        await ReadAsync(2);
        Assert.Equal(reads, catalog.Reads);
        await ReadAsync(1);
        Assert.Equal(reads + 1, catalog.Reads);
    }

    [Fact]
    public void PaddedListsGrowToThePowerOfTwoByRepeatingTheLastItem()
    {
        Assert.Equal([1], EfNotificationInbox.Padded([1]));
        int[] many = [.. Enumerable.Range(0, 300)];
        Assert.Same(many, EfNotificationInbox.Padded(many));
        Assert.Equal([1, 2], EfNotificationInbox.Padded([1, 2]));
        Assert.Equal([1, 2, 3, 3], EfNotificationInbox.Padded([1, 2, 3]));
        Assert.Equal(
            [1, 2, 3, 4, 5, 5, 5, 5],
            EfNotificationInbox.Padded([1, 2, 3, 4, 5])
        );
        Assert.Empty(EfNotificationInbox.Padded<int>([]));
    }

    [Fact]
    public async Task DifferentRecipientCountsShareOneQueryShape()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        foreach (int count in new[] { 5, 6, 7, 8 })
        {
            string key = "g" + count;
            AuthenticationSubject[] members =
            [
                .. Enumerable.Range(1, count).Select(Subject),
            ];
            fixture.Access.Members[key] = members;
            foreach (AuthenticationSubject member in members)
            {
                fixture.Directory.Addresses[member] =
                    "u" + member.UserId.ToString("N")[..8] + "@example.com";
            }
        }
        fixture.Commands.Recording = true;
        foreach (int count in new[] { 5, 6, 7, 8 })
        {
            await fixture.PublishAsync(
                Publication(
                    "a/1",
                    "s-" + count,
                    InboxAudience.ForGroup("g" + count),
                    type: MailType
                )
            );
        }

        await DrainAsync(fixture);

        string[] shapes =
        [
            .. Reads(fixture, "notification_preferences")
                .Distinct(StringComparer.Ordinal),
        ];
        Assert.Single(shapes);
    }

    [Fact]
    public Task TwoDispatchersClaimEveryDigestOnceOnSqlite() =>
        TwoDispatchersAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TwoDispatchersClaimEveryDigestOnceOnTheTestServer() =>
        TwoDispatchersAsync(server: true);

    [Fact]
    public async Task ADigestBatchReadsItsCandidatesOnce()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await using (DbContext context = fixture.Open(0))
        {
            for (int number = 1; number <= 5; number++)
            {
                AuthenticationSubject subject = Subject(number);
                context.Add(
                    new NotificationDigestRecord
                    {
                        Id = Guid.NewGuid(),
                        SubjectKey = NotificationSubjects.Key(subject),
                        Scope = "a/1",
                        PeriodKey = "d:2026-12-03",
                        DueUtcTicks = fixture.Clock.Now.UtcTicks - number,
                        State = NotificationDigestState.Pending,
                        SubjectAuthority = subject.Authority,
                        SubjectUserId = subject.UserId,
                    }
                );
            }
            await context.SaveChangesAsync();
        }
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        fixture.Commands.Recording = true;

        Assert.Equal(5, await dispatcher.SendDigestsAsync(Database, default));

        Assert.Single(Reads(fixture, "notification_digests"), text =>
            text.Contains("ORDER BY", StringComparison.Ordinal)
            && !text.Contains("Attempts", StringComparison.Ordinal)
        );
    }

    private static async Task TwoDispatchersAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        await using (DbContext context = fixture.Open(0))
        {
            for (int number = 1; number <= 45; number++)
            {
                AuthenticationSubject subject = Subject(number);
                context.Add(
                    new NotificationDigestRecord
                    {
                        Id = Guid.NewGuid(),
                        SubjectKey = NotificationSubjects.Key(subject),
                        Scope = "a/1",
                        PeriodKey = "d:2026-12-03",
                        DueUtcTicks = fixture.Clock.Now.UtcTicks - number,
                        State = NotificationDigestState.Pending,
                        SubjectAuthority = subject.Authority,
                        SubjectUserId = subject.UserId,
                    }
                );
            }
            await context.SaveChangesAsync();
        }
        using IHost other = fixture.Build();
        NotificationDispatcher[] dispatchers =
        [
            fixture.Services.GetRequiredService<NotificationDispatcher>(),
            other.Services.GetRequiredService<NotificationDispatcher>(),
        ];

        int claimed = 0;
        for (int round = 0; round < 3; round++)
        {
            int[] counts = await Task.WhenAll(
                dispatchers.Select(dispatcher =>
                    Task.Run(() =>
                        dispatcher.SendDigestsAsync(Database, default)
                    )
                )
            );
            claimed += counts.Sum();
        }

        // Each digest is claimed by exactly one dispatcher; an attempt is
        // counted once per claim.
        await using DbContext check = fixture.Open(0);
        NotificationDigestRecord[] rows = await check
            .Set<NotificationDigestRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        Assert.Equal(45, rows.Length);
        Assert.All(rows, row =>
            Assert.NotEqual(NotificationDigestState.Pending, row.State)
        );
        Assert.Equal(45, claimed);
        Assert.All(rows, row => Assert.Equal(1, row.Attempts));
    }

    private static string[] Counts(NotificationStoreFixture fixture) =>
        [
            .. Reads(fixture, "notification_recipients")
                .Where(text =>
                    text.Contains("COUNT(", StringComparison.Ordinal)
                ),
        ];

    private static string[] Reads(
        NotificationStoreFixture fixture,
        string table
    ) =>
        [
            .. fixture
                .Commands.Executed.Select(command => command.Text)
                .Where(text =>
                    text.Contains(table, StringComparison.Ordinal)
                    && text.TrimStart()
                        .StartsWith("SELECT", StringComparison.Ordinal)
                ),
        ];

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
