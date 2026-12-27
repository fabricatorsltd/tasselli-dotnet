using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

public sealed class NotificationDigestTests
{
    private const string Tomorrow = "d:2026-12-04";
    private static readonly TenantDatabase Database = new(0);

    [Fact]
    public async Task ADigestSendsTheUnreadLiveItemsAndEndsEveryRow()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            dispatch: options =>
                options.PublicOrigin = "https://app.example.com"
        );
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        fixture.Directory.Locales[Subject(1)] = "it";
        for (int number = 1; number <= 3; number++)
        {
            await fixture.PublishAsync(
                Publication("a/1", "s-" + number, type: DigestType) with
                {
                    Link = "/tickets/" + number,
                }
            );
            fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        }
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await DrainAsync(dispatcher);
        NotificationDigestRecord pending = Assert.Single(
            await Digests(fixture)
        );
        Assert.Equal(NotificationDigestState.Pending, pending.State);
        Assert.Equal(3, pending.ItemCount);
        Assert.Equal(Tomorrow, pending.PeriodKey);
        Assert.Equal(Subject(1).UserId, pending.SubjectUserId);
        Assert.Empty(fixture.Outbox.Items);
        await using (DbContext context = fixture.Open(0))
        {
            // s-1 read, s-2 expired before the send.
            Guid[] ids = await context
                .Set<NotificationRecord>()
                .OrderBy(row => row.SourceKey)
                .Select(row => row.Id)
                .ToArrayAsync();
            context.Add(
                new NotificationReadRecord
                {
                    SubjectKey = Key(Subject(1)),
                    NotificationId = ids[0],
                }
            );
            await context.SaveChangesAsync();
            await context
                .Set<NotificationRecord>()
                .Where(row => row.Id == ids[1])
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.ExpiresUtcTicks,
                        fixture.Clock.Now.AddHours(1).UtcTicks
                    )
                );
        }

        fixture.Clock.Now = new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero);
        await DrainAsync(dispatcher);

        MailOutboxItem mail = Assert.Single(fixture.Outbox.Items);
        NotificationDigestRecord done = Assert.Single(await Digests(fixture));
        Assert.Equal(NotificationMailTemplates.DigestKey, mail.TemplateKey);
        Assert.Equal("td:" + done.Id.ToString("N"), mail.DeduplicationKey);
        Assert.Equal("ada@example.com", mail.Recipient);
        Assert.Equal(Subject(1), mail.Subject);
        Assert.Equal("it", mail.Locale);
        Assert.Equal(1, mail.Model.GetProperty("Count").GetInt32());
        Assert.Equal(0, mail.Model.GetProperty("More").GetInt32());
        System.Text.Json.JsonElement item = Assert.Single(
            mail.Model.GetProperty("Items").EnumerateArray()
        );
        Assert.Equal("Chiuso", item.GetProperty("Title").GetString());
        Assert.Equal(
            "https://app.example.com/tickets/3",
            item.GetProperty("Link").GetString()
        );
        Assert.Equal(NotificationDigestState.Done, done.State);
        Assert.NotNull(done.MailItemId);
        Assert.Null(done.LeaseToken);
        Assert.Null(done.SubjectAuthority);
        Assert.Null(done.SubjectUserId);
        NotificationRecipientRecord[] rows = await Recipients(fixture);
        Assert.Single(rows, row =>
            row.State == NotificationRecipientState.Done
            && row.MailItemId == done.MailItemId
        );
        // The read item is Skipped; the expired one was left out of the mail
        // and the same pass's retention then purged its rows.
        Assert.Equal(2, rows.Length);
        Assert.Single(rows, row =>
            row.State == NotificationRecipientState.Skipped
        );
    }

    [Fact]
    public async Task ADigestWithNothingVisibleLeftIsSkipped()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1", type: DigestType));
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await DrainAsync(dispatcher);
        fixture.Access.HiddenItems = true;

        fixture.Clock.Now = new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero);
        await DrainAsync(dispatcher);

        Assert.Empty(fixture.Outbox.Items);
        Assert.Equal(
            NotificationDigestState.Skipped,
            Assert.Single(await Digests(fixture)).State
        );
        Assert.Equal(
            NotificationRecipientState.Skipped,
            Assert.Single(await Recipients(fixture)).State
        );
    }

    [Fact]
    public async Task ATypeTurnedOffSinceIsLeftOutOfTheDigest()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1", type: DigestType));
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await DrainAsync(dispatcher);
        await using (DbContext context = fixture.Open(0))
        {
            context.Add(
                new NotificationPreferenceRecord
                {
                    SubjectKey = Key(Subject(1)),
                    Scope = "a/1",
                    Type = DigestType,
                    Channel = InboxChannel.Mail,
                    Setting = InboxSetting.Off,
                }
            );
            await context.SaveChangesAsync();
        }

        fixture.Clock.Now = new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero);
        await DrainAsync(dispatcher);

        Assert.Empty(fixture.Outbox.Items);
        Assert.Equal(
            NotificationDigestState.Skipped,
            Assert.Single(await Digests(fixture)).State
        );
    }

    [Fact]
    public async Task TheProductDecidesADigestItemByWhatItIsAbout()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            extra: services =>
                services.AddSingleton<IInboxAccess, AccessBySource>()
        );
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(
            Publication("a/1", "closed", type: DigestType)
        );
        await fixture.PublishAsync(
            Publication("a/1", "open", type: DigestType)
        );
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await DrainAsync(dispatcher);

        fixture.Clock.Now = new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero);
        await DrainAsync(dispatcher);

        Assert.Single(fixture.Outbox.Items);
        Assert.Equal(
            [
                NotificationRecipientState.Done,
                NotificationRecipientState.Skipped,
            ],
            (await Recipients(fixture)).Select(row => row.State).Order()
        );
    }

    [Fact]
    public async Task ADigestShowsFiftyItemsAndCountsTheRest()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        for (int number = 1; number <= 53; number++)
        {
            await fixture.PublishAsync(
                Publication("a/1", "s-" + number, type: DigestType)
            );
        }
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await DrainAsync(dispatcher);

        fixture.Clock.Now = new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero);
        await DrainAsync(dispatcher);

        MailOutboxItem mail = Assert.Single(fixture.Outbox.Items);
        Assert.Equal(53, mail.Model.GetProperty("Count").GetInt32());
        Assert.Equal(3, mail.Model.GetProperty("More").GetInt32());
        Assert.Equal(50, mail.Model.GetProperty("Items").GetArrayLength());
        Assert.All(await Recipients(fixture), row =>
            Assert.Equal(NotificationRecipientState.Done, row.State)
        );
    }

    [Fact]
    public async Task AnItemWithoutTextIsLeftOutOfTheCounts()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1", type: DigestType));
        await fixture.PublishAsync(Publication("a/1", "s-2", type: DigestType));
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await DrainAsync(dispatcher);
        await using (DbContext context = fixture.Open(0))
        {
            Guid first = await context
                .Set<NotificationRecord>()
                .Where(row => row.SourceKey == "s-1")
                .Select(row => row.Id)
                .SingleAsync();
            await context
                .Set<NotificationTextRecord>()
                .Where(row => row.NotificationId == first)
                .ExecuteDeleteAsync();
        }

        fixture.Clock.Now = new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero);
        await DrainAsync(dispatcher);

        MailOutboxItem mail = Assert.Single(fixture.Outbox.Items);
        Assert.Equal(1, mail.Model.GetProperty("Count").GetInt32());
        Assert.Equal(1, mail.Model.GetProperty("Items").GetArrayLength());
        NotificationRecipientRecord[] rows = await Recipients(fixture);
        Assert.Single(rows, row =>
            row.State == NotificationRecipientState.Done
        );
        Assert.Single(rows, row =>
            row.State == NotificationRecipientState.Skipped
        );
    }

    [Fact]
    public async Task AttachesAndInsertsRunInAscendingSubjectKeyOrder()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        AuthenticationSubject[] members =
        [
            .. Enumerable
                .Range(1, 12)
                .Select(Subject)
                .OrderByDescending(Key, StringComparer.Ordinal),
        ];
        fixture.Access.Members["team"] = members;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] =
                "a" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        await fixture.PublishAsync(
            Publication(
                "a/1",
                "s-1",
                InboxAudience.ForGroup("team"),
                DigestType
            )
        );
        fixture.Commands.Recording = true;

        await DrainAsync(Dispatcher(fixture));

        fixture.Commands.Recording = false;
        Dictionary<Guid, string> keys = (await Digests(fixture)).ToDictionary(
            row => row.Id,
            row => row.SubjectKey
        );
        (string Text, object?[] Values)[] commands =
        [
            .. fixture.Commands.Executed,
        ];
        string[] inserted =
        [
            .. commands
                .Where(command => IsDigestInsert(command.Text))
                .SelectMany(command =>
                    command
                        .Values.OfType<string>()
                        .Where(value => keys.ContainsValue(value))
                ),
        ];
        string[] attached =
        [
            .. commands
                .Where(command =>
                    command.Text.StartsWith("UPDATE", StringComparison.Ordinal)
                    && command.Text.Contains(
                        "notification_digests",
                        StringComparison.Ordinal
                    )
                    && command.Text.Contains(
                        "ItemCount",
                        StringComparison.Ordinal
                    )
                )
                .Select(command =>
                    keys[
                        command
                            .Values.Select(AsGuid)
                            .OfType<Guid>()
                            .Single(keys.ContainsKey)
                    ]
                ),
        ];
        string[] sorted =
        [
            .. members.Select(Key).Order(StringComparer.Ordinal),
        ];
        Assert.Equal(sorted, inserted);
        Assert.Equal(sorted, attached);
    }

    [Fact]
    public async Task AClaimedOrFinishedPeriodRollsOverThenMailsAtOnce()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Access.Members["team"] = [Subject(1), Subject(2)];
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        fixture.Directory.Addresses[Subject(2)] = "bob@example.com";
        long later = fixture.Clock.Now.AddDays(1).UtcTicks;
        await using (DbContext context = fixture.Open(0))
        {
            // Subject 1: tomorrow is finished. Subject 2: tomorrow is
            // claimed and the two periods after it are finished.
            context.Add(
                Digest(
                    Subject(1),
                    Tomorrow,
                    later,
                    NotificationDigestState.Done
                )
            );
            context.Add(
                Digest(
                    Subject(2),
                    Tomorrow,
                    later,
                    NotificationDigestState.Leased
                )
            );
            context.Add(
                Digest(
                    Subject(2),
                    "d:2026-12-05",
                    later,
                    NotificationDigestState.Done
                )
            );
            context.Add(
                Digest(
                    Subject(2),
                    "d:2026-12-06",
                    later,
                    NotificationDigestState.Skipped
                )
            );
            await context.SaveChangesAsync();
        }
        await fixture.PublishAsync(
            Publication(
                "a/1",
                "s-1",
                InboxAudience.ForGroup("team"),
                DigestType
            )
        );

        await DrainAsync(Dispatcher(fixture));

        NotificationDigestRecord[] digests = await Digests(fixture);
        NotificationDigestRecord next = Assert.Single(digests, row =>
            row.State == NotificationDigestState.Pending
        );
        Assert.Equal(Key(Subject(1)), next.SubjectKey);
        Assert.Equal("d:2026-12-05", next.PeriodKey);
        Assert.Equal(
            new DateTimeOffset(2026, 12, 5, 8, 0, 0, TimeSpan.Zero).UtcTicks,
            next.DueUtcTicks
        );
        Assert.Equal(1, next.ItemCount);
        Assert.All(digests.Where(row => row.Id != next.Id), row =>
            Assert.Equal(0, row.ItemCount)
        );
        NotificationRecipientRecord[] rows = await Recipients(fixture);
        Assert.Single(rows, row =>
            row.SubjectKey == Key(Subject(1))
            && row.Mode == NotificationRecipientMode.Digest
            && row.DigestId == next.Id
            && row.State == NotificationRecipientState.Pending
        );
        NotificationRecipientRecord immediate = Assert.Single(rows, row =>
            row.SubjectKey == Key(Subject(2))
        );
        Assert.Equal(NotificationRecipientMode.Immediate, immediate.Mode);
        Assert.Equal(NotificationRecipientState.Done, immediate.State);
        Assert.Null(immediate.DigestId);
        MailOutboxItem mail = Assert.Single(fixture.Outbox.Items);
        Assert.Equal(
            NotificationMailTemplates.NotificationKey,
            mail.TemplateKey
        );
        Assert.Equal("bob@example.com", mail.Recipient);
    }

    [Fact]
    public async Task AClaimSeesEarlierAttachesAndNoneAfterIt()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await using (DbContext context = fixture.Open(0))
        {
            // Tomorrow's digest kept the due instant of an earlier hour, so
            // it is due while fan-outs still attach to it.
            context.Add(
                Digest(
                    Subject(1),
                    Tomorrow,
                    fixture.Clock.Now.UtcTicks,
                    NotificationDigestState.Pending
                )
            );
            await context.SaveChangesAsync();
        }
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await fixture.PublishAsync(Publication("a/1", "s-1", type: DigestType));
        await FanOutAsync(dispatcher);
        NotificationDispatcher.DigestLease lease;
        await using (DbContext context = fixture.Open(0))
        {
            lease = (await dispatcher.ClaimDigestAsync(context, default))!;
        }
        Assert.NotNull(lease);

        await fixture.PublishAsync(Publication("a/1", "s-2", type: DigestType));
        await FanOutAsync(dispatcher);
        await using (DbContext context = fixture.Open(0))
        {
            await dispatcher.SendDigestAsync(
                fixture.Services,
                context,
                0,
                lease,
                default
            );
        }

        MailOutboxItem mail = Assert.Single(fixture.Outbox.Items);
        Assert.Equal(1, mail.Model.GetProperty("Count").GetInt32());
        NotificationDigestRecord[] digests = await Digests(fixture);
        NotificationDigestRecord sent = Assert.Single(digests, row =>
            row.Id == lease.Id
        );
        NotificationDigestRecord rolled = Assert.Single(digests, row =>
            row.Id != lease.Id
        );
        Assert.Equal(NotificationDigestState.Done, sent.State);
        Assert.Equal(1, sent.ItemCount);
        Assert.Equal(NotificationDigestState.Pending, rolled.State);
        Assert.Equal("d:2026-12-05", rolled.PeriodKey);
        Assert.Equal(1, rolled.ItemCount);
        NotificationRecipientRecord[] rows = await Recipients(fixture);
        Assert.Single(rows, row =>
            row.DigestId == sent.Id
            && row.State == NotificationRecipientState.Done
        );
        Assert.Single(rows, row =>
            row.DigestId == rolled.Id
            && row.State == NotificationRecipientState.Pending
        );
    }

    [Fact]
    public async Task ADigestFailsAfterSixAttemptsAndSkipsItsRows()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1", type: DigestType));
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await DrainAsync(dispatcher);
        fixture.Clock.Now = new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero);
        await using (DbContext context = fixture.Open(0))
        {
            await context
                .Set<NotificationDigestRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            NotificationDigestState.Leased
                        )
                        .SetProperty(row => row.LeaseToken, Guid.NewGuid())
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            fixture.Clock.Now.UtcTicks
                        )
                        .SetProperty(
                            row => row.Attempts,
                            NotificationDispatcher.MaxAttempts
                        )
                );
        }

        await DrainAsync(dispatcher);

        Assert.Empty(fixture.Outbox.Items);
        NotificationDigestRecord digest = Assert.Single(await Digests(fixture));
        Assert.Equal(NotificationDigestState.Failed, digest.State);
        Assert.Equal("Notifications.Attempts", digest.LastError);
        Assert.Null(digest.SubjectUserId);
        Assert.Equal(
            NotificationRecipientState.Skipped,
            Assert.Single(await Recipients(fixture)).State
        );
    }

    [Fact]
    public async Task ReplayRuleSurvivesAnHourEditAfterTheMail()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        System.Security.Claims.ClaimsPrincipal ada = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );
        await fixture.Inbox.SetDigestAsync(ada, "a/1", new(false, 8, 1));
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await fixture.Inbox.SetDigestAsync(ada, "a/1", new(true, 8, 1));
        long switched = (await Setting(fixture)).EnabledChangedUtcTicks!.Value;
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await fixture.PublishAsync(Publication("a/1", "s-1", type: DigestType));
        await DrainAsync(dispatcher);
        fixture.Clock.Now = new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero);
        await DrainAsync(dispatcher);
        Assert.Single(fixture.Outbox.Items);
        await fixture.PublishAsync(Publication("a/1", "s-2", type: DigestType));
        await DrainAsync(dispatcher);
        NotificationDigestRecord waiting = Assert.Single(
            await Digests(fixture),
            row => row.State == NotificationDigestState.Pending
        );

        // The hour moves after the mail: the switch tick that digest
        // unsubscribe tokens are checked against does not.
        fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        await fixture.Inbox.SetDigestAsync(ada, "a/1", new(true, 20, 1));
        NotificationDigestSettingRecord edited = await Setting(fixture);
        Assert.Equal(switched, edited.EnabledChangedUtcTicks);
        Assert.Equal(fixture.Clock.Now.UtcTicks, edited.UpdatedUtcTicks);

        // The next attach uses 20:00: today's period is the digest already
        // sent, so the item rolls over to tomorrow's Pending digest, which
        // keeps its 08:00 due instant.
        await fixture.PublishAsync(Publication("a/1", "s-3", type: DigestType));
        await DrainAsync(dispatcher);
        NotificationDigestRecord[] digests = await Digests(fixture);
        Assert.Equal(2, digests.Length);
        NotificationDigestRecord kept = Assert.Single(digests, row =>
            row.Id == waiting.Id
        );
        Assert.Equal(waiting.DueUtcTicks, kept.DueUtcTicks);
        Assert.Equal("d:2026-12-05", kept.PeriodKey);
        Assert.Equal(2, kept.ItemCount);
        Assert.Single(fixture.Outbox.Items);
    }

    [Fact]
    public async Task ANewPeriodAfterTheEditUsesTheNewHour()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        System.Security.Claims.ClaimsPrincipal ada = fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );
        await fixture.Inbox.SetDigestAsync(ada, "a/1", new(true, 20, 1));

        await fixture.PublishAsync(Publication("a/1", "s-1", type: DigestType));
        await DrainAsync(Dispatcher(fixture));

        NotificationDigestRecord digest = Assert.Single(await Digests(fixture));
        Assert.Equal("d:2026-12-03", digest.PeriodKey);
        Assert.Equal(
            new DateTimeOffset(2026, 12, 3, 20, 0, 0, TimeSpan.Zero).UtcTicks,
            digest.DueUtcTicks
        );
    }

    [Fact]
    public void DaylightSavingGapsMoveOnAndOverlapsTakeTheFirst()
    {
        var rome = TimeZoneInfo.FindSystemTimeZoneById("Europe/Rome");
        var two = new InboxDigestSettings(true, 2, 1);

        // 02:00 does not exist on 2027-03-28: the next valid minute is 03:00
        // summer time.
        Assert.Equal(
            new NotificationDispatcher.DigestSlot(
                new(2027, 3, 28, 1, 0, 0, TimeSpan.Zero),
                "d:2027-03-28"
            ),
            NotificationDispatcher.DigestPeriod(
                rome,
                InboxSetting.Daily,
                two,
                new(2027, 3, 27, 12, 0, 0, TimeSpan.Zero)
            )
        );
        // 02:00 happens twice on 2026-10-25: the first is summer time.
        Assert.Equal(
            new NotificationDispatcher.DigestSlot(
                new(2026, 10, 25, 0, 0, 0, TimeSpan.Zero),
                "d:2026-10-25"
            ),
            NotificationDispatcher.DigestPeriod(
                rome,
                InboxSetting.Daily,
                two,
                new(2026, 10, 24, 12, 0, 0, TimeSpan.Zero)
            )
        );
        // Past the first 02:00, the next is the following day's.
        Assert.Equal(
            new NotificationDispatcher.DigestSlot(
                new(2026, 10, 26, 1, 0, 0, TimeSpan.Zero),
                "d:2026-10-26"
            ),
            NotificationDispatcher.DigestPeriod(
                rome,
                InboxSetting.Daily,
                two,
                new(2026, 10, 25, 0, 30, 0, TimeSpan.Zero)
            )
        );
    }

    [Fact]
    public void WeeklyDigestsFollowIsoWeekdaysAndWeeks()
    {
        TimeZoneInfo utc = TimeZoneInfo.Utc;
        var monday = new DateTimeOffset(2026, 12, 7, 9, 0, 0, TimeSpan.Zero);

        // 7 is Sunday, at the end of the ISO week.
        Assert.Equal(
            new NotificationDispatcher.DigestSlot(
                new(2026, 12, 13, 8, 0, 0, TimeSpan.Zero),
                "w:2026-W50"
            ),
            NotificationDispatcher.DigestPeriod(
                utc,
                InboxSetting.Weekly,
                new(true, 8, 7),
                monday
            )
        );
        // 1 is Monday: before the hour it is today, after it next week.
        Assert.Equal(
            new NotificationDispatcher.DigestSlot(
                new(2026, 12, 7, 8, 0, 0, TimeSpan.Zero),
                "w:2026-W50"
            ),
            NotificationDispatcher.DigestPeriod(
                utc,
                InboxSetting.Weekly,
                new(true, 8, 1),
                monday.AddHours(-2)
            )
        );
        Assert.Equal(
            new NotificationDispatcher.DigestSlot(
                new(2026, 12, 14, 8, 0, 0, TimeSpan.Zero),
                "w:2026-W51"
            ),
            NotificationDispatcher.DigestPeriod(
                utc,
                InboxSetting.Weekly,
                new(true, 8, 1),
                monday
            )
        );
        // Friday 2027-01-01 belongs to the ISO year 2026.
        Assert.Equal(
            new NotificationDispatcher.DigestSlot(
                new(2027, 1, 1, 8, 0, 0, TimeSpan.Zero),
                "w:2026-W53"
            ),
            NotificationDispatcher.DigestPeriod(
                utc,
                InboxSetting.Weekly,
                new(true, 8, 5),
                new(2026, 12, 31, 12, 0, 0, TimeSpan.Zero)
            )
        );
    }

    [Fact]
    public Task TwoFanOutsCreateOneDigestPerSubject() =>
        TwoFanOutsCreateOneDigestPerSubjectAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TwoFanOutsCreateOneDigestPerSubjectOnTheTestServer() =>
        TwoFanOutsCreateOneDigestPerSubjectAsync(server: true);

    [Fact]
    public Task AttachesWhileTwoDispatchersClaimLeaveNoRowBehind() =>
        AttachesWhileTwoDispatchersClaimAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task AttachesWhileTwoDispatchersClaimLeaveNoRowBehindOnTheTestServer() =>
        AttachesWhileTwoDispatchersClaimAsync(server: true);

    // A concurrent insert of the same digest key between the read and the
    // insert of transaction A: the failed insert is rolled back to its
    // savepoint and the committed row is read, and the page goes on in the
    // same transaction (PostgreSQL would refuse every later statement).
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ASavepointKeepsTransactionAUsableAfterAConcurrentInsert()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server: true
        );
        fixture.Access.Members["team"] = [Subject(1), Subject(2)];
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        fixture.Directory.Addresses[Subject(2)] = "bob@example.com";
        await fixture.PublishAsync(
            Publication(
                "a/1",
                "s-1",
                InboxAudience.ForGroup("team"),
                DigestType
            )
        );
        NotificationDigestRecord racing = Digest(
            Subject(1),
            Tomorrow,
            new DateTimeOffset(2026, 12, 4, 8, 0, 0, TimeSpan.Zero).UtcTicks,
            NotificationDigestState.Pending
        );
        int fired = 0;
        fixture.Commands.AfterReader = async command =>
        {
            if (
                IsDigestQuery(command.CommandText)
                && Interlocked.Exchange(ref fired, 1) == 0
            )
            {
                await using DbContext other = fixture.Open(0);
                other.Add(racing);
                await other.SaveChangesAsync();
            }
        };
        fixture.Commands.Recording = true;

        await DrainAsync(Dispatcher(fixture));

        fixture.Commands.Recording = false;
        Assert.Equal(1, fired);
        Assert.Contains(fixture.Commands.Failed, IsDigestInsert);
        NotificationDigestRecord[] digests = await Digests(fixture);
        Assert.Equal(2, digests.Length);
        Assert.All(digests, row => Assert.Equal(1, row.ItemCount));
        Assert.Contains(digests, row => row.Id == racing.Id);
        NotificationRecipientRecord[] rows = await Recipients(fixture);
        Assert.Single(rows, row =>
            row.SubjectKey == Key(Subject(1)) && row.DigestId == racing.Id
        );
        NotificationDeliveryRecord delivery = Assert.Single(
            await Deliveries(fixture),
            row => row.Channel == NotificationDeliveryChannel.Mail
        );
        Assert.Equal(NotificationDeliveryState.Done, delivery.State);
        Assert.Equal(1, delivery.Attempts);
    }

    // Two fan-outs of different notifications reach the same subjects in
    // the same order and the same new period at once. On the test server
    // both transactions A read before either inserts, so one batch insert
    // meets the other's rows: it is rolled back to its savepoint and the
    // rows are read, in the same transaction and the first attempt.
    private static async Task TwoFanOutsCreateOneDigestPerSubjectAsync(
        bool server
    )
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 60).Select(Subject),
        ];
        fixture.Access.Members["first"] = members;
        fixture.Access.Members["second"] = members;
        fixture.Access.PageSize = 15;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] =
                "a" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        await fixture.PublishAsync(
            Publication(
                "a/1",
                "s-1",
                InboxAudience.ForGroup("first"),
                DigestType
            )
        );
        await fixture.PublishAsync(
            Publication(
                "a/1",
                "s-2",
                InboxAudience.ForGroup("second"),
                DigestType
            )
        );
        if (server)
        {
            // SQLite serializes the transactions, so only the server can
            // hold both reads before the inserts.
            int arrived = 0;
            var both = new TaskCompletionSource(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            fixture.Commands.AfterReader = async command =>
            {
                if (!IsDigestQuery(command.CommandText))
                {
                    return;
                }
                int place = Interlocked.Increment(ref arrived);
                if (place > 2)
                {
                    return;
                }
                if (place == 2)
                {
                    both.TrySetResult();
                }
                await both.Task.WaitAsync(TimeSpan.FromSeconds(20));
            };
            fixture.Commands.Recording = true;
        }
        using IHost other = fixture.Build();
        NotificationDispatcher[] dispatchers =
        [
            Dispatcher(fixture),
            other.Services.GetRequiredService<NotificationDispatcher>(),
        ];

        await Task.WhenAll(
            dispatchers.Select(dispatcher =>
                Task.Run(() => FanOutAsync(dispatcher))
            )
        );
        fixture.Commands.AfterReader = null;
        fixture.Commands.Recording = false;
        await Task.WhenAll(
            dispatchers.Select(dispatcher =>
                Task.Run(() => DrainAsync(dispatcher))
            )
        );

        if (server)
        {
            Assert.Contains(fixture.Commands.Failed, IsDigestInsert);
        }
        Assert.DoesNotContain(fixture.Commands.Errors, IsDeadlock);
        NotificationDigestRecord[] digests = await Digests(fixture);
        Assert.Equal(60, digests.Length);
        Assert.All(digests, row =>
        {
            Assert.Equal(Tomorrow, row.PeriodKey);
            Assert.Equal(2, row.ItemCount);
            Assert.Equal(NotificationDigestState.Pending, row.State);
        });
        NotificationRecipientRecord[] rows = await Recipients(fixture);
        Assert.Equal(120, rows.Length);
        Assert.All(rows, row => Assert.NotNull(row.DigestId));
        // No deadlock victim and no aborted transaction: each fan-out ran
        // in its first attempt.
        Assert.All(
            (await Deliveries(fixture)).Where(row =>
                row.Channel == NotificationDeliveryChannel.Mail
            ),
            row =>
            {
                Assert.Equal(NotificationDeliveryState.Done, row.State);
                Assert.Equal(1, row.Attempts);
            }
        );
        Assert.Empty(fixture.Outbox.Items);
    }

    // The digests are due already (they kept an earlier hour's instant), so
    // two dispatchers claim and send them while two fan-outs attach. The
    // order is pinned so both outcomes happen under any load: the claims
    // start once an attach has committed, and the fan-outs, after their
    // first pages, wait until every due digest has been claimed, so their
    // later pages attach after a claim. Pages before that still race the
    // claims.
    private static async Task AttachesWhileTwoDispatchersClaimAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 40).Select(Subject),
        ];
        fixture.Access.Members["up"] = members;
        fixture.Access.Members["down"] = [.. members.Reverse()];
        fixture.Access.PageSize = 5;
        await using (DbContext context = fixture.Open(0))
        {
            foreach (AuthenticationSubject member in members)
            {
                fixture.Directory.Addresses[member] =
                    "a" + member.UserId.ToString("N")[..8] + "@example.com";
                context.Add(
                    Digest(
                        member,
                        Tomorrow,
                        fixture.Clock.Now.UtcTicks - 1,
                        NotificationDigestState.Pending
                    )
                );
            }
            await context.SaveChangesAsync();
        }
        await fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("up"), DigestType)
        );
        await fixture.PublishAsync(
            Publication(
                "a/1",
                "s-2",
                InboxAudience.ForGroup("down"),
                DigestType
            )
        );
        using IHost other = fixture.Build();
        NotificationDispatcher[] dispatchers =
        [
            Dispatcher(fixture),
            other.Services.GetRequiredService<NotificationDispatcher>(),
        ];
        var claimed = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        fixture.Access.BeforeExpand = page =>
            page > 4
                ? claimed.Task.WaitAsync(TimeSpan.FromSeconds(60))
                : Task.CompletedTask;
        var attaching = Task.WhenAll(
            dispatchers.Select(dispatcher =>
                Task.Run(() => FanOutAsync(dispatcher))
            )
        );
        var claiming = Task.WhenAll(
            dispatchers.Select(dispatcher =>
                Task.Run(async () =>
                {
                    // Claims start once an attach has committed.
                    while (
                        !attaching.IsCompleted && !await AttachedAsync(fixture)
                    )
                    {
                        await Task.Delay(1);
                    }
                    while (!attaching.IsCompleted)
                    {
                        if (
                            await dispatcher.SendDigestsAsync(Database, default)
                                == 0
                            && !await DueAsync(fixture)
                        )
                        {
                            claimed.TrySetResult();
                        }
                        await Task.Delay(1);
                    }
                })
            )
        );
        await Task.WhenAll(attaching, claiming);
        await Task.WhenAll(
            dispatchers.Select(dispatcher =>
                Task.Run(() => DrainAsync(dispatcher))
            )
        );

        // No deadlock victim on any provider: on SQL Server a finishing
        // digest once scanned recipient rows a transaction B was inserting.
        Assert.DoesNotContain(fixture.Commands.Errors, IsDeadlock);
        Dictionary<Guid, NotificationDigestRecord> digests = (
            await Digests(fixture)
        ).ToDictionary(row => row.Id);
        NotificationRecipientRecord[] rows = await Recipients(fixture);
        Assert.Equal(80, rows.Length);
        Assert.All(rows, row =>
        {
            Assert.Equal(NotificationRecipientMode.Digest, row.Mode);
            NotificationDigestRecord digest = digests[row.DigestId!.Value];
            if (row.State == NotificationRecipientState.Done)
            {
                // In exactly one sent digest.
                Assert.Equal(NotificationDigestState.Done, digest.State);
                Assert.Equal(digest.MailItemId, row.MailItemId);
            }
            else
            {
                // Or waiting in a later period.
                Assert.Equal(NotificationRecipientState.Pending, row.State);
                Assert.Equal(NotificationDigestState.Pending, digest.State);
                Assert.Equal("d:2026-12-05", digest.PeriodKey);
            }
        });
        // Both outcomes happened: items sent by a claim, items attached
        // after one.
        Assert.Contains(rows, row =>
            row.State == NotificationRecipientState.Done
        );
        Assert.Contains(rows, row =>
            row.State == NotificationRecipientState.Pending
        );
        Assert.All(fixture.Outbox.Keys, pair =>
        {
            Assert.StartsWith("td:", pair.Key, StringComparison.Ordinal);
            Assert.Equal(1, pair.Value);
        });
        Assert.Equal(
            rows.Count(row => row.State == NotificationRecipientState.Done),
            fixture.Outbox.Items.Sum(item =>
                item.Model.GetProperty("Count").GetInt32()
            )
        );
        Assert.All(
            (await Deliveries(fixture)).Where(row =>
                row.Channel == NotificationDeliveryChannel.Mail
            ),
            row => Assert.Equal(NotificationDeliveryState.Done, row.State)
        );
    }

    private static NotificationDispatcher Dispatcher(
        NotificationStoreFixture fixture
    ) => fixture.Services.GetRequiredService<NotificationDispatcher>();

    // Passes the database until it reports no work.
    private static async Task DrainAsync(NotificationDispatcher dispatcher)
    {
        for (int round = 0; round < 1000; round++)
        {
            if (!await dispatcher.PassAsync(Database, default))
            {
                return;
            }
        }
        throw new InvalidOperationException("The dispatcher never went idle.");
    }

    // Runs mail fan-out pages only, until none is left to claim.
    private static async Task FanOutAsync(NotificationDispatcher dispatcher)
    {
        for (int round = 0; round < 1000; round++)
        {
            if (!await dispatcher.FanOutAsync(Database, default))
            {
                return;
            }
        }
        throw new InvalidOperationException("The fan-out never ended.");
    }

    private static string Key(AuthenticationSubject subject) =>
        NotificationSubjects.Key(subject);

    // The read of transaction A, whatever the provider's quoting.
    private static bool IsDigestQuery(string text) =>
        text.TrimStart()
            .StartsWith("SELECT", StringComparison.OrdinalIgnoreCase)
        && text.Contains("notification_digests", StringComparison.Ordinal);

    // SQL Server error 1205 and PostgreSQL 40P01.
    private static bool IsDeadlock(string message) =>
        message.Contains("deadlock", StringComparison.OrdinalIgnoreCase);

    // SQL Server prefixes a batch with SET statements.
    private static bool IsDigestInsert(string text) =>
        text.Contains("INSERT INTO", StringComparison.OrdinalIgnoreCase)
        && text.Contains("notification_digests", StringComparison.Ordinal);

    // A Guid parameter, which a provider may bind as text.
    private static Guid? AsGuid(object? value) =>
        value switch
        {
            Guid id => id,
            string text when Guid.TryParse(text, out Guid id) => id,
            _ => null,
        };

    private static NotificationDigestRecord Digest(
        AuthenticationSubject subject,
        string period,
        long due,
        NotificationDigestState state
    ) =>
        new()
        {
            Id = Guid.NewGuid(),
            SubjectKey = Key(subject),
            Scope = "a/1",
            PeriodKey = period,
            DueUtcTicks = due,
            State = state,
            LeaseExpiresUtcTicks =
                state == NotificationDigestState.Leased ? long.MaxValue : null,
            SubjectAuthority = subject.Authority,
            SubjectUserId = subject.UserId,
        };

    // Whether a Pending digest is still due, so a claim could still take it.
    private static async Task<bool> DueAsync(NotificationStoreFixture fixture)
    {
        long now = fixture.Clock.Now.UtcTicks;
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationDigestRecord>()
            .AnyAsync(row =>
                row.State == NotificationDigestState.Pending
                && row.DueUtcTicks <= now
            );
    }

    private static async Task<bool> AttachedAsync(
        NotificationStoreFixture fixture
    )
    {
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationRecipientRecord>()
            .AnyAsync(row => row.DigestId != null);
    }

    private static async Task<NotificationDigestRecord[]> Digests(
        NotificationStoreFixture fixture
    )
    {
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationDigestRecord>()
            .AsNoTracking()
            .ToArrayAsync();
    }

    private static async Task<NotificationDigestSettingRecord> Setting(
        NotificationStoreFixture fixture
    )
    {
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationDigestSettingRecord>()
            .AsNoTracking()
            .SingleAsync();
    }

    private static async Task<NotificationRecipientRecord[]> Recipients(
        NotificationStoreFixture fixture
    )
    {
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationRecipientRecord>()
            .AsNoTracking()
            .ToArrayAsync();
    }

    private static async Task<NotificationDeliveryRecord[]> Deliveries(
        NotificationStoreFixture fixture
    )
    {
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationDeliveryRecord>()
            .AsNoTracking()
            .ToArrayAsync();
    }

    private sealed class AccessBySource : FakeAccess, IInboxAccess
    {
        public ValueTask<IReadOnlySet<int>> VisibleDigestItemsAsync(
            AuthenticationSubject subject,
            string scope,
            IReadOnlyList<InboxDigestItem> items,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<IReadOnlySet<int>>(
                Enumerable
                    .Range(0, items.Count)
                    .Where(index =>
                        items[index]
                            is {
                                SourceKey: "open",
                                Type: DigestType,
                                PublisherApp.Length: > 0,
                            }
                    )
                    .ToHashSet()
            );
    }
}
