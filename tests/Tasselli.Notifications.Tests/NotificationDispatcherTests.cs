using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

public sealed class NotificationDispatcherTests
{
    private static readonly TenantDatabase Database = new(0);

    [Fact]
    public Task RealtimeIsSentAtMostOnceWithARandomValue() =>
        RealtimeIsSentAtMostOnceAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task RealtimeIsSentAtMostOnceWithARandomValueOnTheTestServer() =>
        RealtimeIsSentAtMostOnceAsync(server: true);

    [Fact]
    public async Task AStaleRealtimeBacklogDrainsWithoutBackingOff()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        for (int number = 1; number <= 70; number++)
        {
            await fixture.PublishAsync(Publication("a/1", "old-" + number));
        }
        fixture.Clock.Advance(TimeSpan.FromMinutes(6));
        await fixture.PublishAsync(Publication("a/1", "fresh-1"));
        await fixture.PublishAsync(Publication("a/1", "fresh-2"));
        NotificationDispatcher dispatcher = Dispatcher(fixture);

        // The first batch only drops stale rows, yet it reports work, so
        // the passes run the database again at once.
        Assert.True(await dispatcher.PassAsync(Database, default));
        Assert.Empty(fixture.Channel.Notices);
        await DrainAsync(dispatcher);

        Assert.Equal(2, fixture.Channel.Notices.Count);
        Assert.Equal(
            70,
            (
                await Deliveries(fixture, NotificationDeliveryChannel.Realtime)
            ).Count(row => row.State == NotificationDeliveryState.Dropped)
        );
    }

    [Fact]
    public async Task AChannelThatIgnoresItsTokenCannotHoldThePass()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            dispatch: options =>
                options.PublishTimeout = TimeSpan.FromMilliseconds(100)
        );
        for (int number = 1; number <= 3; number++)
        {
            await fixture.PublishAsync(Publication("a/1", "s-" + number));
        }
        fixture.Channel.Hanging = true;

        Task<int> pass = Dispatcher(fixture)
            .SendRealtimeAsync(Database, default);

        Assert.Same(
            pass,
            await Task.WhenAny(pass, Task.Delay(TimeSpan.FromSeconds(20)))
        );
        Assert.Equal(3, await pass);
        // The first send timed out; the rest of the batch was not tried.
        Assert.Single(fixture.Channel.Notices);
    }

    [Fact]
    public async Task ACursorThatNeverEndsFailsTheExpansion()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            configure: options => options.MaxGroupRecipients = 5
        );
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 2).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        fixture.Access.Cycling = true;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] =
                "a" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        await fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team"))
        );

        await DrainAsync(Dispatcher(fixture));

        NotificationDeliveryRecord delivery = (
            await Deliveries(fixture, NotificationDeliveryChannel.Mail)
        ).Single();
        Assert.Equal(NotificationDeliveryState.Failed, delivery.State);
        Assert.Equal("Notifications.Expansion", delivery.LastError);
        Assert.Null(delivery.Cursor);
        Assert.Equal(2, fixture.Outbox.Keys.Count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnotherContextTypeHintsItsDatabase(bool catalog)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: true,
            catalog: catalog
        );
        string account = fixture.Open(0).Database.GetConnectionString()!;
        using IHost host = fixture.Build(extra: services =>
        {
            services.AddDbContext<AccountStoreContext>(options =>
                options.UseSqlite(account)
            );
            services.AddTasselliNotificationWorkHint<AccountStoreContext>();
        });
        NotificationDispatcher dispatcher =
            host.Services.GetRequiredService<NotificationDispatcher>();
        await Task.WhenAll(await dispatcher.Passes.StartDueAsync(default));
        Assert.Empty(await dispatcher.Passes.StartDueAsync(default));

        using (IServiceScope scope = host.Services.CreateScope())
        {
            AccountStoreContext context =
                scope.ServiceProvider.GetRequiredService<AccountStoreContext>();
            context.Add(
                new NotificationDeliveryRecord
                {
                    Id = Guid.NewGuid(),
                    NotificationId = Guid.NewGuid(),
                    Channel = NotificationDeliveryChannel.Realtime,
                    DueUtcTicks = fixture.Clock.Now.UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }

        IReadOnlyList<Task> started = await dispatcher.Passes.StartDueAsync(
            default
        );
        Task only = Assert.Single(started);
        await only;
    }

    [Fact]
    public async Task AFailedRealtimeSendIsNotRetried()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await fixture.PublishAsync(Publication("a/1", "s-1"));
        fixture.Channel.Failing = true;
        NotificationDispatcher dispatcher = Dispatcher(fixture);

        int first = await dispatcher.SendRealtimeAsync(Database, default);
        fixture.Channel.Failing = false;
        int second = await dispatcher.SendRealtimeAsync(Database, default);

        // The row moved to Done although the send failed; nothing is left.
        Assert.Equal(1, first);
        Assert.Equal(0, second);
        Assert.Single(fixture.Channel.Notices);
        Assert.Equal(
            NotificationDeliveryState.Done,
            (await Deliveries(fixture, NotificationDeliveryChannel.Realtime))
                .Single()
                .State
        );
    }

    [Fact]
    public async Task ARealtimeNoticeOlderThanTheBacklogIsDropped()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await fixture.PublishAsync(Publication("a/1", "s-1"));
        fixture.Clock.Advance(TimeSpan.FromMinutes(6));

        int moved = await Dispatcher(fixture)
            .SendRealtimeAsync(Database, default);

        Assert.Equal(1, moved);
        Assert.Empty(fixture.Channel.Notices);
        Assert.Equal(
            NotificationDeliveryState.Dropped,
            (await Deliveries(fixture, NotificationDeliveryChannel.Realtime))
                .Single()
                .State
        );
    }

    [Fact]
    public async Task AGroupFanOutMailsEveryVisibleMemberOnce()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            configure: options =>
                options.AllowedLinkOrigins = ["https://app.example.com"],
            dispatch: options => options.ProductName = "Helpdesk"
        );
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 5).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        fixture.Access.Hidden[Subject(4)] = true;
        foreach (AuthenticationSubject member in members.Take(4))
        {
            fixture.Directory.Addresses[member] =
                "user" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        fixture.Directory.Locales[Subject(2)] = "it";
        fixture.Access.GroupLocales.Add("it");
        await fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team")) with
            {
                Actor = Subject(3),
                Link = "https://app.example.com/tickets/1",
            }
        );

        await DrainAsync(Dispatcher(fixture));

        // Subject 3 is the actor, 4 cannot see the scope, 5 has no address.
        MailOutboxItem[] items = [.. fixture.Outbox.Items];
        Assert.Equal(2, items.Length);
        Assert.All(items, item =>
        {
            Assert.Equal(NotificationMailTemplates.AppId, item.AppId);
            Assert.Equal(
                NotificationMailTemplates.NotificationKey,
                item.TemplateKey
            );
            Assert.StartsWith(
                "tn:",
                item.DeduplicationKey,
                StringComparison.Ordinal
            );
            Assert.Equal(
                "https://app.example.com/tickets/1",
                item.Model.GetProperty("Link").GetString()
            );
            Assert.Equal(
                "Helpdesk",
                item.Model.GetProperty("ProductName").GetString()
            );
        });
        Assert.Contains(items, item =>
            item.Locale == "it"
            && item.Model.GetProperty("Title").GetString() == "Ticket per Ada"
        );
        NotificationRecipientRecord[] recipients = await Recipients(fixture);
        Assert.Equal(3, recipients.Length);
        Assert.Equal(
            2,
            recipients.Count(row =>
                row.State == NotificationRecipientState.Done
            )
        );
        Assert.Single(recipients, row =>
            row.State == NotificationRecipientState.Skipped
            && row.SubjectKey == Key(Subject(5))
        );
        Assert.Equal(
            recipients
                .Where(row => row.State == NotificationRecipientState.Done)
                .Select(row => "tn:" + row.Id.ToString("N"))
                .Order(),
            items.Select(item => item.DeduplicationKey).Order()
        );
        NotificationDeliveryRecord delivery = (
            await Deliveries(fixture, NotificationDeliveryChannel.Mail)
        ).Single();
        Assert.Equal(NotificationDeliveryState.Done, delivery.State);
        Assert.Null(delivery.LeaseToken);
    }

    [Fact]
    public async Task ASubjectAudienceIsMailedThroughItsStoredSubject()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            dispatch: options =>
                options.PublicOrigin = "https://app.example.com"
        );
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(
            Publication("a/1", "s-1") with
            {
                Link = "/tickets/1",
            }
        );

        await DrainAsync(Dispatcher(fixture));

        MailOutboxItem item = Assert.Single(fixture.Outbox.Items);
        Assert.Equal("ada@example.com", item.Recipient);
        Assert.Equal(Subject(1), item.Subject);
        Assert.Equal(
            "https://app.example.com/tickets/1",
            item.Model.GetProperty("Link").GetString()
        );
        Assert.Equal("en", item.Locale);
    }

    [Fact]
    public async Task DigestSwitchOffSkips()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Access.Members["team"] =
        [
            .. Enumerable.Range(1, 4).Select(Subject),
        ];
        foreach (AuthenticationSubject member in fixture.Access.Members["team"])
        {
            fixture.Directory.Addresses[member] =
                "a" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        await using (DbContext context = fixture.Open(0))
        {
            // 1: digest switched off; 2: default settings; 3: mail Off;
            // 4: Immediate.
            context.Add(
                new NotificationDigestSettingRecord
                {
                    SubjectKey = Key(Subject(1)),
                    Scope = "a/1",
                    Enabled = false,
                    Hour = 8,
                    Weekday = 1,
                }
            );
            context.Add(Preference(Subject(3), InboxSetting.Off));
            context.Add(Preference(Subject(4), InboxSetting.Immediate));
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

        NotificationRecipientRecord[] recipients = await Recipients(fixture);
        Assert.Equal(2, recipients.Length);
        Assert.Single(recipients, row =>
            row.SubjectKey == Key(Subject(2))
            && row.Mode == NotificationRecipientMode.Digest
            && row.State == NotificationRecipientState.Pending
            && row.DigestId != null
        );
        Assert.Single(recipients, row =>
            row.SubjectKey == Key(Subject(4))
            && row.Mode == NotificationRecipientMode.Immediate
            && row.State == NotificationRecipientState.Done
        );
        Assert.Single(fixture.Outbox.Items);
    }

    [Fact]
    public async Task AMandatoryTypeIgnoresPreferencesAndTheDigest()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await using (DbContext context = fixture.Open(0))
        {
            context.Add(
                new NotificationPreferenceRecord
                {
                    SubjectKey = Key(Subject(1)),
                    Scope = "a/1",
                    Type = MandatoryType,
                    Channel = InboxChannel.Mail,
                    Setting = InboxSetting.Off,
                }
            );
            await context.SaveChangesAsync();
        }
        await fixture.PublishAsync(
            Publication("a/1", "s-1", type: MandatoryType)
        );

        await DrainAsync(Dispatcher(fixture));

        Assert.Single(fixture.Outbox.Items);
    }

    [Fact]
    public async Task AMandatoryMailGoesBeforeTheRestOfALargeGroup()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(2, 450).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] = "member@example.com";
        }
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team"))
        );
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        Assert.True(await dispatcher.FanOutAsync(Database, default));
        int first = fixture.Outbox.Items.Count;
        Assert.InRange(first, 1, 449);

        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await fixture.PublishAsync(
            Publication("a/1", "s-2", type: MandatoryType)
        );
        Assert.True(await dispatcher.FanOutAsync(Database, default));

        MailOutboxItem[] items = [.. fixture.Outbox.Items];
        Assert.Equal("ada@example.com", items[first].Recipient);
        // The group went on in the same pass.
        Assert.True(items.Length > first + 1);
        await DrainAsync(dispatcher);
        Assert.Equal(451, fixture.Outbox.Keys.Count);
    }

    [Theory]
    [InlineData(null, "tasselli.notification")]
    [InlineData("app.urgent", "app.urgent")]
    public async Task MandatoryMailMayHaveATemplateOfItsOwn(
        string? option,
        string expected
    )
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            dispatch: options => options.MandatoryTemplateKey = option
        );
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1"));
        await fixture.PublishAsync(
            Publication("a/1", "s-2", type: MandatoryType)
        );

        await DrainAsync(Dispatcher(fixture));

        Assert.Equal(
            [expected, "tasselli.notification"],
            fixture.Outbox.Items.Select(item => item.TemplateKey)
        );
    }

    [Fact]
    public async Task MandatoryMailWithoutItsTemplateIsRetriedThenFailed()
    {
        var transport = new Transport();
        await using NotificationStoreFixture fixture = await CreateAsync(
            dispatch: options => options.MandatoryTemplateKey = "app.urgent",
            realOutbox: true,
            extra: services =>
            {
                services.AddSingleton(
                    new LocalizedMailTemplates(
                        new PackagedMailTemplateStore(
                            NotificationMailTemplates.Packaged
                        ),
                        new PlainRenderer(),
                        new(["en"], "en")
                    )
                );
                services.AddSingleton<IMailTransport>(transport);
                services.AddTasselliMailOutboxDispatcher<TenantStoreContext>();
            }
        );
        fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await fixture.PublishAsync(Publication("a/1", "s-1"));
        await fixture.PublishAsync(
            Publication("a/1", "s-2", type: MandatoryType)
        );
        await DrainAsync(Dispatcher(fixture));
        MailOutboxDispatcher<TenantStoreContext> outbox =
            fixture.Services.GetRequiredService<
                MailOutboxDispatcher<TenantStoreContext>
            >();

        await outbox.DispatchOnceAsync();

        Assert.Equal(1, transport.Sent);
        MailOutboxRecord urgent = await UrgentAsync();
        Assert.Equal(MailOutboxState.Pending, urgent.State);
        Assert.Equal("TemplateNotFound", urgent.LastError);

        for (int attempt = 0; attempt < 5; attempt++)
        {
            fixture.Clock.Advance(TimeSpan.FromHours(2));
            await outbox.DispatchOnceAsync();
        }

        Assert.Equal(1, transport.Sent);
        urgent = await UrgentAsync();
        Assert.Equal(MailOutboxState.Failed, urgent.State);
        Assert.Equal("TemplateNotFound", urgent.LastError);

        async Task<MailOutboxRecord> UrgentAsync()
        {
            await using DbContext context = fixture.Open(0);
            return await context
                .Set<MailOutboxRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.TemplateKey == "app.urgent");
        }
    }

    [Fact]
    public async Task TimeZoneIsReadInStepTwo()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 5).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        fixture.Access.PageSize = 2;
        fixture.Directory.Zones[Subject(1)] = "Europe/Rome";
        fixture.Directory.Zones[Subject(2)] = "America/New_York";
        fixture.Directory.Zones[Subject(3)] = "Not/AZone";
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
        NotificationDispatcher dispatcher = Dispatcher(fixture);

        await DrainAsync(dispatcher);

        // Three pages of at most two members, one directory call each.
        Assert.Equal(3, fixture.Directory.Calls);
        Assert.Equal(
            5,
            (await Recipients(fixture)).Count(row =>
                row.Mode == NotificationRecipientMode.Digest
            )
        );

        // The period follows the zone the page's directory call returned:
        // 08:00 UTC is 09:00 in Rome, 03:00 in New York; an unknown zone is UTC.
        await using DbContext context = fixture.Open(0);
        NotificationRecord notification = await context
            .Set<NotificationRecord>()
            .SingleAsync();
        NotificationType type = fixture
            .Services.GetRequiredService<NotificationTypeRegistry>()
            .Find(DigestType)!;
        IReadOnlyList<NotificationDispatcher.RecipientPlan> plans =
            await dispatcher.PlanAsync(
                fixture.Services,
                context,
                notification,
                type,
                null,
                [Subject(1), Subject(2), Subject(3)],
                null,
                default
            );
        Assert.Equal(4, fixture.Directory.Calls);
        Assert.Equal(
            new NotificationDispatcher.DigestSlot(
                new(2026, 12, 4, 7, 0, 0, TimeSpan.Zero),
                "d:2026-12-04"
            ),
            plans[0].Digest
        );
        Assert.Equal(
            new NotificationDispatcher.DigestSlot(
                new(2026, 12, 3, 13, 0, 0, TimeSpan.Zero),
                "d:2026-12-03"
            ),
            plans[1].Digest
        );
        Assert.Equal(
            new NotificationDispatcher.DigestSlot(
                new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero),
                "d:2026-12-04"
            ),
            plans[2].Digest
        );
    }

    [Fact]
    public async Task ALeaseLostMidFanOutStopsAndTheRetryReusesTheRecipientIds()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 120).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] =
                "a" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        await fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team"))
        );
        NotificationDispatcher first = Dispatcher(fixture);
        using IHost other = fixture.Build();
        NotificationDispatcher second =
            other.Services.GetRequiredService<NotificationDispatcher>();
        bool taken = false;
        fixture.Outbox.OnEnqueue = async _ =>
        {
            if (taken || fixture.Outbox.Items.Count != 60)
            {
                return;
            }
            // The first dispatcher stalls past its lease; another node
            // claims the fan-out and finishes it.
            taken = true;
            fixture.Clock.Advance(TimeSpan.FromMinutes(3));
            await DrainAsync(second);
        };

        bool found = await first.FanOutAsync(Database, default);

        Assert.True(taken);
        Assert.True(found);
        // The first dispatcher stopped at its next batch renewal: batches of
        // 50, so it enqueued at most 100.
        Assert.False(await first.FanOutAsync(Database, default));
        NotificationRecipientRecord[] recipients = await Recipients(fixture);
        Assert.Equal(120, recipients.Length);
        Assert.All(recipients, row =>
            Assert.Equal(NotificationRecipientState.Done, row.State)
        );
        Assert.Equal(
            recipients.Select(row => "tn:" + row.Id.ToString("N")).Order(),
            fixture.Outbox.Keys.Keys.Order()
        );
        Assert.True(fixture.Outbox.Items.Count <= 100 + 61);
        NotificationDeliveryRecord delivery = (
            await Deliveries(fixture, NotificationDeliveryChannel.Mail)
        ).Single();
        Assert.Equal(NotificationDeliveryState.Done, delivery.State);
        Assert.Equal(2, delivery.Attempts);
    }

    [Fact]
    public async Task MaxGroupRecipientsEndsTheExpansion()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            configure: options => options.MaxGroupRecipients = 5
        );
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 8).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        fixture.Access.PageSize = 3;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] =
                "a" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        await fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team"))
        );

        await DrainAsync(Dispatcher(fixture));

        Assert.Equal(5, (await Recipients(fixture)).Length);
        Assert.Equal(5, fixture.Outbox.Items.Count);
    }

    [Fact]
    public async Task ARetryAtTheRecipientCapKeepsThePageItWroteBefore()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            configure: options => options.MaxGroupRecipients = 5
        );
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 8).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        fixture.Access.PageSize = 3;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] =
                "a" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        await fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team"))
        );
        // The other node runs with the same cap.
        using IHost other = fixture.Build(options =>
            options.MaxGroupRecipients = 5
        );
        NotificationDispatcher second =
            other.Services.GetRequiredService<NotificationDispatcher>();
        bool taken = false;
        fixture.Outbox.OnEnqueue = async _ =>
        {
            if (taken || fixture.Outbox.Items.Count != 4)
            {
                return;
            }
            // The first dispatcher dies on page 2 after writing its rows;
            // another node retries that page at the cap boundary.
            taken = true;
            fixture.Clock.Advance(TimeSpan.FromMinutes(3));
            await DrainAsync(second);
            throw new InvalidOperationException("Node lost.");
        };

        await DrainAsync(Dispatcher(fixture));

        Assert.True(taken);
        NotificationRecipientRecord[] recipients = await Recipients(fixture);
        Assert.Equal(5, recipients.Length);
        Assert.All(recipients, row =>
            Assert.Equal(NotificationRecipientState.Done, row.State)
        );
    }

    [Fact]
    public async Task AFanOutFailsAfterSixAttemptsAndClearsTheSnapshot()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await fixture.PublishAsync(Publication("a/1", "s-1"));
        await using (DbContext context = fixture.Open(0))
        {
            await context
                .Set<NotificationDeliveryRecord>()
                .Where(row => row.Channel == NotificationDeliveryChannel.Mail)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.Attempts, 6)
                        .SetProperty(
                            row => row.SnapshotAddress,
                            "old@example.com"
                        )
                );
        }

        // A guarded finish is work: the database is passed again at once.
        Assert.True(await Dispatcher(fixture).FanOutAsync(Database, default));

        NotificationDeliveryRecord delivery = (
            await Deliveries(fixture, NotificationDeliveryChannel.Mail)
        ).Single();
        Assert.Equal(NotificationDeliveryState.Failed, delivery.State);
        Assert.Null(delivery.SnapshotAddress);
        // The cursor named the subject; it goes with the snapshot.
        Assert.Null(delivery.Cursor);
        Assert.Equal("Notifications.Attempts", delivery.LastError);
        Assert.Empty(fixture.Outbox.Items);
    }

    [Fact]
    public async Task RetentionPurgesExpiredAndFinishedRows()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        await fixture.PublishAsync(
            Publication("a/1", "old") with
            {
                Lifetime = TimeSpan.FromDays(1),
            }
        );
        await fixture.PublishAsync(Publication("a/1", "kept"));
        NotificationDispatcher dispatcher = Dispatcher(fixture);
        await dispatcher.SendRealtimeAsync(Database, default);
        Guid kept;
        await using (DbContext context = fixture.Open(0))
        {
            NotificationRecord[] rows = await context
                .Set<NotificationRecord>()
                .OrderBy(row => row.SourceKey)
                .ToArrayAsync();
            kept = rows[0].Id;
            context.Add(
                new NotificationReadRecord
                {
                    SubjectKey = Key(Subject(1)),
                    NotificationId = kept,
                }
            );
            context.Add(
                new NotificationReadRecord
                {
                    SubjectKey = Key(Subject(2)),
                    NotificationId = kept,
                }
            );
            context.Add(
                new NotificationReadMarkRecord
                {
                    SubjectKey = Key(Subject(1)),
                    Scope = "a/1",
                    ReadBeforeUtcTicks = rows[0].CreatedUtcTicks,
                    ReadBeforeId = rows[0].Id,
                }
            );
            context.Add(
                new NotificationUnsubscribeTargetRecord
                {
                    Id = Guid.NewGuid(),
                    SubjectKey = Key(Subject(1)),
                    Scope = "a/1",
                    ExpiresUtcTicks = fixture.Clock.Now.AddDays(1).UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }
        fixture.Clock.Advance(TimeSpan.FromDays(2));

        await dispatcher.MaintainAsync(Database, default);

        await using DbContext check = fixture.Open(0);
        Assert.Equal(
            kept,
            (await check.Set<NotificationRecord>().SingleAsync()).Id
        );
        Assert.Single(await check.Set<NotificationTextRecord>().ToArrayAsync());
        // Realtime rows finished more than a day ago are gone; the kept
        // notification's mail delivery stays.
        Assert.Equal(
            NotificationDeliveryChannel.Mail,
            (
                await check.Set<NotificationDeliveryRecord>().SingleAsync()
            ).Channel
        );
        // Subject 1's read row is under its watermark.
        Assert.Equal(
            Key(Subject(2)),
            (await check.Set<NotificationReadRecord>().SingleAsync()).SubjectKey
        );
        Assert.Empty(
            await check
                .Set<NotificationUnsubscribeTargetRecord>()
                .ToArrayAsync()
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task NoDoubleSendAcrossTwoDispatchersOnTheTestServer()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server: true
        );
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 250).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        fixture.Access.PageSize = 40;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] =
                "a" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        for (int number = 1; number <= 30; number++)
        {
            await fixture.PublishAsync(
                Publication(
                    "a/1",
                    "s-" + number,
                    InboxAudience.ForSubject(Subject(number))
                )
            );
        }
        await fixture.PublishAsync(
            Publication("a/1", "group", InboxAudience.ForGroup("team"))
        );
        using IHost other = fixture.Build();
        NotificationDispatcher[] dispatchers =
        [
            Dispatcher(fixture),
            other.Services.GetRequiredService<NotificationDispatcher>(),
        ];

        await Task.WhenAll(
            dispatchers.Select(dispatcher =>
                Task.Run(() => DrainAsync(dispatcher))
            )
        );
        await Task.WhenAll(
            dispatchers.Select(dispatcher =>
                Task.Run(() => DrainAsync(dispatcher))
            )
        );

        Assert.Equal(31, fixture.Channel.Notices.Count);
        Assert.Equal(280, fixture.Outbox.Keys.Count);
        Assert.All(fixture.Outbox.Keys.Values, count => Assert.Equal(1, count));
        Assert.All(
            await Deliveries(fixture, NotificationDeliveryChannel.Mail),
            row => Assert.Equal(NotificationDeliveryState.Done, row.State)
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task NoDoubleSendThroughTheEfOutboxAcrossTwoDispatchersOnTheTestServer()
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server: true,
            realOutbox: true
        );
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 120).Select(Subject),
        ];
        fixture.Access.Members["team"] = members;
        fixture.Access.PageSize = 25;
        foreach (AuthenticationSubject member in members)
        {
            fixture.Directory.Addresses[member] =
                "a" + member.UserId.ToString("N")[..8] + "@example.com";
        }
        for (int number = 1; number <= 20; number++)
        {
            await fixture.PublishAsync(
                Publication(
                    "a/1",
                    "s-" + number,
                    InboxAudience.ForSubject(Subject(number))
                )
            );
        }
        await fixture.PublishAsync(
            Publication("a/1", "group", InboxAudience.ForGroup("team"))
        );
        using IHost other = fixture.Build();
        NotificationDispatcher[] dispatchers =
        [
            Dispatcher(fixture),
            other.Services.GetRequiredService<NotificationDispatcher>(),
        ];

        for (int round = 0; round < 2; round++)
        {
            await Task.WhenAll(
                dispatchers.Select(dispatcher =>
                    Task.Run(() => DrainAsync(dispatcher))
                )
            );
        }

        await using DbContext context = fixture.Open(0);
        string?[] keys = await context
            .Set<MailOutboxRecord>()
            .Select(row => row.DeduplicationKey)
            .ToArrayAsync();
        Assert.Equal(140, keys.Length);
        Assert.Equal(140, keys.Distinct().Count());
        Assert.Equal(
            140,
            await context.Set<MailOutboxMarkerRecord>().CountAsync()
        );
        Assert.Empty(fixture.Outbox.Items);
        Assert.All(
            await Deliveries(fixture, NotificationDeliveryChannel.Mail),
            row => Assert.Equal(NotificationDeliveryState.Done, row.State)
        );
    }

    private static async Task RealtimeIsSentAtMostOnceAsync(bool server)
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            server
        );
        for (int number = 1; number <= 40; number++)
        {
            await fixture.PublishAsync(Publication("a/1", "s-" + number));
        }
        await fixture.PublishAsync(
            Publication("a/1", "group", InboxAudience.ForGroup("team"))
        );
        using IHost other = fixture.Build();
        NotificationDispatcher[] dispatchers =
        [
            Dispatcher(fixture),
            other.Services.GetRequiredService<NotificationDispatcher>(),
        ];

        int[] sent = await Task.WhenAll(
            dispatchers.Select(dispatcher =>
                Task.Run(async () =>
                {
                    int total = 0;
                    int round;
                    while (
                        (
                            round = await dispatcher.SendRealtimeAsync(
                                Database,
                                default
                            )
                        ) > 0
                    )
                    {
                        total += round;
                    }
                    return total;
                })
            )
        );

        InboxNotice[] notices = [.. fixture.Channel.Notices];
        Assert.Equal(41, sent.Sum());
        Assert.Equal(41, notices.Length);
        Assert.Equal(
            notices.Length,
            notices.Select(notice => notice.V).Distinct().Count()
        );
        long[] values = [.. notices.Select(notice => notice.V).Order()];
        Assert.Contains(values.Zip(values.Skip(1)), pair =>
            pair.Second - pair.First > 1_000_000
        );
        Assert.Single(notices, notice =>
            notice.AudienceKind == InboxAudienceKind.Group
            && notice.AudienceKey == "team"
            && notice.Scope == "a/1"
        );
        Assert.Contains(notices, notice =>
            notice.AudienceKey == Key(Subject(1))
        );
        Assert.Equal(
            0,
            await dispatchers[0].SendRealtimeAsync(Database, default)
        );
        Assert.All(
            await Deliveries(fixture, NotificationDeliveryChannel.Realtime),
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

    private static string Key(AuthenticationSubject subject) =>
        NotificationSubjects.Key(subject);

    private static NotificationPreferenceRecord Preference(
        AuthenticationSubject subject,
        InboxSetting setting
    ) =>
        new()
        {
            SubjectKey = Key(subject),
            Scope = "a/1",
            Type = DigestType,
            Channel = InboxChannel.Mail,
            Setting = setting,
        };

    private static async Task<NotificationDeliveryRecord[]> Deliveries(
        NotificationStoreFixture fixture,
        NotificationDeliveryChannel channel
    )
    {
        await using DbContext context = fixture.Open(0);
        return await context
            .Set<NotificationDeliveryRecord>()
            .AsNoTracking()
            .Where(row => row.Channel == channel)
            .ToArrayAsync();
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

    private sealed class PlainRenderer : ITemplateRenderer
    {
        public Task<string> RenderAsync(
            string source,
            JsonElement data,
            TemplateOutputKind kind,
            CancellationToken cancellationToken = default
        ) => Task.FromResult("text");
    }

    private sealed class Transport : IMailTransport
    {
        public int Sent { get; private set; }

        public Task<MailSubmission> SubmitAsync(
            OutgoingMail message,
            CancellationToken cancellationToken = default
        )
        {
            Sent++;
            return Task.FromResult(
                new MailSubmission(message.MessageId, DateTimeOffset.UnixEpoch)
            );
        }
    }
}
