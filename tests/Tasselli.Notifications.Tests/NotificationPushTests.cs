using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Notifications;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Tenancy;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

public sealed partial class NotificationPushTests
{
    private const string PushType = "helpdesk.push.assigned";
    private const string TitleType = "helpdesk.push.title";
    private const string FixedType = "helpdesk.push.fixed";
    private const string MandatoryPush = "helpdesk.push.escalated";
    private const string OffType = "helpdesk.push.off";

    private static readonly TenantDatabase Database = new(0);

    [Fact]
    public async Task Each_device_gets_the_notification_in_the_language_of_the_person()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a", "b");
        push.Phones.Add(Subject(2), "c");
        push.Fixture.Directory.Locales[Subject(2)] = "it-CH";
        push.Fixture.Access.GroupLocales.Add("it");
        push.Fixture.Access.Members["team"] =
        [
            .. Enumerable.Range(1, 3).Select(Subject),
        ];
        DateTimeOffset published = push.Fixture.Clock.Now;

        InboxPublishResult result = await push.Fixture.PublishAsync(
            Publication(
                "a/1",
                "s-1",
                InboxAudience.ForGroup("team"),
                PushType
            ) with
            {
                Link = "/tickets/1",
            }
        );
        await push.DrainAsync();

        InboxPush[] sent = push.Phones.Sent;
        Assert.Equal(["a", "b", "c"], sent.Select(item => item.Device).Order());
        Assert.All(sent, item =>
        {
            Assert.Equal("a/1", item.Scope);
            Assert.Equal(result.NotificationId, item.NotificationId);
            Assert.Equal(result.NotificationId.ToString("N"), item.CollapseId);
            Assert.Equal(PushType, item.Type);
            Assert.Equal("/tickets/1", item.Link);
            Assert.Equal(published.AddHours(1), item.ExpiresAt);
        });
        Assert.Equal(
            ("Ticket for Ada", "Ada has a ticket."),
            Shown(sent.Single(item => item.Device == "a"))
        );
        Assert.Equal(
            ("Ticket per Ada", "Ada ha un ticket."),
            Shown(sent.Single(item => item.Device == "c"))
        );
        // No reference of a device is stored, and after the send no more than
        // the removal needs.
        Assert.All(await push.RowsAsync(), row =>
        {
            Assert.Equal(NotificationPushState.Sent, row.State);
            Assert.Equal(64, row.DeviceHash.Length);
            Assert.NotNull(row.SubjectUserId);
            Assert.Null(row.Locale);
            Assert.Equal(published.AddDays(7).UtcTicks, row.ExpiresUtcTicks);
            Assert.Null(row.LeaseToken);
        });
        NotificationDeliveryRecord delivery = await push.DeliveryAsync();
        Assert.Equal(NotificationDeliveryState.Done, delivery.State);
        Assert.Null(delivery.Cursor);
    }

    [Fact]
    public async Task The_author_the_hidden_and_who_turned_it_off_get_nothing()
    {
        await using Push push = await Push.StartAsync();
        for (int number = 1; number <= 5; number++)
        {
            push.Phones.Add(Subject(number), "d" + number);
        }
        push.Fixture.Access.PageSize = 2;
        push.Fixture.Access.Members["team"] =
        [
            .. Enumerable.Range(1, 5).Select(Subject),
        ];
        push.Fixture.Access.Hidden[Subject(2)] = true;
        await push.SettingAsync(Subject(3), InboxSetting.Off);
        // The same type without mail and in another scope say nothing here.
        await push.SettingAsync(Subject(4), InboxSetting.Off, scope: "a/2");

        await push.Fixture.PublishAsync(
            Publication(
                "a/1",
                "s-1",
                InboxAudience.ForGroup("team"),
                PushType
            ) with
            {
                Actor = Subject(1),
            }
        );
        await push.DrainAsync();

        Assert.Equal(
            ["d4", "d5"],
            push.Phones.Sent.Select(item => item.Device).Order()
        );
        // The others have no row at all.
        Assert.Equal(2, (await push.RowsAsync()).Length);
    }

    [Fact]
    public async Task A_type_can_start_off_and_a_mandatory_one_ignores_the_choice()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "one");
        push.Phones.Add(Subject(2), "two");
        await push.SettingAsync(Subject(2), InboxSetting.On, OffType);
        await push.SettingAsync(Subject(1), InboxSetting.Off, MandatoryPush);

        await push.PublishAsync(1, "s-1", OffType);
        await push.PublishAsync(2, "s-2", OffType);
        await push.DrainAsync();
        Assert.Equal("two", Assert.Single(push.Phones.Sent).Device);

        await push.PublishAsync(1, "s-3", MandatoryPush);
        await push.DrainAsync();
        Assert.Equal("one", push.Phones.Sent[1].Device);
    }

    [Fact]
    public Task Only_the_device_that_failed_is_tried_again() =>
        TriedAgainAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Only_the_device_that_failed_is_tried_again_on_the_server() =>
        TriedAgainAsync(server: true);

    [Fact]
    public async Task The_wait_the_sender_asks_for_is_kept()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        push.Phones.Answer = (_, number) =>
            number == 1
                ? new(InboxPushOutcome.Retry, TimeSpan.FromMinutes(20))
                : new(InboxPushOutcome.Sent);
        await push.PublishAsync(1, "s-1");
        await push.DrainAsync();

        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(19));
        await push.DrainAsync();
        Assert.Single(push.Phones.Sent);

        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await push.DrainAsync();
        Assert.Equal(2, push.Phones.Sent.Length);
    }

    [Theory]
    [InlineData(60)]
    [InlineData(10_000_000)]
    public async Task A_wait_past_the_end_drops_the_push(int minutes)
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        push.Phones.Answer = (_, _) =>
            new(InboxPushOutcome.Retry, TimeSpan.FromMinutes(minutes));
        await push.PublishAsync(1, "s-1");
        await push.DrainAsync();

        Assert.Equal(
            NotificationPushState.Dropped,
            (await push.RowsAsync()).Single().State
        );
    }

    [Fact]
    public async Task The_attempts_are_six()
    {
        await using Push push = await Push.StartAsync(options =>
            options.PushMaxAge = TimeSpan.FromDays(1)
        );
        push.Phones.Add(Subject(1), "a");
        push.Phones.Answer = (_, number) =>
            number % 2 == 0
                ? throw new InvalidOperationException("down")
                : new(InboxPushOutcome.Retry);
        await push.PublishAsync(1, "s-1");

        for (int round = 0; round < 10; round++)
        {
            await push.DrainAsync();
            push.Fixture.Clock.Advance(TimeSpan.FromHours(1));
        }

        Assert.Equal(6, push.Phones.Sent.Length);
        NotificationPushRecord row = (await push.RowsAsync()).Single();
        Assert.Equal(NotificationPushState.Failed, row.State);
        Assert.Null(row.SubjectAuthority);
    }

    // The push left, and the process stopped before it knew.
    [Fact]
    public async Task A_stop_between_the_send_and_its_mark_repeats_that_push_only()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a", "b");
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        using var stop = new CancellationTokenSource();
        push.Phones.OnSend = async (item, token) =>
        {
            if (item.Device == "b")
            {
                // The other one is marked first.
                await push.WaitAsync(NotificationPushState.Sent);
                await stop.CancelAsync();
                await Task.Delay(Timeout.Infinite, token);
            }
        };
        await push.Dispatcher.SendPushesAsync(Database, stop.Token);
        push.Phones.OnSend = null;

        using IHost other = push.Another();
        NotificationDispatcher second =
            other.Services.GetRequiredService<NotificationDispatcher>();
        // Leased until the lease of the dead process ends.
        Assert.False(await second.SendPushesAsync(Database, default));
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.True(await second.SendPushesAsync(Database, default));
        Assert.False(await second.SendPushesAsync(Database, default));

        InboxPush[] sent = push.Phones.Sent;
        Assert.Equal(["a", "b", "b"], sent.Select(item => item.Device).Order());
        Assert.Single(sent.Select(item => item.CollapseId).Distinct());
        Assert.All(await push.RowsAsync(), row =>
            Assert.Equal(NotificationPushState.Sent, row.State)
        );
    }

    [Fact]
    public async Task A_push_another_dispatcher_is_sending_is_left_to_it()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        var sending = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        push.Phones.OnSend = (_, _) =>
        {
            sending.TrySetResult();
            return release.Task;
        };
        using IHost other = push.Another();

        Task<bool> first = push
            .Dispatcher.SendPushesAsync(Database, default)
            .AsTask();
        await sending.Task.WaitAsync(TimeSpan.FromSeconds(30));
        bool second = await other
            .Services.GetRequiredService<NotificationDispatcher>()
            .SendPushesAsync(Database, default);
        release.SetResult();

        Assert.True(await first);
        Assert.False(second);
        Assert.Single(push.Phones.Sent);
    }

    // The other dispatcher claims between the search of this one and its claim.
    [Fact]
    public async Task A_push_claimed_meanwhile_is_not_claimed_again()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        using IHost other = push.Another();
        NotificationDispatcher second =
            other.Services.GetRequiredService<NotificationDispatcher>();
        bool meanwhile = false;
        int reads = 0;
        push.Fixture.Commands.AfterReader = async command =>
        {
            // The first one looks for ended leases.
            if (
                command.CommandText.Contains(
                    "notification_pushes",
                    StringComparison.Ordinal
                )
                && ++reads == 2
            )
            {
                push.Fixture.Commands.AfterReader = null;
                meanwhile = await second.SendPushesAsync(Database, default);
            }
        };

        Assert.False(await push.Dispatcher.SendPushesAsync(Database, default));

        Assert.True(meanwhile);
        Assert.Single(push.Phones.Sent);
    }

    [Fact]
    public Task Two_dispatchers_send_each_push_once() =>
        TwoDispatchersAsync(server: false, people: 60);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Two_dispatchers_send_each_push_once_on_the_server() =>
        TwoDispatchersAsync(server: true, people: 250);

    // The rows and the cursor of a page are saved together, so a page that runs
    // again after a lost lease finds its rows.
    [Fact]
    public async Task A_page_that_runs_again_writes_no_second_push()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1");
        NotificationDeliveryRecord before = await push.DeliveryAsync();
        await push.DrainAsync();
        await using (DbContext context = push.Fixture.Open(0))
        {
            await context
                .Set<NotificationDeliveryRecord>()
                .Where(row => row.Id == before.Id)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            NotificationDeliveryState.Pending
                        )
                        .SetProperty(row => row.Cursor, before.Cursor)
                );
        }

        await push.DrainAsync();

        Assert.Single(push.Phones.Sent);
        Assert.Single(await push.RowsAsync());
        Assert.Equal(
            NotificationDeliveryState.Done,
            (await push.DeliveryAsync()).State
        );
    }

    [Fact]
    public async Task A_group_ends_at_the_maximum_of_people_with_a_device()
    {
        await using Push push = await Push.StartAsync(notifications: options =>
            options.MaxGroupRecipients = 3
        );
        push.Fixture.Access.PageSize = 2;
        push.Fixture.Access.Members["team"] =
        [
            .. Enumerable.Range(1, 7).Select(Subject),
        ];
        foreach (int number in Enumerable.Range(1, 7))
        {
            push.Phones.Add(Subject(number), "x" + number, "y" + number);
        }

        await push.Fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team"), PushType)
        );
        await push.DrainAsync();

        Assert.Equal(6, push.Phones.Sent.Length);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task What_the_person_has_read_is_not_pushed(bool all)
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        InboxPublishResult result = await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        ClaimsPrincipal reader = push.Fixture.Access.Reader(
            "ada",
            "a/1",
            Subject(1)
        );
        if (all)
        {
            await push.Fixture.Inbox.ReadAllAsync(reader, "a/1");
        }
        else
        {
            await push.Fixture.Inbox.MarkReadAsync(
                reader,
                "a/1",
                result.NotificationId
            );
        }

        await push.DrainAsync();

        Assert.Empty(push.Phones.Sent);
        Assert.Equal(
            NotificationPushState.Skipped,
            (await push.RowsAsync()).Single().State
        );
    }

    [Fact]
    public async Task A_choice_or_a_removed_device_counts_up_to_the_send()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        push.Phones.Add(Subject(2), "b");
        await push.PublishAsync(1, "s-1");
        await push.PublishAsync(2, "s-2");
        for (int pass = 0; pass < 3; pass++)
        {
            await push.Dispatcher.FanOutPushesAsync(Database, default);
        }
        Assert.Equal(2, (await push.RowsAsync()).Length);

        await push.SettingAsync(Subject(1), InboxSetting.Off);
        push.Phones.Devices.Clear();
        push.Phones.Add(Subject(1), "a");
        push.Phones.Add(Subject(2), "new");
        await push.DrainAsync();

        Assert.Empty(push.Phones.Sent);
        Assert.All(await push.RowsAsync(), row =>
            Assert.Equal(NotificationPushState.Skipped, row.State)
        );
    }

    [Fact]
    public Task Who_lost_the_right_gets_no_push_that_waited() =>
        HiddenAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Who_lost_the_right_gets_no_push_that_waited_on_the_server() =>
        HiddenAsync(server: true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_push_waits_while_nobody_can_say_who_may_see_it(
        bool hangs
    )
    {
        await using Push push = await Push.StartAsync(options =>
            options.PushTimeout = TimeSpan.FromSeconds(1)
        );
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        push.Fixture.Access.OnVisible = token =>
            hangs
                ? Task.Delay(Timeout.Infinite, token)
                : throw new InvalidOperationException("down");

        await push.DrainAsync();
        Assert.Empty(push.Phones.Sent);
        Assert.Equal(
            NotificationPushState.Pending,
            (await push.RowsAsync()).Single().State
        );

        push.Fixture.Access.OnVisible = null;
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(15));
        await push.DrainAsync();
        Assert.Single(push.Phones.Sent);
    }

    [Fact]
    public async Task A_push_nobody_can_check_ends_at_its_deadline()
    {
        await using Push push = await Push.StartAsync(options =>
            options.PushMaxAge = TimeSpan.FromMinutes(1)
        );
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        push.Fixture.Access.OnVisible = _ =>
            throw new InvalidOperationException("down");

        for (int round = 0; round < 5; round++)
        {
            await push.DrainAsync();
            push.Fixture.Clock.Advance(TimeSpan.FromSeconds(50));
        }

        Assert.Empty(push.Phones.Sent);
        Assert.Equal(
            NotificationPushState.Dropped,
            (await push.RowsAsync()).Single().State
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_late_push_is_dropped(bool fannedOut)
    {
        await using Push push = await Push.StartAsync(options =>
            options.PushMaxAge = TimeSpan.FromMinutes(10)
        );
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1");
        if (fannedOut)
        {
            await push.Dispatcher.FanOutPushesAsync(Database, default);
        }
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(10));

        await push.DrainAsync();

        Assert.Empty(push.Phones.Sent);
        NotificationPushRecord[] rows = await push.RowsAsync();
        if (fannedOut)
        {
            Assert.Equal(
                NotificationPushState.Dropped,
                Assert.Single(rows).State
            );
        }
        else
        {
            Assert.Empty(rows);
            Assert.Equal(
                NotificationDeliveryState.Dropped,
                (await push.DeliveryAsync()).State
            );
        }
    }

    [Fact]
    public async Task A_push_ends_with_its_notification()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1");
        DateTimeOffset end = push.Fixture.Clock.Now.AddMinutes(5);
        await using (DbContext context = push.Fixture.Open(0))
        {
            await context
                .Set<NotificationRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ExpiresUtcTicks, end.UtcTicks)
                );
        }

        await push.DrainAsync();

        Assert.Equal(end, Assert.Single(push.Phones.Sent).ExpiresAt);
    }

    [Fact]
    public async Task A_device_that_is_gone_is_reported_once_and_a_refusal_never()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "gone", "refused", "good");
        push.Phones.Answer = (item, _) =>
            new(
                item.Device switch
                {
                    "gone" => InboxPushOutcome.Gone,
                    "refused" => InboxPushOutcome.Refused,
                    _ => InboxPushOutcome.Sent,
                }
            );
        await push.PublishAsync(1, "s-1");
        await push.DrainAsync();
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(30));
        await push.DrainAsync();

        Assert.Equal(3, push.Phones.Sent.Length);
        Assert.Equal(
            ("a/1", new InboxPushDevice(Subject(1), "gone")),
            Assert.Single(push.Phones.Forgotten)
        );
        Assert.Equal(
            [
                NotificationPushState.Sent,
                NotificationPushState.Gone,
                NotificationPushState.Refused,
            ],
            (await push.RowsAsync()).Select(row => row.State).Order()
        );
    }

    [Fact]
    public async Task A_device_that_hangs_holds_no_other()
    {
        await using Push push = await Push.StartAsync(options =>
            options.PushTimeout = TimeSpan.FromSeconds(1)
        );
        push.Phones.Add(Subject(1), "hangs", "b", "c");
        var never = new TaskCompletionSource();
        // It ignores its token.
        push.Phones.OnSend = (item, _) =>
            item.Device == "hangs" ? never.Task : Task.CompletedTask;
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);

        Task<bool> pass = push
            .Dispatcher.SendPushesAsync(Database, default)
            .AsTask();
        await pass.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(
            [
                NotificationPushState.Pending,
                NotificationPushState.Sent,
                NotificationPushState.Sent,
            ],
            (await push.RowsAsync()).Select(row => row.State).Order()
        );
    }

    [Fact]
    public async Task A_type_chooses_what_the_locked_screen_shows()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        push.Phones.Add(Subject(2), "b");
        push.Fixture.Directory.Locales[Subject(2)] = "it-CH";

        await push.PublishAsync(1, "s-1", TitleType);
        await push.DrainAsync();
        Assert.Equal(("Ticket for Ada", null), Shown(push.Phones.Sent[0]));

        await push.PublishAsync(1, "s-2", FixedType);
        await push.DrainAsync();
        Assert.Equal(("News", null), Shown(push.Phones.Sent[1]));

        await push.PublishAsync(2, "s-3", FixedType);
        await push.DrainAsync();
        Assert.Equal(("Novità", "Apri l'app"), Shown(push.Phones.Sent[2]));
    }

    [Fact]
    public async Task No_log_or_text_names_a_device_or_what_it_shows()
    {
        using var logs = new Lines();
        await using Push push = await Push.StartAsync(extra: services =>
            services.AddLogging(logging =>
                logging.SetMinimumLevel(LogLevel.Trace).AddProvider(logs)
            )
        );
        push.Phones.Add(Subject(1), "secret-device");
        push.Phones.Answer = (item, _) =>
            throw new InvalidOperationException(item.Device + item.Title);
        await push.PublishAsync(1, "s-1");
        await push.DrainAsync();

        InboxPush item = Assert.Single(push.Phones.Sent);
        string all = string.Join(
            '\n',
            [
                .. logs.Texts,
                item.ToString(),
                new InboxPushDevice(Subject(1), "secret-device").ToString(),
                (await push.RowsAsync()).Single().ToString(),
            ]
        );
        Assert.Contains(
            "A notification push of database 0 failed with InvalidOperationException.",
            all,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("secret-device", all, StringComparison.Ordinal);
        Assert.DoesNotContain("Ticket for", all, StringComparison.Ordinal);
        Assert.DoesNotContain(
            Subject(1).UserId.ToString(),
            all,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task Every_end_of_a_push_is_counted()
    {
        using var counts = new Counts();
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a", "gone", "refused", "waits");
        push.Phones.Add(Subject(2), "read");
        push.Phones.Add(Subject(3), "hidden");
        push.Phones.Answer = (item, _) =>
            new(
                item.Device switch
                {
                    "gone" => InboxPushOutcome.Gone,
                    "refused" => InboxPushOutcome.Refused,
                    "waits" => InboxPushOutcome.Retry,
                    _ => InboxPushOutcome.Sent,
                }
            );
        await push.PublishAsync(1, "s-1");
        await push.DrainAsync();
        InboxPublishResult read = await push.PublishAsync(2, "s-2");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        await push.Fixture.Inbox.MarkReadAsync(
            push.Fixture.Access.Reader("bob", "a/1", Subject(2)),
            "a/1",
            read.NotificationId
        );
        await push.PublishAsync(3, "s-4");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        push.Fixture.Access.Hidden[Subject(3)] = true;
        await push.DrainAsync();
        await push.PublishAsync(2, "s-3");
        push.Fixture.Clock.Advance(TimeSpan.FromHours(1));
        await push.DrainAsync();

        Assert.Equal(
            [
                "dropped stage=fan_out",
                "dropped stage=send",
                "gone",
                "refused",
                "retried",
                "sent",
                "skipped reason=hidden",
                "skipped reason=read",
            ],
            counts.Seen.Order(StringComparer.Ordinal)
        );
    }

    // The ports ignore their token: only the dispatcher can leave them.
    [Theory]
    [InlineData("expand")]
    [InlineData("visible")]
    [InlineData("devices")]
    [InlineData("directory")]
    public async Task A_port_that_hangs_ends_the_page_of_the_fan_out(
        string port
    )
    {
        var never = new TaskCompletionSource();
        await using Push push = await Push.StartAsync(options =>
            options.PushTimeout = TimeSpan.FromSeconds(1)
        );
        push.Phones.Add(Subject(1), "a");
        push.Fixture.Access.Members["team"] = [Subject(1)];
        switch (port)
        {
            case "expand":
                push.Fixture.Access.BeforeExpand = _ => never.Task;
                break;
            case "visible":
                push.Fixture.Access.OnVisible = _ => never.Task;
                break;
            case "devices":
                push.Phones.OnFind = _ => never.Task;
                break;
            default:
                push.Fixture.Directory.OnResolve = () => never.Task;
                break;
        }
        await push.Fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team"), PushType)
        );

        Assert.False(
            await push
                .Dispatcher.FanOutPushesAsync(Database, default)
                .AsTask()
                .WaitAsync(TimeSpan.FromSeconds(30))
        );

        // Tried again after its lease.
        push.Fixture.Access.BeforeExpand = null;
        push.Fixture.Access.OnVisible = null;
        push.Phones.OnFind = null;
        push.Fixture.Directory.OnResolve = null;
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(3));
        await push.DrainAsync();
        Assert.Single(push.Phones.Sent);
    }

    [Fact]
    public async Task A_device_store_that_hangs_does_not_hold_realtime_and_mail()
    {
        var asked = new TaskCompletionSource();
        var never = new TaskCompletionSource();
        await using Push push = await Push.StartAsync(options =>
        {
            options.PollInterval = TimeSpan.FromMilliseconds(20);
            options.IdleInterval = TimeSpan.FromMilliseconds(50);
            // Far longer than the test waits.
            options.PushTimeout = TimeSpan.FromMinutes(1);
        });
        push.Phones.Add(Subject(1), "a");
        push.Phones.OnFind = _ =>
        {
            asked.TrySetResult();
            return never.Task;
        };
        push.Fixture.Directory.Addresses[Subject(1)] = "ada@example.com";
        await push.Dispatcher.StartAsync(default);
        try
        {
            await push.PublishAsync(1, "s-1");
            push.Dispatcher.Passes.Hint(0);
            await asked.Task.WaitAsync(TimeSpan.FromSeconds(30));
            push.Fixture.Channel.Notices.Clear();

            await push.PublishAsync(1, "s-2", TicketType);
            push.Dispatcher.Passes.Hint(0);

            using var guard = new CancellationTokenSource(
                TimeSpan.FromSeconds(30)
            );
            while (
                push.Fixture.Outbox.Items.IsEmpty
                || push.Fixture.Channel.Notices.IsEmpty
            )
            {
                await Task.Delay(20, guard.Token);
            }
        }
        finally
        {
            never.SetResult();
            await push.Dispatcher.StopAsync(default);
        }
    }

    // A hint of the save reaches the fan-out too.
    [Fact]
    public async Task A_hint_passes_the_fan_out_at_once()
    {
        await using Push push = await Push.StartAsync();
        NotificationDispatcher dispatcher = push.Dispatcher;
        await Task.WhenAll(
            await dispatcher.PushFanOuts!.StartDueAsync(default)
        );
        Assert.Empty(await dispatcher.PushFanOuts.StartDueAsync(default));

        dispatcher.Passes.Hint(0);

        await Assert.Single(
            await dispatcher.PushFanOuts.StartDueAsync(default)
        );
    }

    // One of them holds its place, and the others leave through the rest: also
    // one that falls due meanwhile.
    [Fact]
    public async Task A_push_that_hangs_holds_its_own_place_only()
    {
        await using Push push = await Push.StartAsync(options =>
        {
            options.PollInterval = TimeSpan.FromMilliseconds(20);
            options.PushTimeout = TimeSpan.FromMinutes(1);
        });
        string[] others =
        [
            .. Enumerable.Range(1, 50).Select(item => "d" + item),
        ];
        push.Phones.Add(Subject(1), ["hangs", .. others]);
        push.Phones.Add(Subject(2), "late");
        var release = new TaskCompletionSource();
        push.Phones.OnSend = (item, _) =>
            item.Device == "hangs" ? release.Task : Task.CompletedTask;
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);

        Task<bool> pass = push
            .Dispatcher.SendPushesAsync(Database, default)
            .AsTask();
        await push.SentAsync(51);
        await push.PublishAsync(2, "s-2");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        await push.SentAsync(52);
        Assert.False(pass.IsCompleted);
        release.SetResult();

        Assert.True(await pass);
        Assert.All(await push.RowsAsync(), row =>
        {
            Assert.Equal(NotificationPushState.Sent, row.State);
            Assert.Equal(1, row.Attempts);
        });
    }

    // The sends end one after the other: a claim for each of them would ask as
    // many questions as there are people.
    [Fact]
    public async Task People_are_asked_about_together_also_when_sends_end_one_by_one()
    {
        await using Push push = await Push.StartAsync(options =>
            options.PollInterval = TimeSpan.FromSeconds(10)
        );
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, 200).Select(Subject),
        ];
        push.Fixture.Access.Members["team"] = members;
        foreach (AuthenticationSubject member in members)
        {
            push.Phones.Add(member, "d" + member.UserId);
        }
        using var one = new SemaphoreSlim(1);
        push.Phones.OnSend = async (_, token) =>
        {
            await one.WaitAsync(token);
            await Task.Delay(5, token);
            one.Release();
        };
        await push.Fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team"), PushType)
        );
        while (await push.Dispatcher.FanOutPushesAsync(Database, default)) { }
        push.Fixture.Access.VisibleCalls.Clear();

        await push.DrainAsync();

        Assert.Equal(200, push.Phones.Sent.Length);
        Assert.InRange(push.Fixture.Access.VisibleCalls.Count, 10, 25);
    }

    // More of them than there are places, all due before the one that works.
    [Fact]
    public async Task A_new_push_passes_many_that_hang()
    {
        await using Push push = await Push.StartAsync(options =>
            options.PushTimeout = TimeSpan.FromMinutes(1)
        );
        push.Phones.Add(
            Subject(1),
            [.. Enumerable.Range(1, 60).Select(item => "hangs" + item)]
        );
        push.Phones.Add(Subject(2), "works");
        int most = 0;
        int now = 0;
        var release = new TaskCompletionSource();
        push.Phones.OnSend = async (item, _) =>
        {
            if (item.Device != "works")
            {
                InterlockedMax(ref most, Interlocked.Increment(ref now));
                await release.Task;
                Interlocked.Decrement(ref now);
            }
        };
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await push.PublishAsync(2, "s-2");
        await push.Dispatcher.FanOutPushesAsync(Database, default);

        Task<bool> pass = push
            .Dispatcher.SendPushesAsync(Database, default)
            .AsTask();
        await push.WaitAsync(NotificationPushState.Sent);
        Assert.Contains(push.Phones.Sent, item => item.Device == "works");
        Assert.False(pass.IsCompleted);
        release.SetResult();
        await pass;

        Assert.InRange(most, 1, NotificationDispatcher.PushPlaces);
    }

    [Fact]
    public async Task Pushes_that_hang_do_not_make_the_others_wait_for_the_next_poll()
    {
        await using Push push = await Push.StartAsync(options =>
        {
            options.PollInterval = TimeSpan.FromMinutes(10);
            options.IdleInterval = TimeSpan.FromMinutes(10);
            options.PushTimeout = TimeSpan.FromMinutes(1);
        });
        push.Phones.Add(
            Subject(1),
            [.. Enumerable.Range(1, 15).Select(item => "hangs" + item)]
        );
        push.Phones.Add(
            Subject(2),
            [.. Enumerable.Range(1, 40).Select(item => "works" + item)]
        );
        var release = new TaskCompletionSource();
        var worked = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        int left = 40;
        push.Phones.OnSend = async (item, _) =>
        {
            if (item.Device.StartsWith("hangs", StringComparison.Ordinal))
            {
                await release.Task;
            }
            else if (Interlocked.Decrement(ref left) == 0)
            {
                worked.SetResult();
            }
        };
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await push.PublishAsync(2, "s-2");
        await push.Dispatcher.FanOutPushesAsync(Database, default);

        Task<bool> pass = push
            .Dispatcher.SendPushesAsync(Database, default)
            .AsTask();
        try
        {
            await worked.Task.WaitAsync(TimeSpan.FromSeconds(60));
            Assert.False(pass.IsCompleted);
        }
        finally
        {
            release.SetResult();
            await pass;
        }
    }

    [Fact]
    public async Task Dead_devices_are_forgotten_some_at_a_time()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(
            Subject(1),
            [.. Enumerable.Range(1, 50).Select(item => "gone" + item)]
        );
        push.Phones.Answer = (_, _) => new(InboxPushOutcome.Gone);
        int most = 0;
        int now = 0;
        push.Phones.OnForget = async () =>
        {
            InterlockedMax(ref most, Interlocked.Increment(ref now));
            await Task.Delay(20);
            Interlocked.Decrement(ref now);
        };
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);

        await push.Dispatcher.SendPushesAsync(Database, default);

        Assert.Equal(50, push.Phones.Forgotten.Count);
        Assert.InRange(most, 2, NotificationDispatcher.PushPlaces);
    }

    [Fact]
    public async Task What_expires_while_the_ports_answer_is_not_sent()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        push.Phones.OnFind = _ =>
        {
            push.Fixture.Clock.Advance(TimeSpan.FromHours(1));
            return Task.CompletedTask;
        };

        await push.Dispatcher.SendPushesAsync(Database, default);

        Assert.Empty(push.Phones.Sent);
        Assert.Equal(
            NotificationPushState.Dropped,
            (await push.RowsAsync()).Single().State
        );
    }

    [Fact]
    public async Task A_pass_that_fails_marks_its_span()
    {
        var flow = new AsyncLocal<bool> { Value = true };
        var ended = new ConcurrentQueue<Activity>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "Tasselli.Notifications",
            Sample = (ref _) =>
                flow.Value
                    ? ActivitySamplingResult.AllData
                    : ActivitySamplingResult.None,
            ActivityStopped = ended.Enqueue,
        };
        ActivitySource.AddActivityListener(listener);
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        int reads = 0;
        push.Fixture.Commands.AfterReader = command =>
            command.CommandText.Contains(
                "notification_pushes",
                StringComparison.Ordinal
            )
            && ++reads == 3
                ? throw new InvalidOperationException("down")
                : Task.CompletedTask;

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await push.Dispatcher.SendPushesAsync(Database, default)
        );

        Activity span = Assert.Single(ended, item =>
            item.OperationName == "tasselli.notifications.push_delivery"
        );
        Assert.Equal(ActivityStatusCode.Error, span.Status);
        Assert.Null(span.StatusDescription);
        Assert.Equal(
            nameof(InvalidOperationException),
            span.GetTagItem("error.type")
        );
    }

    [Fact]
    public async Task A_host_without_push_runs_and_maps_nothing_more()
    {
        await using NotificationStoreFixture fixture = await CreateAsync();
        fixture.Commands.Recording = true;
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();
        await dispatcher.StartAsync(default);
        await dispatcher.StopAsync(default);
        await fixture.PublishAsync(Publication("a/1", "s-1"));
        while (await dispatcher.PassAsync(Database, default)) { }

        Assert.Null(dispatcher.PushPasses);
        Assert.Null(dispatcher.PushUrgents);
        Assert.Null(dispatcher.PushRemovals);
        Assert.DoesNotContain(fixture.Commands.Executed, command =>
            command.Text.Contains("push", StringComparison.OrdinalIgnoreCase)
        );
        await using DbContext context = fixture.Open(0);
        Assert.Null(
            context.Model.FindEntityType(typeof(NotificationPushRecord))
        );
        IRecoveryStep step = Assert.Single(
            fixture.Services.GetServices<IRecoveryStep>()
        );
        Assert.DoesNotContain(
            "notification_pushes",
            await ((IRecoveryTables)step).TablesAsync(default)
        );
        RecoveryStepResult restored = await step.RunAsync(
            new FakeRecoveryContext { Hold = fixture.Clock.Now },
            default
        );
        Assert.DoesNotContain("pushes", restored.Counts.Keys);
        Assert.DoesNotContain(
            await context.Set<NotificationDeliveryRecord>().ToArrayAsync(),
            row => row.Channel == NotificationDeliveryChannel.Push
        );
    }

    [Theory]
    [InlineData("ports", "IInboxPushDevices")]
    [InlineData("table", "ApplyTasselliNotificationPush")]
    [InlineData("account", "ApplyTasselliNotificationPush")]
    [InlineData("texts", "helpdesk.push.odd")]
    [InlineData("none", null)]
    public async Task The_start_says_what_is_missing(
        string missing,
        string? message
    )
    {
        await using NotificationStoreFixture fixture = await CreateAsync(
            tenants: missing == "account",
            context: missing == "table"
                ? null
                : options => new PushStoreContext(options),
            extra: services =>
            {
                Push.AddTypes(services);
                if (missing == "texts")
                {
                    services.AddTasselliNotificationTypes(types =>
                        types.Add("helpdesk.push.odd", type =>
                            type.PublisherTexts()
                                .Allow(InboxChannel.Push)
                                .PushText(
                                    new InboxPublicationText("it", "x", "")
                                )
                        )
                    );
                }
                if (missing != "ports")
                {
                    var phones = new FakePhones();
                    services.AddSingleton<IInboxPushDevices>(phones);
                    services.AddSingleton<IInboxPushSender>(phones);
                }
            }
        );
        NotificationDispatcher dispatcher =
            fixture.Services.GetRequiredService<NotificationDispatcher>();

        if (message is null)
        {
            await dispatcher.StartAsync(default);
            await dispatcher.StopAsync(default);
            return;
        }
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                dispatcher.StartAsync(default)
            );
        Assert.Contains(message, error.Message, StringComparison.Ordinal);
    }

    // The whole host: the hint of the publication, the fan-out and the passes
    // that send.
    [Fact]
    public async Task A_running_host_sends_the_push()
    {
        await using Push push = await Push.StartAsync(options =>
            options.PollInterval = TimeSpan.FromMilliseconds(10)
        );
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1");
        await push.Dispatcher.StartAsync(default);
        try
        {
            await push.WaitAsync(NotificationPushState.Sent);
        }
        finally
        {
            await push.Dispatcher.StopAsync(default);
        }
        Assert.Single(push.Phones.Sent);
    }

    [Fact]
    public Task The_purge_takes_old_pushes_and_those_of_what_expired() =>
        PurgeAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task The_purge_takes_old_pushes_on_the_server() =>
        PurgeAsync(server: true);

    [Fact]
    public Task An_erasure_takes_the_pushes_of_the_person() =>
        ErasureAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task An_erasure_takes_the_pushes_on_the_server() =>
        ErasureAsync(server: true);

    [Theory]
    [InlineData(RecoveryPurpose.Production)]
    [InlineData(RecoveryPurpose.Copy)]
    public Task A_restore_sends_no_push_that_waited(RecoveryPurpose purpose) =>
        RecoveryAsync(server: false, purpose);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_restore_sends_no_push_that_waited_on_the_server() =>
        RecoveryAsync(server: true, RecoveryPurpose.Production);

    private static (string, string?) Shown(InboxPush push) =>
        (push.Title, push.Text);

    private static async Task TriedAgainAsync(bool server)
    {
        await using Push push = await Push.StartAsync(server: server);
        push.Phones.Add(Subject(1), "a", "b", "c");
        push.Phones.Answer = (item, number) =>
            item.Device != "b" ? new(InboxPushOutcome.Sent)
            : number == 1 ? new(InboxPushOutcome.Retry)
            : number == 2 ? throw new InvalidOperationException("down")
            : new(InboxPushOutcome.Sent);
        await push.PublishAsync(1, "s-1");

        await push.DrainAsync();
        Assert.Equal(3, push.Phones.Sent.Length);
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(14));
        await push.DrainAsync();
        Assert.Equal(3, push.Phones.Sent.Length);
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await push.DrainAsync();
        Assert.Equal(4, push.Phones.Sent.Length);
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(44));
        await push.DrainAsync();
        Assert.Equal(4, push.Phones.Sent.Length);
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await push.DrainAsync();
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(30));
        await push.DrainAsync();

        Assert.Equal(
            ["a", "b", "b", "b", "c"],
            push.Phones.Sent.Select(item => item.Device).Order()
        );
        Assert.Single(
            push.Phones.Sent.Select(item => item.CollapseId).Distinct()
        );
        Assert.All(await push.RowsAsync(), row =>
            Assert.Equal(NotificationPushState.Sent, row.State)
        );
    }

    private static void InterlockedMax(ref int target, int value)
    {
        int seen = Volatile.Read(ref target);
        while (
            value > seen
            && Interlocked.CompareExchange(ref target, value, seen) is var was
            && was != seen
        )
        {
            seen = was;
        }
    }

    private static async Task HiddenAsync(bool server)
    {
        await using Push push = await Push.StartAsync(server: server);
        for (int number = 1; number <= 3; number++)
        {
            push.Phones.Add(Subject(number), "d" + number);
        }
        push.Fixture.Access.Members["team"] =
        [
            .. Enumerable.Range(1, 3).Select(Subject),
        ];
        push.Phones.Answer = (_, number) =>
            new(number == 1 ? InboxPushOutcome.Retry : InboxPushOutcome.Sent);
        await push.Fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team"), PushType)
        );
        await push.DrainAsync();
        Assert.Equal(3, push.Phones.Sent.Length);

        push.Fixture.Access.Hidden[Subject(2)] = true;
        push.Fixture.Access.VisibleCalls.Clear();
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(15));
        await push.DrainAsync();

        Assert.Equal(
            ["d1", "d3"],
            push.Phones.Sent.Skip(3).Select(item => item.Device).Order()
        );
        // One question for the three of them.
        Assert.Equal(3, Assert.Single(push.Fixture.Access.VisibleCalls).Length);
        NotificationPushRecord hidden = Assert.Single(
            await push.RowsAsync(),
            row => row.State == NotificationPushState.Skipped
        );
        Assert.Equal(NotificationSubjects.Key(Subject(2)), hidden.SubjectKey);
        Assert.Null(hidden.SubjectAuthority);
    }

    private static async Task TwoDispatchersAsync(bool server, int people)
    {
        await using Push push = await Push.StartAsync(server: server);
        AuthenticationSubject[] members =
        [
            .. Enumerable.Range(1, people).Select(Subject),
        ];
        push.Fixture.Access.Members["team"] = members;
        push.Fixture.Access.PageSize = 40;
        foreach ((int number, AuthenticationSubject member) in members.Index())
        {
            push.Phones.Add(member, "x" + number, "y" + number);
        }
        await push.Fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team"), PushType)
        );
        await push.Fixture.PublishAsync(
            Publication("a/1", "s-2", InboxAudience.ForGroup("team"), PushType)
        );
        using IHost other = push.Another();
        NotificationDispatcher[] dispatchers =
        [
            push.Dispatcher,
            other.Services.GetRequiredService<NotificationDispatcher>(),
        ];
        for (int round = 0; round < 2; round++)
        {
            await Task.WhenAll(
                dispatchers.Select(dispatcher =>
                    Task.Run(() => Push.DrainAsync(dispatcher))
                )
            );
        }

        Assert.Equal(4 * people, push.Phones.Sent.Length);
        Assert.Equal(
            4 * people,
            push.Phones.Sent.Select(item => (item.Device, item.CollapseId))
                .Distinct()
                .Count()
        );
        Assert.All(await push.RowsAsync(), row =>
            Assert.Equal(NotificationPushState.Sent, row.State)
        );
    }

    private static async Task PurgeAsync(bool server)
    {
        await using Push push = await Push.StartAsync(
            options => options.PushRemovalWindow = TimeSpan.Zero,
            server: server
        );
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1");
        await push.DrainAsync();

        push.Fixture.Clock.Advance(TimeSpan.FromHours(25));
        await push.Dispatcher.MaintainAsync(Database, default);
        Assert.Single(await push.RowsAsync());
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await push.Dispatcher.MaintainAsync(Database, default);
        Assert.Empty(await push.RowsAsync());

        await push.PublishAsync(1, "s-2");
        await push.DrainAsync();
        await using DbContext context = push.Fixture.Open(0);
        await context
            .Set<NotificationRecord>()
            .ExecuteUpdateAsync(update =>
                update.SetProperty(row => row.ExpiresUtcTicks, 1)
            );
        await push.Dispatcher.MaintainAsync(Database, default);
        Assert.Empty(await push.RowsAsync());
        Assert.Empty(await context.Set<NotificationRecord>().ToArrayAsync());
    }

    private static async Task ErasureAsync(bool server)
    {
        await using Push push = await Push.StartAsync(
            server: server,
            extra: services => services.AddTasselliNotificationErasure()
        );
        push.Phones.Add(Subject(1), "a");
        push.Phones.Add(Subject(2), "b");
        push.Phones.Answer = (_, _) => new(InboxPushOutcome.Retry);
        push.Fixture.Access.Members["team"] = [Subject(1), Subject(2)];
        await push.PublishAsync(1, "own");
        await push.Fixture.PublishAsync(
            Publication("a/1", "team", InboxAudience.ForGroup("team"), PushType)
        );
        await push.DrainAsync();
        Assert.Equal(3, (await push.RowsAsync()).Length);

        ISubjectErasureStore store = Assert.Single(
            push.Fixture.Services.GetServices<ISubjectErasureStore>()
        );
        SubjectErasureStoreReport report = Assert.Single(
            await store.EraseAsync(
                Push.Erasing(Subject(1)),
                CancellationToken.None
            )
        );

        Assert.Equal(SubjectErasureOutcome.Done, report.Outcome);
        Assert.Equal(
            NotificationSubjects.Key(Subject(2)),
            Assert.Single(await push.RowsAsync()).SubjectKey
        );
    }

    private static async Task RecoveryAsync(
        bool server,
        RecoveryPurpose purpose
    )
    {
        await using Push push = await Push.StartAsync(server: server);
        push.Phones.Add(Subject(1), "a");
        push.Phones.Answer = (_, _) =>
            new(InboxPushOutcome.Retry, TimeSpan.FromMinutes(30));
        await push.PublishAsync(1, "tried");
        await push.DrainAsync();
        await push.PublishAsync(1, "waiting");
        // The retry of the first is due after the hold.
        var run = new FakeRecoveryContext
        {
            Purpose = purpose,
            Hold = push.Fixture.Clock.Now.AddMinutes(-1),
        };

        IRecoveryStep step = Assert.Single(
            push.Fixture.Services.GetServices<IRecoveryStep>()
        );
        RecoveryStepResult result = await step.RunAsync(run, default);
        push.Phones.Answer = null;
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(31));
        await push.DrainAsync();

        Assert.Equal(1, result.Counts["pushes"]);
        Assert.Equal(1, result.Counts["dropped"]);
        Assert.Single(push.Phones.Sent);
        NotificationPushRecord row = Assert.Single(await push.RowsAsync());
        Assert.Equal(NotificationPushState.Dropped, row.State);
        Assert.Null(row.SubjectAuthority);
        Assert.Contains(
            "notification_pushes",
            await ((IRecoveryTables)step).TablesAsync(default)
        );
    }

    private sealed class PushStoreContext(
        DbContextOptions<TenantStoreContext> options
    ) : TenantStoreContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.ApplyTasselliNotificationPush();
        }
    }

    private sealed class RemovalStoreContext(
        DbContextOptions<TenantStoreContext> options
    ) : TenantStoreContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            modelBuilder.ApplyTasselliNotificationPush();
            modelBuilder.ApplyTasselliNotificationWithdrawal();
        }
    }

    // The phones of the people and what Apple and Google would answer.
    private sealed class FakePhones : IInboxPushDevices, IInboxPushSender
    {
        private readonly ConcurrentQueue<InboxPush> _sent = [];
        private readonly ConcurrentDictionary<string, int> _numbers = [];

        public ConcurrentDictionary<
            AuthenticationSubject,
            string[]
        > Devices { get; } = [];

        public ConcurrentQueue<(
            string Scope,
            InboxPushDevice Device
        )> Forgotten { get; } = [];

        // The n-th push of one device, from 1; Sent without it.
        public Func<InboxPush, int, InboxPushResult>? Answer { get; set; }

        public Func<InboxPush, CancellationToken, Task>? OnSend { get; set; }

        public Func<Task>? OnForget { get; set; }

        // Awaited in FindAsync when set.
        public Func<CancellationToken, Task>? OnFind { get; set; }

        public InboxPush[] Sent => [.. _sent];

        public ConcurrentQueue<InboxPushRemoval> Removals { get; } = [];

        // The n-th removal in all, from 1; Sent without it.
        public Func<
            InboxPushRemoval,
            int,
            InboxPushResult
        >? AnswerRemoval { get; set; }

        public Func<
            InboxPushRemoval,
            CancellationToken,
            Task
        >? OnRemove { get; set; }

        public void Add(
            AuthenticationSubject subject,
            params string[] devices
        ) => Devices[subject] = devices;

        public async ValueTask<IReadOnlyList<InboxPushDevice>> FindAsync(
            string scope,
            IReadOnlyList<AuthenticationSubject> subjects,
            CancellationToken cancellationToken
        )
        {
            if (OnFind is { } hook)
            {
                await hook(cancellationToken);
            }
            return
            [
                .. subjects.SelectMany(subject =>
                    Devices
                        .GetValueOrDefault(subject, [])
                        .Select(device => new InboxPushDevice(subject, device))
                ),
            ];
        }

        public async ValueTask ForgetAsync(
            string scope,
            InboxPushDevice device,
            CancellationToken cancellationToken
        )
        {
            Forgotten.Enqueue((scope, device));
            if (OnForget is { } forget)
            {
                await forget();
            }
        }

        public async Task<InboxPushResult> SendAsync(
            InboxPush push,
            CancellationToken cancellationToken
        )
        {
            _sent.Enqueue(push);
            int number = _numbers.AddOrUpdate(push.Device, 1, (_, count) =>
                count + 1
            );
            if (OnSend is { } hook)
            {
                await hook(push, cancellationToken);
            }
            return Answer?.Invoke(push, number) ?? new(InboxPushOutcome.Sent);
        }

        public async Task<InboxPushResult> RemoveAsync(
            InboxPushRemoval removal,
            CancellationToken cancellationToken
        )
        {
            int number;
            lock (Removals)
            {
                Removals.Enqueue(removal);
                number = Removals.Count;
            }
            if (OnRemove is { } hook)
            {
                await hook(removal, cancellationToken);
            }
            return AnswerRemoval?.Invoke(removal, number)
                ?? new(InboxPushOutcome.Sent);
        }
    }

    // What the push counters get from the flow of one test: tests that run
    // beside it share the meter.
    private sealed class Counts : IDisposable
    {
        private const string Prefix = "tasselli.notifications.push.";

        private readonly AsyncLocal<bool> _flow = new() { Value = true };
        private readonly MeterListener _listener = new();

        public ConcurrentQueue<string> Seen { get; } = [];

        public Counts()
        {
            _listener.InstrumentPublished = (instrument, meter) =>
            {
                if (
                    instrument.Name.StartsWith(Prefix, StringComparison.Ordinal)
                )
                {
                    meter.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>(
                (instrument, _, tags, _) =>
                {
                    if (!_flow.Value)
                    {
                        return;
                    }
                    string text = instrument.Name[Prefix.Length..];
                    foreach (KeyValuePair<string, object?> tag in tags)
                    {
                        text += $" {tag.Key}={tag.Value}";
                    }
                    Seen.Enqueue(text);
                }
            );
            _listener.Start();
        }

        public void Dispose() => _listener.Dispose();
    }

    private sealed class Lines : ILoggerProvider, ILogger
    {
        private readonly ConcurrentQueue<string> _texts = [];

        public string[] Texts => [.. _texts];

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => _texts.Enqueue($"{formatter(state, exception)} {exception}");

        public void Dispose() { }
    }

    private sealed class Push : IAsyncDisposable
    {
        private Action<NotificationDispatcherOptions>? _dispatch;

        public NotificationStoreFixture Fixture { get; private init; } = null!;

        public FakePhones Phones { get; private init; } = null!;

        public NotificationDispatcher Dispatcher =>
            Fixture.Services.GetRequiredService<NotificationDispatcher>();

        public static async Task<Push> StartAsync(
            Action<NotificationDispatcherOptions>? dispatch = null,
            Action<NotificationOptions>? notifications = null,
            bool server = false,
            Action<IServiceCollection>? extra = null,
            bool withdrawal = false
        )
        {
            var phones = new FakePhones();
            return new()
            {
                _dispatch = dispatch,
                Phones = phones,
                Fixture = await CreateAsync(
                    server: server,
                    configure: notifications,
                    dispatch: dispatch,
                    context: options =>
                        withdrawal
                            ? new RemovalStoreContext(options)
                            : new PushStoreContext(options),
                    extra: services =>
                    {
                        Add(services, phones);
                        extra?.Invoke(services);
                    }
                ),
            };
        }

        public static void AddTypes(IServiceCollection services) =>
            services.AddTasselliNotificationTypes(types =>
                types
                    .Add(PushType, type =>
                        type.Catalog(App, "assigned.title", "assigned.text")
                            .Allow(InboxChannel.InApp, InboxChannel.Push)
                    )
                    .Add(TitleType, type =>
                        type.Catalog(App, "assigned.title", "assigned.text")
                            .Allow(InboxChannel.Push)
                            .PushTitleOnly()
                    )
                    .Add(FixedType, type =>
                        type.Catalog(App, "assigned.title", "assigned.text")
                            .Allow(InboxChannel.Push)
                            .PushText(
                                new("en", "News", ""),
                                new("it", "Novità", "Apri l'app")
                            )
                    )
                    .Add(MandatoryPush, type =>
                        type.Catalog(App, "assigned.title", "assigned.text")
                            .Allow(InboxChannel.Push)
                            .Mandatory()
                    )
                    .Add(OffType, type =>
                        type.Catalog(App, "assigned.title", "assigned.text")
                            .Allow(InboxChannel.Push)
                            .Defaults(
                                InboxSetting.Off,
                                InboxSetting.Off,
                                InboxSetting.Off
                            )
                    )
            );

        public static SubjectErasureScope Erasing(
            AuthenticationSubject subject
        ) =>
            new(
                Guid.NewGuid(),
                subject.Authority,
                subject.UserId.ToString("D"),
                NotificationSubjects.Key(subject),
                DateTimeOffset.UnixEpoch
            );

        public static async Task DrainAsync(NotificationDispatcher dispatcher)
        {
            for (int round = 0; round < 1000; round++)
            {
                bool found = await dispatcher.PassAsync(Database, default);
                found |= await dispatcher.FanOutPushesAsync(Database, default);
                found |= await dispatcher.SendPushesAsync(Database, default);
                found |=
                    dispatcher.PushUrgents is not null
                    && await dispatcher.SendUrgentPushesAsync(
                        Database,
                        default
                    );
                found |=
                    dispatcher.PushRemovals is not null
                    && await dispatcher.SendRemovalsAsync(Database, default);
                if (!found)
                {
                    return;
                }
            }
            throw new InvalidOperationException(
                "The dispatcher never went idle."
            );
        }

        public IHost Another() =>
            Fixture.Build(dispatch: _dispatch, extra: services =>
                Add(services, Phones)
            );

        public Task DrainAsync() => DrainAsync(Dispatcher);

        public Task<InboxPublishResult> PublishAsync(
            int subject,
            string source,
            string type = PushType
        ) =>
            Fixture.PublishAsync(
                Publication(
                    "a/1",
                    source,
                    InboxAudience.ForSubject(Subject(subject)),
                    type
                )
            );

        public async Task SettingAsync(
            AuthenticationSubject subject,
            InboxSetting setting,
            string type = PushType,
            string scope = "a/1"
        )
        {
            await using DbContext context = Fixture.Open(0);
            context.Add(
                new NotificationPreferenceRecord
                {
                    SubjectKey = NotificationSubjects.Key(subject),
                    Scope = scope,
                    Type = type,
                    Channel = InboxChannel.Push,
                    Setting = setting,
                }
            );
            await context.SaveChangesAsync();
        }

        public async Task<NotificationPushRecord[]> RowsAsync()
        {
            await using DbContext context = Fixture.Open(0);
            return await context
                .Set<NotificationPushRecord>()
                .AsNoTracking()
                .ToArrayAsync();
        }

        public async Task<NotificationDeliveryRecord> DeliveryAsync()
        {
            await using DbContext context = Fixture.Open(0);
            return await context
                .Set<NotificationDeliveryRecord>()
                .AsNoTracking()
                .SingleAsync(row =>
                    row.Channel == NotificationDeliveryChannel.Push
                );
        }

        public async Task SentAsync(int count)
        {
            using var guard = new CancellationTokenSource(
                TimeSpan.FromSeconds(30)
            );
            while (Phones.Sent.Length < count)
            {
                await Task.Delay(20, guard.Token);
            }
        }

        public async Task WaitAsync(NotificationPushState state)
        {
            using var guard = new CancellationTokenSource(
                TimeSpan.FromSeconds(60)
            );
            while (!(await RowsAsync()).Any(row => row.State == state))
            {
                await Task.Delay(20, guard.Token);
            }
        }

        public ValueTask DisposeAsync() => Fixture.DisposeAsync();

        private static void Add(IServiceCollection services, FakePhones phones)
        {
            AddTypes(services);
            services.AddSingleton<IInboxPushDevices>(phones);
            services.AddSingleton<IInboxPushSender>(phones);
        }
    }
}
