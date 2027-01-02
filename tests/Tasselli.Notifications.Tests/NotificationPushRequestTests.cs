using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Notifications;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Erasure;
using Tasselli.Infrastructure.Notifications;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// The request for a removal is not lost: when a send ended without its mark,
// when the database fails, or when a group is large.
public sealed partial class NotificationPushTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task A_push_that_left_before_a_stop_is_taken_off(bool byPerson) =>
        TakenOverAsync(server: false, byPerson);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_push_that_left_before_a_stop_is_taken_off_on_the_server() =>
        TakenOverAsync(server: true, byPerson: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_push_that_left_before_a_stop_is_removed_on_the_server() =>
        TakenOverAsync(server: true, byPerson: true);

    [Fact]
    public Task A_withdrawal_of_a_large_group_goes_on_after_a_stop() =>
        LargeGroupAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_withdrawal_of_a_large_group_goes_on_after_a_stop_on_the_server() =>
        LargeGroupAsync(server: true);

    // Both change the pushes of the same people.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task A_withdrawal_and_erasures_do_not_stop_each_other_on_the_server()
    {
        const int people = 60;
        using var counts = new Counts();
        await using Push push = await Push.StartAsync(
            server: true,
            extra: services => services.AddTasselliNotificationErasure(),
            withdrawal: true
        );
        await PublishToGroupAsync(push, people, devices: 6);
        await push.DrainAsync();
        await WithdrawAsync(push);
        await push.Dispatcher.PassAsync(Database, default);
        ISubjectErasureStore store = Assert.Single(
            push.Fixture.Services.GetServices<ISubjectErasureStore>()
        );

        await Task.WhenAll(
            Task.Run(async () =>
            {
                while (
                    await push.Dispatcher.SendRemovalsAsync(Database, default)
                ) { }
            }),
            Task.Run(async () =>
            {
                for (int number = people; number > 0; number--)
                {
                    await store.EraseAsync(
                        Push.Erasing(Subject(number)),
                        CancellationToken.None
                    );
                }
            })
        );

        Assert.Empty(await push.RowsAsync());
        Assert.DoesNotContain(counts.Seen, item =>
            item.StartsWith("errors", StringComparison.Ordinal)
        );
    }

    // The next dispatcher takes the push over before the withdrawal is passed
    // on, also once the push is too old to be sent.
    [Theory]
    [InlineData(2)]
    [InlineData(90)]
    public async Task A_takeover_before_the_request_loses_no_removal(
        int minutes
    )
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        await StopAfterSendAsync(push);
        await WithdrawAsync(push);
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(minutes));

        Assert.True(await push.Dispatcher.SendPushesAsync(Database, default));
        Assert.Empty(push.Phones.Removals);
        await push.DrainAsync();

        Assert.Single(push.Phones.Sent);
        Assert.Single(push.Phones.Removals);
    }

    [Fact]
    public async Task A_push_taken_over_too_late_can_still_be_taken_off()
    {
        using var counts = new Counts();
        await using Push push = await Push.StartAsync(withdrawal: true);
        await StopAfterSendAsync(push);
        push.Fixture.Clock.Advance(TimeSpan.FromHours(2));
        await push.DrainAsync();
        Assert.Contains("dropped stage=send", counts.Seen);

        await WithdrawAsync(push);
        await push.DrainAsync();

        Assert.Single(push.Phones.Sent);
        Assert.Single(push.Phones.Removals);
    }

    // The first send can have arrived, whatever the second one answers.
    [Theory]
    [InlineData(InboxPushOutcome.Retry, false)]
    [InlineData(InboxPushOutcome.Retry, true)]
    [InlineData(InboxPushOutcome.Refused, false)]
    public async Task What_a_second_send_answers_does_not_hide_the_first(
        InboxPushOutcome outcome,
        bool during
    )
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        await StopAfterSendAsync(push);
        push.Phones.Answer = (_, _) => new(outcome);
        if (during)
        {
            push.Phones.OnSend = async (_, _) =>
            {
                await WithdrawAsync(push);
                using IHost other = push.Another();
                NotificationDispatcher second =
                    other.Services.GetRequiredService<NotificationDispatcher>();
                await second.PassAsync(Database, default);
                await second.SendRemovalsAsync(Database, default);
            };
        }
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        await push.Dispatcher.SendPushesAsync(Database, default);
        Assert.Equal(2, push.Phones.Sent.Length);

        if (!during)
        {
            await WithdrawAsync(push);
        }
        await push.DrainAsync();
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        await push.DrainAsync();

        Assert.Equal(2, push.Phones.Sent.Length);
        Assert.Single(push.Phones.Removals);
    }

    [Fact]
    public async Task A_push_that_waits_again_after_a_takeover_is_sent()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        await StopAfterSendAsync(push);
        push.Phones.Answer = (_, number) =>
            new(number == 2 ? InboxPushOutcome.Retry : InboxPushOutcome.Sent);
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        await push.DrainAsync();
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(44));
        await push.DrainAsync();
        Assert.Equal(2, push.Phones.Sent.Length);

        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await push.DrainAsync();

        Assert.Equal(3, push.Phones.Sent.Length);
        Assert.Empty(push.Phones.Removals);
        Assert.Equal(
            NotificationPushState.Sent,
            (await push.RowsAsync()).Single().State
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_push_that_surely_did_not_leave_gets_no_removal(
        bool byPerson
    )
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        push.Phones.Answer = (_, _) => new(InboxPushOutcome.Retry);
        InboxPublishResult result = await PublishKeyedAsync(push);
        await push.DrainAsync();

        await EndAsync(push, result.NotificationId, byPerson);
        await push.DrainAsync();
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        await push.DrainAsync();

        Assert.Single(push.Phones.Sent);
        Assert.Empty(push.Phones.Removals);
        NotificationPushRecord row = (await push.RowsAsync()).Single();
        Assert.Equal(NotificationPushState.Skipped, row.State);
        Assert.Null(row.SubjectUserId);
    }

    // Past its own end, and its send is not marked yet.
    [Fact]
    public async Task The_purge_waits_for_the_takeover()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        await StopAfterSendAsync(push);
        await WithdrawAsync(push);
        await push.Dispatcher.PassAsync(Database, default);
        await push.Dispatcher.SendRemovalsAsync(Database, default);
        push.Fixture.Clock.Advance(TimeSpan.FromHours(3));

        await push.Dispatcher.MaintainAsync(Database, default);
        await push.DrainAsync();
        Assert.Single(push.Phones.Removals);

        push.Fixture.Clock.Advance(TimeSpan.FromHours(2));
        await push.Dispatcher.MaintainAsync(Database, default);
        Assert.Empty(await push.RowsAsync());
    }

    // A removal nobody can ask for holds its notification for a day at most.
    [Fact]
    public async Task The_purge_waits_a_day_for_the_request()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        await WithdrawAsync(push);
        while (await push.Dispatcher.PassAsync(Database, default)) { }

        push.Fixture.Clock.Advance(TimeSpan.FromHours(23));
        await push.Dispatcher.MaintainAsync(Database, default);
        Assert.Single(await push.RowsAsync());
        push.Fixture.Clock.Advance(TimeSpan.FromHours(1));
        await push.Dispatcher.MaintainAsync(Database, default);

        Assert.Empty(await push.RowsAsync());
        Assert.Equal(0, await push.Fixture.CountAsync<NotificationRecord>());
    }

    // Longer than a notice is worth.
    [Fact]
    public async Task A_removal_is_asked_for_until_the_database_answers()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        int notices = push.Fixture.Channel.Notices.Count;
        await WithdrawAsync(push);
        push.Fixture.Clock.Advance(TimeSpan.FromHours(1));
        int failures = 0;
        push.Fixture.Commands.AfterReader = command =>
        {
            if (IsRequest(command))
            {
                failures++;
                throw new InvalidOperationException("down");
            }
            return Task.CompletedTask;
        };
        for (int hour = 0; hour < 20; hour++)
        {
            await push.DrainAsync();
            push.Fixture.Clock.Advance(TimeSpan.FromHours(1));
            await push.Dispatcher.MaintainAsync(Database, default);
        }
        Assert.Equal(20, failures);
        push.Fixture.Commands.AfterReader = null;

        await push.DrainAsync();

        Assert.Single(push.Phones.Removals);
        Assert.Equal(notices, push.Fixture.Channel.Notices.Count);
    }

    // The app closes the connection as soon as the removal is stored.
    [Fact]
    public async Task A_person_who_hangs_up_still_gets_the_push_off()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        InboxPublishResult result = await push.PublishAsync(1, "s-1");
        await push.DrainAsync();
        using var gone = new CancellationTokenSource();
        push.Fixture.Commands.AfterReader = push.Fixture
            .Commands
            .AfterNonQuery = command =>
            command.CommandText.Contains(
                "INSERT INTO \"notification_reads\"",
                StringComparison.Ordinal
            )
                ? gone.CancelAsync()
                : Task.CompletedTask;

        try
        {
            await push.Fixture.Inbox.RemoveAsync(
                push.Fixture.Access.Reader("ada", "a/1", Subject(1)),
                "a/1",
                result.NotificationId,
                gone.Token
            );
        }
        catch (OperationCanceledException)
        {
            // Whether the call still answers does not matter.
        }
        Assert.True(gone.IsCancellationRequested);
        await push.DrainAsync();

        Assert.Single(push.Phones.Removals);
    }

    // The host runs as in production, and the push is at the provider when the
    // withdrawal comes.
    [Fact]
    public async Task A_removal_after_a_slow_send_waits_for_no_poll()
    {
        await using Push push = await Push.StartAsync(
            options =>
            {
                options.PollInterval = TimeSpan.FromMinutes(10);
                options.IdleInterval = TimeSpan.FromMinutes(10);
            },
            withdrawal: true
        );
        push.Phones.Add(Subject(1), "a");
        var sending = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        push.Phones.OnSend = (_, _) =>
        {
            sending.TrySetResult();
            return release.Task;
        };
        await PublishKeyedAsync(push);
        await push.Dispatcher.StartAsync(default);
        try
        {
            await sending.Task.WaitAsync(TimeSpan.FromSeconds(30));
            await WithdrawAsync(push);
            push.Dispatcher.Passes.Hint(0);
            using var guard = new CancellationTokenSource(
                TimeSpan.FromSeconds(30)
            );
            while (!(await push.RowsAsync()).Single().RemovalRequested)
            {
                await Task.Delay(20, guard.Token);
            }
            // The pass that asked is over.
            await Task.Delay(200, guard.Token);
            release.SetResult();
            await push.WaitAsync(NotificationPushState.Removed);
        }
        finally
        {
            release.TrySetResult();
            await push.Dispatcher.StopAsync(default);
        }
        Assert.Single(push.Phones.Removals);
    }

    [Theory]
    [InlineData(RecoveryPurpose.Production)]
    [InlineData(RecoveryPurpose.Copy)]
    public async Task A_restore_sends_no_removal_of_a_push_taken_over(
        RecoveryPurpose purpose
    )
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        await StopAfterSendAsync(push);
        push.Phones.Answer = (_, _) => new(InboxPushOutcome.Retry);
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        await push.Dispatcher.SendPushesAsync(Database, default);
        await WithdrawAsync(push);
        await push.Dispatcher.SendRealtimeAsync(Database, default);

        await Assert
            .Single(push.Fixture.Services.GetServices<IRecoveryStep>())
            .RunAsync(
                new FakeRecoveryContext
                {
                    Purpose = purpose,
                    Hold = push.Fixture.Clock.Now,
                },
                default
            );
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        await push.DrainAsync();

        Assert.Equal(2, push.Phones.Sent.Length);
        Assert.Empty(push.Phones.Removals);
        Assert.Null((await push.RowsAsync()).Single().SubjectUserId);
    }

    private static bool IsRequest(DbCommand command) =>
        command.CommandText.Contains(
            "ORDER BY \"n\".\"SubjectKey\", \"n\".\"DeviceHash\"",
            StringComparison.Ordinal
        );

    private static Task EndAsync(Push push, Guid id, bool byPerson) =>
        byPerson ? RemoveAsync(push, 1, id) : WithdrawAsync(push);

    // The provider has the push, and the process stops before its mark.
    private static async Task<Guid> StopAfterSendAsync(Push push)
    {
        push.Phones.Add(Subject(1), "a");
        InboxPublishResult result = await PublishKeyedAsync(push);
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        await push.Dispatcher.SendRealtimeAsync(Database, default);
        using var stop = new CancellationTokenSource();
        push.Phones.OnSend = async (_, token) =>
        {
            await stop.CancelAsync();
            await Task.Delay(Timeout.Infinite, token);
        };
        await push.Dispatcher.SendPushesAsync(Database, stop.Token);
        push.Phones.OnSend = null;
        Assert.Equal(
            NotificationPushState.Leased,
            (await push.RowsAsync()).Single().State
        );
        return result.NotificationId;
    }

    private static async Task TakenOverAsync(bool server, bool byPerson)
    {
        await using Push push = await Push.StartAsync(
            server: server,
            withdrawal: true
        );
        Guid id = await StopAfterSendAsync(push);
        await EndAsync(push, id, byPerson);
        DateTimeOffset taken = push.Fixture.Clock.Now.AddMinutes(2);
        await push.DrainAsync();
        Assert.Empty(push.Phones.Removals);

        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        await push.DrainAsync();
        await push.DrainAsync();

        Assert.Single(push.Phones.Sent);
        Assert.Equal(
            taken.AddDays(1),
            Assert.Single(push.Phones.Removals).ExpiresAt
        );
        NotificationPushRecord row = (await push.RowsAsync()).Single();
        Assert.Equal(NotificationPushState.Removed, row.State);
        Assert.Equal(1, row.Attempts);
        Assert.Null(row.SubjectUserId);
    }

    private static Task<InboxPublishResult> PublishToGroupAsync(
        Push push,
        int people,
        int devices
    )
    {
        push.Fixture.Access.Members["team"] =
        [
            .. Enumerable.Range(1, people).Select(Subject),
        ];
        foreach (int number in Enumerable.Range(1, people))
        {
            push.Phones.Add(
                Subject(number),
                [
                    .. Enumerable
                        .Range(1, devices)
                        .Select(device => $"d{device}-{number}"),
                ]
            );
        }
        return PublishKeyedAsync(
            push,
            audience: InboxAudience.ForGroup("team")
        );
    }

    // Two pages and a few more. The process stops in the second page, and a
    // small withdrawal passes the large one.
    private static async Task LargeGroupAsync(bool server)
    {
        const int devices = 9;
        const int people = 2 * NotificationPushRemoval.Page / devices + 2;
        await using Push push = await Push.StartAsync(
            server: server,
            withdrawal: true
        );
        InboxPublishResult large = await PublishToGroupAsync(
            push,
            people,
            devices
        );
        await push.Fixture.PublishAsync(
            Publication(
                "a/1",
                "s-2",
                InboxAudience.ForSubject(Subject(1)),
                PushType
            ) with
            {
                WithdrawalKey = "small",
            }
        );
        await push.DrainAsync();
        await WithdrawAsync(push);
        await push.Dispatcher.SendRealtimeAsync(Database, default);
        using var stop = new CancellationTokenSource();
        int pages = 0;
        push.Fixture.Commands.AfterReader = command =>
            command.CommandText.Contains("DeviceHash", StringComparison.Ordinal)
            && command.CommandText.Contains(
                "ORDER BY",
                StringComparison.Ordinal
            )
            && ++pages == 2
                ? stop.CancelAsync()
                : Task.CompletedTask;
        await push.Dispatcher.SendRemovalsAsync(Database, stop.Token);
        Assert.Equal(NotificationPushRemoval.Page, await WaitingAsync());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await push.Dispatcher.SendRemovalsAsync(Database, stop.Token)
        );
        push.Fixture.Commands.AfterReader = null;

        // Another one goes on when the lease has ended, and the small one comes.
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        await using (DbContext context = push.Fixture.Open(0))
        {
            await push.Fixture.Writer.WithdrawAsync(
                "a/1",
                Publication("a/1", "x").PublisherApp,
                "small",
                context
            );
            await context.SaveChangesAsync();
        }
        using IHost other = push.Another();
        NotificationDispatcher second =
            other.Services.GetRequiredService<NotificationDispatcher>();
        await second.SendRealtimeAsync(Database, default);
        await second.SendRemovalsAsync(Database, default);
        NotificationPushRecord[] rows = await push.RowsAsync();
        Assert.All(
            rows.Where(row => row.NotificationId != large.NotificationId),
            row => Assert.True(row.RemovalRequested)
        );
        Assert.Contains(rows, row => !row.RemovalRequested);
        await Push.DrainAsync(second);

        Assert.Equal(people * devices + devices, push.Phones.Removals.Count);
        Assert.Equal(
            people * devices + devices,
            push.Phones.Removals.Select(item =>
                    (item.NotificationId, item.Device)
                )
                .Distinct()
                .Count()
        );

        async Task<int> WaitingAsync() =>
            (await push.RowsAsync()).Count(row => row.RemovalRequested);
    }
}
