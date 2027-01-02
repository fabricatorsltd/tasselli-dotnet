using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Notifications;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Erasure;
using Tasselli.Infrastructure.Notifications;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// A push that was sent is taken off the device when its notification is
// withdrawn by the host or removed by the person.
public sealed partial class NotificationPushTests
{
    private const string WithdrawalKey = "order-1";

    [Fact]
    public Task What_is_withdrawn_is_taken_off_each_device_once() =>
        WithdrawnAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task What_is_withdrawn_is_taken_off_each_device_once_on_the_server() =>
        WithdrawnAsync(server: true);

    [Fact]
    public Task A_push_on_its_way_at_the_withdrawal_is_taken_off_too() =>
        InFlightAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_push_on_its_way_at_the_withdrawal_is_taken_off_on_the_server() =>
        InFlightAsync(server: true);

    [Fact]
    public Task What_one_person_removes_is_taken_off_their_devices_only() =>
        RemovedAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task What_one_person_removes_is_taken_off_on_the_server() =>
        RemovedAsync(server: true);

    [Fact]
    public Task A_rollback_takes_nothing_off() => RollbackAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_rollback_takes_nothing_off_on_the_server() =>
        RollbackAsync(server: true);

    [Fact]
    public Task Two_dispatchers_send_each_removal_once() =>
        TwoRemoversAsync(server: false, people: 30);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Two_dispatchers_send_each_removal_once_on_the_server() =>
        TwoRemoversAsync(server: true, people: 150);

    [Fact]
    public Task The_purge_waits_for_a_removal_and_forgets_who_got_a_push() =>
        RemovalPurgeAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task The_purge_waits_for_a_removal_on_the_server() =>
        RemovalPurgeAsync(server: true);

    [Fact]
    public Task An_erasure_takes_the_pushes_that_could_be_removed() =>
        RemovalErasureAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task An_erasure_takes_the_pushes_that_could_be_removed_on_the_server() =>
        RemovalErasureAsync(server: true);

    [Theory]
    [InlineData(RecoveryPurpose.Production)]
    [InlineData(RecoveryPurpose.Copy)]
    public Task A_restore_sends_no_removal_that_waited(
        RecoveryPurpose purpose
    ) => RemovalRecoveryAsync(server: false, purpose);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_restore_sends_no_removal_that_waited_on_the_server() =>
        RemovalRecoveryAsync(server: true, RecoveryPurpose.Copy);

    // The inbox of the person, while the push is at the provider.
    [Fact]
    public async Task A_push_on_its_way_when_the_person_removes_is_taken_off()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        InboxPublishResult result = await push.PublishAsync(1, "s-1");
        push.Phones.OnSend = (_, _) =>
            RemoveAsync(push, 1, result.NotificationId);

        await push.DrainAsync();

        Assert.Single(push.Phones.Removals);
        Assert.Equal(
            NotificationPushState.Removed,
            (await push.RowsAsync()).Single().State
        );
    }

    [Fact]
    public async Task A_read_takes_nothing_off()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        InboxPublishResult result = await push.PublishAsync(1, "s-1");
        await push.DrainAsync();

        await push.Fixture.Inbox.MarkReadAsync(
            push.Fixture.Access.Reader("ada", "a/1", Subject(1)),
            "a/1",
            result.NotificationId
        );
        await push.DrainAsync();

        Assert.Empty(push.Phones.Removals);
    }

    // The phone was replaced, and the person has another one now.
    [Fact]
    public async Task A_device_the_person_has_no_more_gets_no_removal()
    {
        using var counts = new Counts();
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "old", "kept");
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        push.Phones.Add(Subject(1), "new", "kept");

        await WithdrawAsync(push);
        await push.DrainAsync();

        Assert.Equal("kept", Assert.Single(push.Phones.Removals).Device);
        Assert.Contains("removals outcome=skipped", counts.Seen);
        Assert.Contains("removals outcome=sent", counts.Seen);
        Assert.All(await push.RowsAsync(), row =>
            Assert.Null(row.SubjectUserId)
        );
    }

    // Who lost the right or turned the push off still has it on the screen.
    [Fact]
    public async Task Neither_the_right_nor_the_choice_keeps_it_on_the_device()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        push.Fixture.Access.Hidden[Subject(1)] = true;
        await push.SettingAsync(Subject(1), InboxSetting.Off);

        await WithdrawAsync(push);
        await push.DrainAsync();

        Assert.Single(push.Phones.Removals);
    }

    [Fact]
    public async Task A_device_that_is_gone_is_forgotten_by_its_removal()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        push.Phones.AnswerRemoval = (_, _) => new(InboxPushOutcome.Gone);
        await PublishKeyedAsync(push);
        await push.DrainAsync();

        await WithdrawAsync(push);
        await push.DrainAsync();
        await push.DrainAsync();

        Assert.Single(push.Phones.Removals);
        Assert.Equal("a", Assert.Single(push.Phones.Forgotten).Device.Device);
        Assert.Equal(
            NotificationPushState.Gone,
            (await push.RowsAsync()).Single().State
        );
    }

    [Fact]
    public async Task A_sender_that_only_sends_leaves_the_push_there()
    {
        var sender = new SendsOnly();
        await using Push push = await Push.StartAsync(
            withdrawal: true,
            extra: services =>
                services.Replace(
                    ServiceDescriptor.Singleton<IInboxPushSender>(sender)
                )
        );
        push.Phones.Add(Subject(1), "a");
        await PublishKeyedAsync(push);
        await push.DrainAsync();

        await WithdrawAsync(push);
        await push.DrainAsync();

        Assert.Single(sender.Sent);
        NotificationPushRecord row = (await push.RowsAsync()).Single();
        Assert.Equal(NotificationPushState.Refused, row.State);
        Assert.Null(row.SubjectUserId);
    }

    [Fact]
    public async Task With_the_window_at_zero_a_push_stays_and_keeps_no_subject()
    {
        await using Push push = await Push.StartAsync(
            options => options.PushRemovalWindow = TimeSpan.Zero,
            withdrawal: true
        );
        push.Phones.Add(Subject(1), "a");
        InboxPublishResult result = await PublishKeyedAsync(push);
        await push.DrainAsync();

        NotificationPushRecord row = (await push.RowsAsync()).Single();
        Assert.Null(row.SubjectAuthority);
        Assert.Null(row.SubjectUserId);
        await RemoveAsync(push, 1, result.NotificationId);
        await WithdrawAsync(push);
        await push.DrainAsync();

        Assert.Null(push.Dispatcher.PushRemovals);
        Assert.Empty(push.Phones.Removals);
        Assert.Equal(
            NotificationPushState.Sent,
            (await push.RowsAsync()).Single().State
        );
    }

    [Fact]
    public async Task A_removal_is_tried_again_like_a_push()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        push.Phones.AnswerRemoval = (_, number) =>
            number == 1 ? throw new InvalidOperationException("down")
            : number == 2 ? new(InboxPushOutcome.Retry, TimeSpan.FromHours(2))
            : new(InboxPushOutcome.Sent);
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        await WithdrawAsync(push);
        DateTimeOffset asked = push.Fixture.Clock.Now;
        await push.DrainAsync();

        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(14));
        await push.DrainAsync();
        Assert.Single(push.Phones.Removals);
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await push.DrainAsync();
        Assert.Equal(2, push.Phones.Removals.Count);
        // Longer than a push is worth, and the phone still shows it. The
        // retention leaves it there.
        push.Fixture.Clock.Advance(TimeSpan.FromHours(2));
        await push.Dispatcher.MaintainAsync(Database, default);
        await push.DrainAsync();

        Assert.Equal(3, push.Phones.Removals.Count);
        Assert.All(push.Phones.Removals, item =>
            Assert.Equal(asked.AddDays(1), item.ExpiresAt)
        );
        Assert.Equal(
            NotificationPushState.Removed,
            (await push.RowsAsync()).Single().State
        );
    }

    [Fact]
    public async Task A_removal_ends_after_six_attempts()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        push.Phones.AnswerRemoval = (_, _) => new(InboxPushOutcome.Retry);
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        await WithdrawAsync(push);

        for (int round = 0; round < 6; round++)
        {
            await push.DrainAsync();
            push.Fixture.Clock.Advance(TimeSpan.FromMinutes(70));
        }
        Assert.False(
            await push.Dispatcher.SendRemovalsAsync(Database, default)
        );

        Assert.Equal(6, push.Phones.Removals.Count);
        NotificationPushRecord row = (await push.RowsAsync()).Single();
        Assert.Equal(NotificationPushState.Failed, row.State);
        Assert.Null(row.SubjectUserId);
    }

    [Fact]
    public async Task A_removal_older_than_a_day_is_not_sent()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        InboxPublishResult result = await PublishKeyedAsync(push);
        await push.DrainAsync();
        await RemoveAsync(push, 1, result.NotificationId);
        push.Fixture.Clock.Advance(TimeSpan.FromDays(1));

        await push.Dispatcher.SendRemovalsAsync(Database, default);

        Assert.Empty(push.Phones.Removals);
        Assert.Equal(
            NotificationPushState.Dropped,
            (await push.RowsAsync()).Single().State
        );
    }

    [Theory]
    [InlineData(6, 1)]
    [InlineData(8, 0)]
    public async Task A_push_can_be_taken_off_for_seven_days(
        int days,
        int removals
    )
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        push.Fixture.Clock.Advance(TimeSpan.FromDays(days));

        await WithdrawAsync(push);
        await push.DrainAsync();

        Assert.Equal(removals, push.Phones.Removals.Count);
    }

    // The process stopped after the send and before its mark.
    [Fact]
    public async Task A_removal_of_a_dead_process_is_taken_over()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        await WithdrawAsync(push);
        await push.Dispatcher.PassAsync(Database, default);
        using var stop = new CancellationTokenSource();
        push.Phones.OnRemove = async (_, token) =>
        {
            await stop.CancelAsync();
            await Task.Delay(Timeout.Infinite, token);
        };
        await push.Dispatcher.SendRemovalsAsync(Database, stop.Token);
        push.Phones.OnRemove = null;

        using IHost other = push.Another();
        NotificationDispatcher second =
            other.Services.GetRequiredService<NotificationDispatcher>();
        Assert.False(await second.SendRemovalsAsync(Database, default));
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.True(await second.SendRemovalsAsync(Database, default));

        Assert.Equal(
            NotificationPushState.Removed,
            (await push.RowsAsync()).Single().State
        );
    }

    [Fact]
    public async Task Removals_that_hang_hold_no_push()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        string[] devices =
        [
            .. Enumerable
                .Range(1, NotificationDispatcher.RemovalPlaces + 5)
                .Select(number => "d" + number),
        ];
        push.Phones.Add(Subject(1), devices);
        push.Phones.Add(Subject(2), "other");
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        await WithdrawAsync(push);
        await push.Dispatcher.PassAsync(Database, default);
        var full = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        push.Phones.OnRemove = (_, _) =>
        {
            if (
                push.Phones.Removals.Count
                == NotificationDispatcher.RemovalPlaces
            )
            {
                full.TrySetResult();
            }
            return release.Task;
        };
        Task<bool> removals = push
            .Dispatcher.SendRemovalsAsync(Database, default)
            .AsTask();
        await full.Task.WaitAsync(TimeSpan.FromSeconds(30));

        await push.PublishAsync(2, "new");
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        await push.Dispatcher.SendPushesAsync(Database, default);

        Assert.Equal("other", push.Phones.Sent[^1].Device);
        Assert.False(removals.IsCompleted);
        release.SetResult();
        Assert.True(await removals);
    }

    // The host runs as in production: nothing waits for the next poll.
    [Fact]
    public async Task A_running_host_takes_it_off_at_once()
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
        push.Phones.Add(Subject(2), "b");
        await PublishKeyedAsync(push);
        InboxPublishResult own = await push.PublishAsync(2, "s-2");
        await push.DrainAsync();
        await push.Dispatcher.StartAsync(default);
        try
        {
            await RemoveAsync(push, 2, own.NotificationId);
            await push.WaitAsync(NotificationPushState.Removed);
            Assert.Equal("b", Assert.Single(push.Phones.Removals).Device);
            await WithdrawAsync(push);
            // What the save of the host does through the interceptor.
            push.Dispatcher.Passes.Hint(0);
            using var guard = new CancellationTokenSource(
                TimeSpan.FromSeconds(30)
            );
            while (push.Phones.Removals.Count < 2)
            {
                await Task.Delay(20, guard.Token);
            }
        }
        finally
        {
            await push.Dispatcher.StopAsync(default);
        }
    }

    // The push table fails: the notices still go, with places for one only, and
    // the removal follows.
    [Fact]
    public async Task A_removal_that_cannot_be_asked_holds_no_notice()
    {
        await using Push push = await Push.StartAsync(
            options => options.BatchSize = 1,
            withdrawal: true
        );
        push.Phones.Add(Subject(1), "a");
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        await WithdrawAsync(push);
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await push.PublishAsync(2, "other");
        int notices = push.Fixture.Channel.Notices.Count;
        int failures = 0;
        push.Fixture.Commands.AfterReader = command =>
            IsRequest(command) && ++failures == 1
                ? throw new InvalidOperationException("down")
                : Task.CompletedTask;

        await push.Dispatcher.SendRealtimeAsync(Database, default);
        await push.Dispatcher.SendRemovalsAsync(Database, default);
        Assert.Equal(1, failures);
        await push.Dispatcher.SendRealtimeAsync(Database, default);
        Assert.Equal(notices + 2, push.Fixture.Channel.Notices.Count);
        await push.DrainAsync();
        Assert.Empty(push.Phones.Removals);
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(15));
        await push.DrainAsync();

        Assert.Single(push.Phones.Removals);
    }

    // The removal ends between two statements of the purge.
    [Fact]
    public async Task A_purge_takes_all_of_a_notification_or_nothing()
    {
        await using Push push = await Push.StartAsync(withdrawal: true);
        push.Phones.Add(Subject(1), "a");
        push.Phones.AnswerRemoval = (_, number) =>
            number == 1
                ? new(InboxPushOutcome.Retry, TimeSpan.FromHours(3))
                : new(InboxPushOutcome.Sent);
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        await WithdrawAsync(push);
        await push.DrainAsync();
        // One that the purge does take, so that it runs its statements.
        await using (DbContext context = push.Fixture.Open(0))
        {
            InboxPublishResult old = await push.PublishAsync(2, "old");
            await context
                .Set<NotificationRecord>()
                .Where(row => row.Id == old.NotificationId)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.CreatedUtcTicks, 0)
                        .SetProperty(row => row.ExpiresUtcTicks, 1)
                );
        }
        push.Fixture.Clock.Advance(TimeSpan.FromHours(3));
        bool ended = false;
        push.Fixture.Commands.AfterNonQuery = async command =>
        {
            if (
                command.CommandText.Contains(
                    "DELETE FROM \"notification_recipients\"",
                    StringComparison.Ordinal
                )
            )
            {
                push.Fixture.Commands.AfterNonQuery = null;
                ended = await push.Dispatcher.SendRemovalsAsync(
                    Database,
                    default
                );
            }
        };

        await push.Dispatcher.MaintainAsync(Database, default);

        Assert.True(ended);
        Assert.Equal(2, push.Phones.Removals.Count);
        Assert.Single(await push.RowsAsync());
        Assert.Equal(1, await push.Fixture.CountAsync<NotificationRecord>());
    }

    [Fact]
    public void A_removal_names_no_device() =>
        Assert.Equal(
            "[inbox push removal t]",
            new InboxPushRemoval("a/1", "secret", Guid.Empty, "t").ToString()
        );

    private static Task<InboxPublishResult> PublishKeyedAsync(
        Push push,
        string source = "s-1",
        InboxAudience? audience = null
    ) =>
        push.Fixture.PublishAsync(
            Publication(
                "a/1",
                source,
                audience ?? InboxAudience.ForSubject(Subject(1)),
                PushType
            ) with
            {
                WithdrawalKey = WithdrawalKey,
            }
        );

    private static Task<int> WithdrawAsync(Push push, DbContext context)
    {
        // Its notice is due after the creation.
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        return push.Fixture.Writer.WithdrawAsync(
            "a/1",
            Publication("a/1", "x").PublisherApp,
            WithdrawalKey,
            context
        );
    }

    private static async Task WithdrawAsync(Push push)
    {
        await using DbContext context = push.Fixture.Open(0);
        await WithdrawAsync(push, context);
        await context.SaveChangesAsync();
    }

    private static Task RemoveAsync(Push push, int subject, Guid id) =>
        push.Fixture.Inbox.RemoveAsync(
            push.Fixture.Access.Reader(
                "r" + subject,
                "a/1",
                Subject(subject),
                null,
                new InboxGroup("team", DateTimeOffset.UnixEpoch)
            ),
            "a/1",
            id
        );

    private static async Task WithdrawnAsync(bool server)
    {
        await using Push push = await Push.StartAsync(
            server: server,
            withdrawal: true
        );
        push.Phones.Add(Subject(1), "a", "b");
        push.Phones.Add(Subject(2), "refused");
        push.Phones.Answer = (item, _) =>
            new(
                item.Device == "refused"
                    ? InboxPushOutcome.Refused
                    : InboxPushOutcome.Sent
            );
        push.Fixture.Access.Members["team"] = [Subject(1), Subject(2)];
        InboxPublishResult result = await PublishKeyedAsync(
            push,
            audience: InboxAudience.ForGroup("team")
        );
        await push.PublishAsync(1, "other");
        await push.DrainAsync();

        await WithdrawAsync(push);
        DateTimeOffset asked = push.Fixture.Clock.Now;
        await push.DrainAsync();
        await WithdrawAsync(push);
        await push.DrainAsync();

        InboxPushRemoval[] removals = [.. push.Phones.Removals];
        // Not the one that never arrived, nor the other notification.
        Assert.Equal(["a", "b"], removals.Select(item => item.Device).Order());
        Assert.All(removals, item =>
        {
            Assert.Equal("a/1", item.Scope);
            Assert.Equal(PushType, item.Type);
            Assert.Equal(result.NotificationId, item.NotificationId);
            Assert.Equal(result.NotificationId.ToString("N"), item.CollapseId);
            Assert.Equal(asked.AddDays(1), item.ExpiresAt);
        });
        Assert.All(
            (await push.RowsAsync()).Where(row =>
                row.NotificationId == result.NotificationId
            ),
            row =>
            {
                Assert.Null(row.SubjectAuthority);
                Assert.Null(row.SubjectUserId);
                Assert.Null(row.LeaseToken);
            }
        );
    }

    private static async Task InFlightAsync(bool server)
    {
        await using Push push = await Push.StartAsync(
            server: server,
            withdrawal: true
        );
        push.Phones.Add(Subject(1), "left", "failed");
        push.Phones.Answer = (item, _) =>
            new(
                item.Device == "left"
                    ? InboxPushOutcome.Sent
                    : InboxPushOutcome.Retry
            );
        await PublishKeyedAsync(push);
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        int sending = 0;
        var both = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        push.Phones.OnSend = (_, _) =>
        {
            if (Interlocked.Increment(ref sending) == 2)
            {
                both.TrySetResult();
            }
            return release.Task;
        };
        Task<bool> send = push
            .Dispatcher.SendPushesAsync(Database, default)
            .AsTask();
        await both.Task.WaitAsync(TimeSpan.FromSeconds(30));
        await WithdrawAsync(push);
        using (IHost other = push.Another())
        {
            NotificationDispatcher second =
                other.Services.GetRequiredService<NotificationDispatcher>();
            await second.PassAsync(Database, default);
            await second.SendRemovalsAsync(Database, default);
        }
        Assert.Empty(push.Phones.Removals);
        Assert.All(await push.RowsAsync(), row =>
            Assert.True(row.RemovalRequested)
        );
        release.SetResult();
        Assert.True(await send);
        push.Phones.OnSend = null;

        await push.DrainAsync();
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        await push.DrainAsync();

        Assert.Equal("left", Assert.Single(push.Phones.Removals).Device);
        Assert.Equal(2, push.Phones.Sent.Length);
        Assert.Equal(
            [NotificationPushState.Skipped, NotificationPushState.Removed],
            (await push.RowsAsync()).Select(row => row.State).Order()
        );
    }

    private static async Task RemovedAsync(bool server)
    {
        await using Push push = await Push.StartAsync(
            server: server,
            withdrawal: true
        );
        push.Phones.Add(Subject(1), "a", "b");
        push.Phones.Add(Subject(2), "c");
        push.Fixture.Access.Members["team"] = [Subject(1), Subject(2)];
        InboxPublishResult result = await PublishKeyedAsync(
            push,
            audience: InboxAudience.ForGroup("team")
        );
        await push.DrainAsync();

        await RemoveAsync(push, 1, result.NotificationId);
        await RemoveAsync(push, 1, result.NotificationId);
        await push.DrainAsync();
        Assert.Equal(
            ["a", "b"],
            push.Phones.Removals.Select(item => item.Device).Order()
        );

        // The withdrawal reaches the one that is left.
        await WithdrawAsync(push);
        await push.DrainAsync();
        Assert.Equal(
            ["a", "b", "c"],
            push.Phones.Removals.Select(item => item.Device).Order()
        );
    }

    private static async Task RollbackAsync(bool server)
    {
        await using Push push = await Push.StartAsync(
            server: server,
            withdrawal: true
        );
        push.Phones.Add(Subject(1), "a");
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        await using (DbContext context = push.Fixture.Open(0))
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            Assert.Equal(1, await WithdrawAsync(push, context));
            await context.SaveChangesAsync();
            await transaction.RollbackAsync();
        }

        await push.DrainAsync();

        Assert.Empty(push.Phones.Removals);
        Assert.Equal(
            NotificationPushState.Sent,
            (await push.RowsAsync()).Single().State
        );
    }

    private static async Task TwoRemoversAsync(bool server, int people)
    {
        await using Push push = await Push.StartAsync(
            server: server,
            withdrawal: true
        );
        push.Fixture.Access.Members["team"] =
        [
            .. Enumerable.Range(1, people).Select(Subject),
        ];
        foreach (int number in Enumerable.Range(1, people))
        {
            push.Phones.Add(Subject(number), "x" + number, "y" + number);
        }
        await PublishKeyedAsync(push, audience: InboxAudience.ForGroup("team"));
        await push.DrainAsync();
        await WithdrawAsync(push);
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

        Assert.Equal(2 * people, push.Phones.Removals.Count);
        Assert.Equal(
            2 * people,
            push.Phones.Removals.Select(item => item.Device).Distinct().Count()
        );
    }

    private static async Task RemovalPurgeAsync(bool server)
    {
        await using Push push = await Push.StartAsync(
            server: server,
            withdrawal: true
        );
        push.Phones.Add(Subject(1), "a");
        push.Phones.AnswerRemoval = (_, number) =>
            number == 1
                ? new(InboxPushOutcome.Retry, TimeSpan.FromHours(20))
                : new(InboxPushOutcome.Sent);
        await PublishKeyedAsync(push);
        await push.DrainAsync();
        await WithdrawAsync(push);
        await push.DrainAsync();

        // Long after the last delivery of the withdrawn notification.
        push.Fixture.Clock.Advance(TimeSpan.FromHours(20));
        await push.Dispatcher.MaintainAsync(Database, default);
        await push.DrainAsync();
        Assert.Equal(2, push.Phones.Removals.Count);
        push.Fixture.Clock.Advance(TimeSpan.FromHours(1));
        await push.Dispatcher.MaintainAsync(Database, default);
        Assert.Empty(await push.RowsAsync());
        Assert.Equal(0, await push.Fixture.CountAsync<NotificationRecord>());

        // One nobody removes: its row names the subject for the window only.
        await PublishKeyedAsync(push, "s-2");
        await push.DrainAsync();
        push.Fixture.Clock.Advance(
            TimeSpan.FromDays(7).Add(-TimeSpan.FromMinutes(1))
        );
        await push.Dispatcher.MaintainAsync(Database, default);
        Assert.NotNull((await push.RowsAsync()).Single().SubjectUserId);
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await push.Dispatcher.MaintainAsync(Database, default);
        Assert.Empty(await push.RowsAsync());

        // One nobody sends does not hold its notification for ever.
        push.Phones.AnswerRemoval = (_, _) => new(InboxPushOutcome.Retry);
        await PublishKeyedAsync(push, "s-3");
        await push.DrainAsync();
        await WithdrawAsync(push);
        while (await push.Dispatcher.PassAsync(Database, default)) { }
        push.Fixture.Clock.Advance(TimeSpan.FromDays(1));
        await push.Dispatcher.MaintainAsync(Database, default);
        Assert.Empty(await push.RowsAsync());
    }

    private static async Task RemovalErasureAsync(bool server)
    {
        await using Push push = await Push.StartAsync(
            server: server,
            extra: services => services.AddTasselliNotificationErasure(),
            withdrawal: true
        );
        push.Phones.Add(Subject(1), "a");
        push.Phones.Add(Subject(2), "b");
        push.Fixture.Access.Members["team"] = [Subject(1), Subject(2)];
        await PublishKeyedAsync(push);
        await PublishKeyedAsync(push, "s-2", InboxAudience.ForGroup("team"));
        await push.DrainAsync();
        ISubjectErasureStore store = Assert.Single(
            push.Fixture.Services.GetServices<ISubjectErasureStore>()
        );

        await store.EraseAsync(
            Push.Erasing(Subject(1)),
            CancellationToken.None
        );
        Assert.Equal(
            NotificationSubjects.Key(Subject(2)),
            Assert.Single(await push.RowsAsync()).SubjectKey
        );
        await WithdrawAsync(push);
        await push.DrainAsync();

        Assert.Equal("b", Assert.Single(push.Phones.Removals).Device);
    }

    private static async Task RemovalRecoveryAsync(
        bool server,
        RecoveryPurpose purpose
    )
    {
        await using Push push = await Push.StartAsync(
            server: server,
            withdrawal: true
        );
        push.Phones.Add(Subject(1), "a");
        push.Phones.Add(Subject(2), "b");
        // One removal that waits, a withdrawal nobody passed on yet, and a
        // push that is only sent.
        InboxPublishResult removed = await push.PublishAsync(1, "s-1");
        await PublishKeyedAsync(push, "s-2");
        await push.Fixture.PublishAsync(
            Publication(
                "a/1",
                "s-3",
                InboxAudience.ForSubject(Subject(2)),
                PushType
            ) with
            {
                WithdrawalKey = "order-2",
            }
        );
        await push.DrainAsync();
        await RemoveAsync(push, 1, removed.NotificationId);
        await WithdrawAsync(push);

        IRecoveryStep step = Assert.Single(
            push.Fixture.Services.GetServices<IRecoveryStep>()
        );
        await step.RunAsync(
            new FakeRecoveryContext
            {
                Purpose = purpose,
                Hold = push.Fixture.Clock.Now,
            },
            default
        );
        await push.DrainAsync();
        Assert.Empty(push.Phones.Removals);

        // What is withdrawn again after the restore is taken off, but a copy
        // reaches no phone.
        await using (DbContext context = push.Fixture.Open(0))
        {
            await push.Fixture.Writer.WithdrawAsync(
                "a/1",
                Publication("a/1", "x").PublisherApp,
                "order-2",
                context
            );
            await context.SaveChangesAsync();
        }
        await push.DrainAsync();
        Assert.Equal(
            purpose == RecoveryPurpose.Copy ? [] : ["b"],
            push.Phones.Removals.Select(item => item.Device)
        );
    }

    private sealed class SendsOnly : IInboxPushSender
    {
        public ConcurrentQueue<InboxPush> Sent { get; } = [];

        public Task<InboxPushResult> SendAsync(
            InboxPush push,
            CancellationToken cancellationToken
        )
        {
            Sent.Enqueue(push);
            return Task.FromResult(new InboxPushResult(InboxPushOutcome.Sent));
        }
    }
}
