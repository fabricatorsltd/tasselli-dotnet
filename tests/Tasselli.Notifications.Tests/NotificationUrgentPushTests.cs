using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Notifications;
using Tasselli.Application.Recovery;
using Tasselli.Infrastructure.Notifications;
using static Tasselli.Integrations.Tests.NotificationStoreFixture;

namespace Tasselli.Integrations.Tests;

// A push of a type that is PushUrgent waits behind no ordinary one.
public sealed partial class NotificationPushTests
{
    private const string UrgentType = "helpdesk.push.urgent";

    [Fact]
    public Task An_urgent_push_passes_a_large_group_that_hangs() =>
        UrgentAsync(server: false, people: 120);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task An_urgent_push_passes_a_large_group_that_hangs_on_the_server() =>
        UrgentAsync(server: true, people: 600);

    [Fact]
    public async Task A_retry_of_an_urgent_push_stays_urgent()
    {
        await using Push push = await StartUrgentAsync();
        push.Phones.Add(Subject(1), "a");
        push.Phones.Answer = (_, number) =>
            new(number == 1 ? InboxPushOutcome.Retry : InboxPushOutcome.Sent);
        await push.PublishAsync(1, "s-1", UrgentType);
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        await push.Dispatcher.SendUrgentPushesAsync(Database, default);
        NotificationPushRecord waits = (await push.RowsAsync()).Single();
        Assert.Equal(NotificationPushState.PendingUrgent, waits.State);
        Assert.NotNull(waits.SubjectUserId);
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(15));

        Assert.False(await push.Dispatcher.SendPushesAsync(Database, default));
        Assert.True(
            await push.Dispatcher.SendUrgentPushesAsync(Database, default)
        );

        Assert.All(push.Phones.Sent, item => Assert.True(item.Urgent));
        Assert.Equal(
            NotificationPushState.Sent,
            (await push.RowsAsync()).Single().State
        );
    }

    // The process that had it stopped: the ordinary loop takes it over, so that
    // what others left never fills the urgent places.
    [Fact]
    public async Task An_urgent_push_of_a_dead_process_is_taken_over()
    {
        await using Push push = await StartUrgentAsync();
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1", UrgentType);
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        using var stop = new CancellationTokenSource();
        push.Phones.OnSend = async (_, token) =>
        {
            await stop.CancelAsync();
            await Task.Delay(Timeout.Infinite, token);
        };
        await push.Dispatcher.SendUrgentPushesAsync(Database, stop.Token);
        push.Phones.OnSend = null;
        push.Fixture.Clock.Advance(TimeSpan.FromMinutes(2));

        await push.DrainAsync();

        Assert.Equal(2, push.Phones.Sent.Length);
        Assert.True(push.Phones.Sent[1].Urgent);
    }

    [Fact]
    public async Task An_ordinary_push_is_not_urgent_and_asks_nothing_more()
    {
        await using Push push = await Push.StartAsync();
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1");
        push.Fixture.Commands.Recording = true;
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        push.Fixture.Commands.Recording = false;
        // One claim for the mandatory ones and one for the rest.
        Assert.Equal(
            2,
            push.Fixture.Commands.Executed.Count(command =>
                command.Text.Contains(
                    "FROM \"notification_deliveries\"",
                    StringComparison.Ordinal
                )
                && command.Text.Contains("LIMIT", StringComparison.Ordinal)
                && command.Text.Contains("ORDER BY", StringComparison.Ordinal)
            )
        );
        await push.DrainAsync();

        Assert.Null(push.Dispatcher.PushUrgents);
        Assert.False(Assert.Single(push.Phones.Sent).Urgent);
    }

    [Fact]
    public async Task A_running_host_sends_the_urgent_push()
    {
        await using Push push = await StartUrgentAsync(options =>
            options.PollInterval = TimeSpan.FromMilliseconds(10)
        );
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1", UrgentType);
        await push.Dispatcher.StartAsync(default);
        try
        {
            await push.WaitAsync(NotificationPushState.Sent);
        }
        finally
        {
            await push.Dispatcher.StopAsync(default);
        }
        Assert.True(Assert.Single(push.Phones.Sent).Urgent);
    }

    [Fact]
    public async Task A_restore_sends_no_urgent_push_that_waited()
    {
        await using Push push = await StartUrgentAsync();
        push.Phones.Add(Subject(1), "a");
        await push.PublishAsync(1, "s-1", UrgentType);
        await push.Dispatcher.FanOutPushesAsync(Database, default);

        await Assert
            .Single(push.Fixture.Services.GetServices<IRecoveryStep>())
            .RunAsync(
                new FakeRecoveryContext { Hold = push.Fixture.Clock.Now },
                default
            );
        await push.DrainAsync();

        Assert.Empty(push.Phones.Sent);
        Assert.Equal(
            NotificationPushState.Dropped,
            (await push.RowsAsync()).Single().State
        );
    }

    private static Task<Push> StartUrgentAsync(
        Action<NotificationDispatcherOptions>? dispatch = null,
        bool server = false
    ) =>
        Push.StartAsync(dispatch, server: server, extra: services =>
            services.AddTasselliNotificationTypes(types =>
                types.Add(UrgentType, type =>
                    type.Catalog(App, "assigned.title", "assigned.text")
                        .Allow(InboxChannel.Push)
                        .PushUrgent()
                )
            )
        );

    // The group is published first, is still being written when the urgent push
    // comes, writes more rows after it, and every one of its pushes hangs.
    private static async Task UrgentAsync(bool server, int people)
    {
        await using Push push = await StartUrgentAsync(
            options => options.PushTimeout = TimeSpan.FromMinutes(1),
            server
        );
        push.Fixture.Access.PageSize = 40;
        push.Fixture.Access.Members["team"] =
        [
            .. Enumerable.Range(1, people).Select(Subject),
        ];
        foreach (int number in Enumerable.Range(1, people))
        {
            push.Phones.Add(Subject(number), "hangs" + number);
        }
        push.Phones.Add(Subject(people + 1), "urgent");
        var release = new TaskCompletionSource();
        push.Phones.OnSend = (item, _) =>
            item.Device == "urgent" ? Task.CompletedTask : release.Task;
        await push.Fixture.PublishAsync(
            Publication("a/1", "s-1", InboxAudience.ForGroup("team"), PushType)
        );
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        Assert.Equal(40, (await push.RowsAsync()).Length);
        Task<bool> ordinary = push
            .Dispatcher.SendPushesAsync(Database, default)
            .AsTask();
        await push.SentAsync(NotificationDispatcher.PushPlaces - 5);
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await push.PublishAsync(people + 1, "s-2", UrgentType);

        // In the next pass of the fan-out, before the rest of the group.
        push.Fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await push.Dispatcher.FanOutPushesAsync(Database, default);
        Assert.InRange((await push.RowsAsync()).Length, 42, people);
        Assert.True(
            await push.Dispatcher.SendUrgentPushesAsync(Database, default)
        );

        Assert.Single(push.Phones.Sent, item => item.Device == "urgent");
        Assert.False(ordinary.IsCompleted);
        release.SetResult();
        await ordinary;
    }
}
