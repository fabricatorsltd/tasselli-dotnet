using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// How long a subscription pauses after its failures, and which delivery goes
// when a pause ends.
public sealed class WebhookPauseTests
{
    // An x is an event of a type the endpoint refuses: about a third of them,
    // in no order. One that is accepted waits for two of the longest pauses at
    // most, because three refused ones in a row can go before it.
    [Fact]
    public async Task AnEndpointThatRefusesSomeEventsGetsAllTheOthers()
    {
        TimeSpan[] waits = await RefusingAsync(
            "x..x...xxx...x..x..xx...",
            TimeSpan.FromMinutes(30)
        );

        Assert.Equal(15, waits.Length);
        Assert.InRange(waits[^1], TimeSpan.Zero, TimeSpan.FromHours(4));
    }

    // The first good one can meet a long pause; the others find a subscription
    // that has just had a success.
    [Fact]
    public async Task TwoRefusedDeliveriesDoNotHoldBackOneGoodEventAnHour()
    {
        TimeSpan[] waits = await RefusingAsync(
            "xx" + new string('.', 24),
            TimeSpan.FromHours(1)
        );

        Assert.Equal(24, waits.Length);
        Assert.InRange(waits[12], TimeSpan.Zero, TimeSpan.FromMinutes(1));
        Assert.InRange(waits[^1], TimeSpan.Zero, TimeSpan.FromHours(2));
    }

    // The pause follows the failures of the subscription and the next attempt
    // those of the delivery; Retry-After lengthens either, never shortens it.
    [Theory]
    [InlineData(0, 8, null)]
    [InlineData(8, 0, null)]
    [InlineData(0, 8, 20)]
    [InlineData(8, 0, 20)]
    [InlineData(3, 8, 3000)]
    public async Task ThePauseGrowsWithTheSubscriptionAndTheRetryWithTheDelivery(
        int attempts,
        int failures,
        int? retryAfter
    )
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        fixture.Receiver.Answer = _ => new ReceiverAnswer(
            503,
            RetryAfter: retryAfter?.ToString(CultureInfo.InvariantCulture)
        );
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        await FailedBeforeAsync(fixture, failures);
        await fixture.ReadAsync(context =>
            context
                .Set<WebhookDeliveryRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Attempts, attempts)
                )
        );

        Assert.Equal(1, await fixture.Worker().DispatchOnceAsync(default));

        long now = fixture.Clock.GetUtcNow().UtcTicks;
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(attempts + 1, row.Attempts);
        Assert.Equal(failures + 1, record.FailureCount);
        AssertDelay(attempts + 1, row.DueUtcTicks - now);
        AssertDelay(failures + 1, record.PausedUntilUtcTicks - now);

        void AssertDelay(int failure, long? delay)
        {
            long asked = TimeSpan.FromSeconds(retryAfter ?? 0).Ticks;
            long ceiling = WebhookRetry
                .Ceiling(failure, fixture.Runtime.Options)
                .Ticks;
            Assert.InRange(
                delay!.Value,
                Math.Max(asked, ceiling / 2),
                Math.Max(asked, ceiling)
            );
        }
    }

    // The next attempt would come after the oldest age, so the delivery ends;
    // the receiver still gets the hour it asked for.
    [Fact]
    public async Task AFailureThatEndsAnOldDeliveryPausesTheOthersOfItsAge()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        fixture.Receiver.Answer = _ => new ReceiverAnswer(
            503,
            RetryAfter: "3600"
        );
        Guid subscription = await fixture.SubscribeAsync();
        for (int index = 0; index < 5; index++)
        {
            await fixture.PublishAsync();
        }
        await fixture.Worker().FanOutAsync(default);
        fixture.Clock.Advance(
            fixture.Runtime.Options.MaximumAge - TimeSpan.FromMinutes(30)
        );

        int sent = 0;
        while (
            await fixture.Worker().DispatchOnceAsync(default) is > 0 and var n
        )
        {
            sent += n;
        }

        Assert.Equal(fixture.Runtime.Options.PerSubscriptionInFlight, sent);
        Assert.Equal(
            sent,
            (await fixture.DeliveriesAsync()).Count(row =>
                row.EndReason == WebhookDeliveryEndReason.Expired
            )
        );
        Assert.Equal(
            fixture.Clock.GetUtcNow().AddHours(1).UtcTicks,
            (await fixture.SubscriptionAsync(subscription)).PausedUntilUtcTicks
        );
    }

    [Fact]
    public Task AttemptsInFlightTogetherCountAsOneFailure() =>
        TogetherAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAttemptsInFlightTogetherCountAsOneFailure() =>
        TogetherAsync(true);

    [Fact]
    public Task AnAttemptThatOutlivesThePauseOfTheOtherIsNotCountedAgain() =>
        OutlivesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAnAttemptThatOutlivesThePauseOfTheOtherIsNotCountedAgain() =>
        OutlivesAsync(true);

    [Fact]
    public Task ASuccessWhileAnAttemptRunsMakesItsFailureAFirstOne() =>
        ClearedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerASuccessWhileAnAttemptRunsMakesItsFailureAFirstOne() =>
        ClearedAsync(true);

    private static async Task TogetherAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);

        // The second one starts when the first has already failed.
        WebhookDeliveryRecord[] rows = await ClaimAsync(fixture, 2);
        await fixture.Worker().ProcessAsync(rows[0]);
        await fixture.Worker().ProcessAsync(rows[1]);
        await AssertFailureAsync(fixture, subscription, 1, 1);

        // Both have started when the first fails.
        await PassPauseAsync(fixture, subscription);
        rows = await ClaimAsync(fixture, 2);
        using var both = new Barrier(2);
        fixture.Receiver.Answer = _ =>
        {
            both.SignalAndWait(TimeSpan.FromSeconds(10));
            return new ReceiverAnswer(500);
        };
        await Task.WhenAll(
            rows.Select(row => fixture.Worker().ProcessAsync(row))
        );
        await AssertFailureAsync(fixture, subscription, 2, 2);
    }

    private static async Task OutlivesAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        Guid subscription = await fixture.SubscribeAsync();
        (WebhookDeliveryRecord other, Func<Task> release) = await HoldAsync(
            fixture,
            500
        );
        await fixture.Worker().ProcessAsync(other);
        await AssertFailureAsync(fixture, subscription, 1, 1);
        await PassPauseAsync(fixture, subscription);
        await fixture
            .Worker()
            .ProcessAsync(Assert.Single(await ClaimAsync(fixture, 1)));
        await AssertFailureAsync(fixture, subscription, 2, 2);
        await PassPauseAsync(fixture, subscription);

        await release();

        await AssertFailureAsync(fixture, subscription, 2, 1);
    }

    private static async Task ClearedAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        Guid subscription = await fixture.SubscribeAsync();
        await FailedBeforeAsync(fixture, 8);
        (WebhookDeliveryRecord other, Func<Task> release) = await HoldAsync(
            fixture,
            200
        );
        await fixture.Worker().ProcessAsync(other);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(0, record.FailureCount);
        Assert.Null(record.PausedUntilUtcTicks);

        await release();

        await AssertFailureAsync(fixture, subscription, 1, 1);
    }

    // Two deliveries claimed together, one of them with its POST on the way.
    // Returns the other, which gets the status given, and what answers the
    // first one with a 500 and waits for its marks.
    private static async Task<(
        WebhookDeliveryRecord Other,
        Func<Task> Release
    )> HoldAsync(WebhookStoreFixture fixture, int status)
    {
        var arrived = new TaskCompletionSource();
        var hold = new TaskCompletionSource();
        await fixture.PublishAsync();
        await fixture.PublishAsync(type: WebhookStoreFixture.OtherType);
        await fixture.Worker().FanOutAsync(default);
        fixture.Receiver.Answer = request =>
        {
            if (!Refused(request))
            {
                return new ReceiverAnswer(status);
            }
            arrived.SetResult();
            return new ReceiverAnswer(500, Hold: hold.Task);
        };
        WebhookDeliveryRecord[] rows = await ClaimAsync(fixture, 2);
        string held = await fixture.ReadAsync(context =>
            context
                .Set<WebhookMessageRecord>()
                .Where(row => row.Type == WebhookStoreFixture.OtherType)
                .Select(row => row.Id)
                .SingleAsync()
        );
        Task slow = fixture
            .Worker()
            .ProcessAsync(rows.Single(row => row.MessageId == held));
        await arrived.Task.WaitAsync(TimeSpan.FromSeconds(30));
        return (rows.Single(row => row.MessageId != held), () =>
        {
            hold.SetResult();
            return slow;
        });
    }

    // Publishes the events at a steady pace to an endpoint that refuses one
    // type, and passes whenever a delivery can go, for four hours more than the
    // events. The refused deliveries get the lowest ids, the worst case for
    // the others. Answers how long the others waited, the shortest wait first;
    // all of them arrived.
    private static async Task<TimeSpan[]> RefusingAsync(
        string events,
        TimeSpan pace
    )
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        fixture.Receiver.Answer = request => new ReceiverAnswer(
            Refused(request) ? 500 : 200
        );
        await fixture.SubscribeAsync();
        for (int index = 0; index < events.Length; index++)
        {
            bool refuse = events[index] == 'x';
            WebhookPublishResult published = await fixture.PublishAsync(
                type: refuse
                    ? WebhookStoreFixture.OtherType
                    : WebhookStoreFixture.Type
            );
            await fixture.Worker().FanOutAsync(default);
            if (refuse)
            {
                var low = new Guid(index + 1, 0, 0, new byte[8]);
                await fixture.ReadAsync(context =>
                    context
                        .Set<WebhookDeliveryRecord>()
                        .Where(row => row.MessageId == published.MessageId)
                        .ExecuteUpdateAsync(update =>
                            update.SetProperty(row => row.Id, low)
                        )
                );
            }
            await PassUntilAsync(fixture, fixture.Clock.GetUtcNow() + pace);
        }
        await PassUntilAsync(
            fixture,
            fixture.Clock.GetUtcNow() + TimeSpan.FromHours(4)
        );
        WebhookDeliveryRecord[] good = await fixture.ReadAsync(context =>
            (
                from row in context.Set<WebhookDeliveryRecord>()
                join message in context.Set<WebhookMessageRecord>()
                    on row.MessageId equals message.Id
                where message.Type == WebhookStoreFixture.Type
                select row
            ).ToArrayAsync()
        );
        Assert.All(good, row =>
            Assert.Equal(WebhookDeliveryState.Delivered, row.State)
        );
        return
        [
            .. good.Select(row =>
                    TimeSpan.FromTicks(
                        row.CompletedUtcTicks!.Value - row.CreatedUtcTicks
                    )
                )
                .Order(),
        ];
    }

    // Passes now and each time a delivery that waits can go, until the end.
    private static async Task PassUntilAsync(
        WebhookStoreFixture fixture,
        DateTimeOffset end
    )
    {
        while (true)
        {
            while (await fixture.Worker().DispatchOnceAsync(default) > 0) { }
            long? due = await fixture.ReadAsync(context =>
                context
                    .Set<WebhookDeliveryRecord>()
                    .Where(row => row.State == WebhookDeliveryState.Pending)
                    .MinAsync(row => (long?)row.DueUtcTicks)
            );
            long? pause = await fixture.ReadAsync(context =>
                context
                    .Set<WebhookSubscriptionRecord>()
                    .Select(row => row.PausedUntilUtcTicks)
                    .SingleAsync()
            );
            long now = fixture.Clock.GetUtcNow().UtcTicks;
            long next = due is null
                ? long.MaxValue
                : Math.Max(due.Value, pause ?? 0);
            if (next >= end.UtcTicks)
            {
                fixture.Clock.Advance(end - fixture.Clock.GetUtcNow());
                return;
            }
            Assert.True(next > now);
            fixture.Clock.Advance(TimeSpan.FromTicks(next - now));
        }
    }

    private static bool Refused(ReceivedWebhook request) =>
        request.Text.Contains(
            WebhookStoreFixture.OtherType,
            StringComparison.Ordinal
        );

    private static async Task<WebhookDeliveryRecord[]> ClaimAsync(
        WebhookStoreFixture fixture,
        int count
    )
    {
        WebhookDeliveryRecord[] rows = await fixture
            .Worker()
            .ClaimAsync(default);
        Assert.Equal(count, rows.Length);
        return rows;
    }

    // The state a subscription has when so many attempts in a row failed.
    private static Task<int> FailedBeforeAsync(
        WebhookStoreFixture fixture,
        int failures
    ) =>
        fixture.ReadAsync(context =>
            context
                .Set<WebhookSubscriptionRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.FailureCount, failures)
                        .SetProperty(
                            row => row.FailingSinceUtcTicks,
                            failures == 0 ? null : (long?)1
                        )
                )
        );

    private static async Task PassPauseAsync(
        WebhookStoreFixture fixture,
        Guid subscription
    )
    {
        long until = (await fixture.SubscriptionAsync(subscription))
            .PausedUntilUtcTicks!
            .Value;
        fixture.Clock.Advance(
            TimeSpan.FromTicks(until - fixture.Clock.GetUtcNow().UtcTicks)
        );
    }

    // The count, and a pause from now of the length after so many failures.
    private static async Task AssertFailureAsync(
        WebhookStoreFixture fixture,
        Guid subscription,
        int count,
        int length
    )
    {
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(count, record.FailureCount);
        long ceiling = WebhookRetry
            .Ceiling(length, fixture.Runtime.Options)
            .Ticks;
        Assert.InRange(
            record.PausedUntilUtcTicks!.Value
                - fixture.Clock.GetUtcNow().UtcTicks,
            ceiling / 2,
            ceiling
        );
    }
}
