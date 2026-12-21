using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Kernel.Webhooks;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The statements the webhook worker spends on a delivery.
public sealed class WebhookRoundTripTests
{
    [Fact]
    public async Task AFanOutAndASendOpenNoSavepoint()
    {
        var savepoints = new SavepointCounter();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(interceptors: [savepoints]);
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        (int fanned, int claimed) = await fixture.PassAsync();

        Assert.Equal(1, fanned);
        Assert.Equal(1, claimed);
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );
        Assert.Equal(0, savepoints.Created);
    }

    [Theory]
    [InlineData(200, 3, 3)]
    [InlineData(500, 4, 4)]
    public async Task ASendReadsTheSubscriptionAndMessageOnceAndPausesInTheFailureMark(
        int status,
        int reads,
        int writes
    )
    {
        var commands = new CommandCounter();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(interceptors: [commands]);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(status);
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        WebhookDeliveryRecord claimed = Assert.Single(
            await fixture.Worker().ClaimAsync(default)
        );

        commands.Reset();
        await fixture.Worker().ProcessAsync(claimed);

        // Reads: the subscription with its message, the secrets, the attempt
        // row's insert and, after a failure, the pause. Writes: the renewal,
        // the subscription's marks and the delivery's.
        Assert.Equal((reads, writes), (commands.Reads, commands.Writes));
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(status == 200, record.PausedUntilUtcTicks is null);
    }

    [Fact]
    public async Task AFanOutPageReadsItsSubscriptionsOnceAndNeedsNoTransactionForAnUnsubscribedMessage()
    {
        var commands = new CommandCounter();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(interceptors: [commands]);
        for (int index = 0; index < 5; index++)
        {
            await fixture.PublishAsync("scope" + index);
        }

        commands.Reset();
        Assert.Equal(5, await fixture.Worker().FanOutAsync(default));

        // The page of messages and the subscriptions of its scopes, then a
        // claim and a mark for each message: no message and no delivery read,
        // and no transaction around a mark that adds nothing.
        Assert.Equal(2, commands.Reads);
        Assert.Equal(10, commands.Writes);
        Assert.Empty(await fixture.DeliveriesAsync());
    }

    [Fact]
    public async Task ASubscriptionCreatedBeforeAMessageAndCommittedAfterItGetsIt()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        DateTimeOffset before = fixture.Clock.GetUtcNow();
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await fixture.PublishAsync();
        await fixture.SubscribeAsync(createdAt: before);
        await fixture.SubscribeAsync(
            "other",
            createdAt: fixture.Clock.GetUtcNow().AddMinutes(1)
        );

        Assert.Equal(1, await fixture.Worker().FanOutAsync(default));

        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal("tenant", delivery.Scope);
    }

    [Fact]
    public async Task AClaimStopsReadingScopesOnceEnoughHaveRows()
    {
        var commands = new CommandCounter();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(interceptors: [commands]);
        long due = fixture.Clock.GetUtcNow().AddMinutes(-1).UtcTicks;
        string[] scopes = [.. Enumerable.Range(0, 10).Select(i => "s" + i)];
        for (int index = 0; index < scopes.Length; index++)
        {
            Guid subscription = await fixture.SubscribeAsync(scopes[index]);
            await InsertAsync(fixture, scopes[index], subscription, 3, due);
        }

        commands.Reset();
        WebhookDeliveryRecord[] first = await fixture
            .Worker()
            .ClaimAsync(default, 2);

        // Two rows need two scopes: the scope list, the deliveries in flight,
        // two reads for each of two scopes and the claimed rows, not two for
        // each of the ten scopes.
        Assert.Equal(2, first.Length);
        Assert.Equal(2, first.Select(row => row.Scope).Distinct().Count());
        Assert.True(commands.Reads <= 8, commands.Reads + " reads");

        // The scopes left out of a pass are served in the later ones: the
        // scopes with nothing in flight go first.
        var seen = new HashSet<string>(first.Select(row => row.Scope));
        for (int pass = 0; pass < 4; pass++)
        {
            WebhookDeliveryRecord[] next = await fixture
                .Worker()
                .ClaimAsync(default, 2);
            Assert.Equal(2, next.Length);
            Assert.DoesNotContain(next, row => seen.Contains(row.Scope));
            seen.UnionWith(next.Select(row => row.Scope));
        }
        Assert.Equal(scopes.Length, seen.Count);
    }

    private static async Task InsertAsync(
        WebhookStoreFixture fixture,
        string scope,
        Guid subscription,
        int count,
        long due
    )
    {
        await using WebhookStoreFixture.WebhookContext context = fixture.Open();
        for (int index = 0; index < count; index++)
        {
            context
                .Set<WebhookDeliveryRecord>()
                .Add(
                    new()
                    {
                        Id = Guid.NewGuid(),
                        MessageId = "msg_" + Guid.NewGuid().ToString("N"),
                        SubscriptionId = subscription,
                        Scope = scope,
                        State = WebhookDeliveryState.Pending,
                        CreatedUtcTicks = due,
                        DueUtcTicks = due + index,
                        AgeFromUtcTicks = due,
                    }
                );
        }
        await context.SaveChangesAsync();
    }

    // Counts the reads and the writes the contexts of a fixture send.
    private sealed class CommandCounter : DbCommandInterceptor
    {
        private int _reads;
        private int _writes;

        public int Reads => Volatile.Read(ref _reads);

        public int Writes => Volatile.Read(ref _writes);

        public void Reset()
        {
            Volatile.Write(ref _reads, 0);
            Volatile.Write(ref _writes, 0);
        }

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _reads);
            return base.ReaderExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _writes);
            return base.NonQueryExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }
    }
}
