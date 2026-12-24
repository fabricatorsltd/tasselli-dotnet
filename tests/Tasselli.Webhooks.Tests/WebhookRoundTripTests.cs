using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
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
    [InlineData(500, 3, 3)]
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

        // Reads: the subscription with its message, the secrets and the
        // attempt row's insert. Writes: the renewal,
        // the subscription's marks and the delivery's.
        Assert.Equal((reads, writes), (commands.Reads, commands.Writes));
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(status == 200, record.PausedUntilUtcTicks is null);
    }

    // The counts of a host without a gate or a callback, above: a gate that
    // answers Send and a callback that does not match add no statement.
    [Theory]
    [InlineData(200, 3, 3)]
    [InlineData(500, 3, 3)]
    public async Task AGateThatSendsAndACallbackThatDoesNotMatchAddNoStatement(
        int status,
        int reads,
        int writes
    )
    {
        var commands = new CommandCounter();
        var gate = new ScriptedGate();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                configure: options => options.DisableOnStatus = _ => false,
                extra: services =>
                    services.AddSingleton<IWebhookDeliveryGate>(gate),
                interceptors: [commands]
            );
        fixture.Receiver.Answer = _ => new ReceiverAnswer(status);
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        WebhookDeliveryRecord claimed = Assert.Single(
            await fixture.Worker().ClaimAsync(default)
        );

        commands.Reset();
        await fixture.Worker().ProcessAsync(claimed);

        Assert.Single(gate.Checks);
        Assert.Equal((reads, writes), (commands.Reads, commands.Writes));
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

    // The subscriptions are read after the messages, so one that commits in
    // between is matched.
    [Fact]
    public async Task ASubscriptionCommittedWhileAPassReadsItsMessagesGetsThem()
    {
        var between = new BeforeSubscriptionRead();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(interceptors: [between]);
        DateTimeOffset before = fixture.Clock.GetUtcNow();
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await fixture.PublishAsync();
        Guid subscription = Guid.Empty;
        between.Run = async () =>
            subscription = await fixture.SubscribeAsync(createdAt: before);

        Assert.Equal(1, await fixture.Worker().FanOutAsync(default));

        Assert.NotEqual(Guid.Empty, subscription);
        Assert.Equal(
            subscription,
            Assert.Single(await fixture.DeliveriesAsync()).SubscriptionId
        );
    }

    [Fact]
    public Task AFailedAttemptOnlyEverLengthensThePause() => PauseAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAFailedAttemptOnlyEverLengthensThePause() =>
        PauseAsync(true);

    [Fact]
    public Task AFanOutWithNoMatchThatLostItsLeaseMarksNothing() =>
        LostLeaseAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAFanOutWithNoMatchThatLostItsLeaseMarksNothing() =>
        LostLeaseAsync(true);

    [Fact]
    public Task TwoDispatchersWithFewerSlotsThanScopesClaimEveryScopeOnce() =>
        FewSlotsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTwoDispatchersWithFewerSlotsThanScopesClaimEveryScopeOnce() =>
        FewSlotsAsync(true);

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

    // A longer pause stays, a shorter one and none become the retry's time;
    // the subscription's other delivery keeps its row and waits for the pause.
    private static async Task PauseAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        long longer = now + TimeSpan.FromHours(1).Ticks;
        long due = now - TimeSpan.FromMinutes(1).Ticks;
        foreach (long? pause in new long?[] { longer, now + 1, null })
        {
            string scope = "s" + pause;
            Guid subscription = await fixture.SubscribeAsync(scope);
            await fixture.PublishAsync(scope);
            await fixture.Worker().FanOutAsync(default);
            WebhookDeliveryRecord claimed = Assert.Single(
                await fixture.Worker().ClaimAsync(default)
            );
            await InsertAsync(fixture, scope, subscription, 1, due);
            await using (
                WebhookStoreFixture.WebhookContext context = fixture.Open()
            )
            {
                await context
                    .Set<WebhookSubscriptionRecord>()
                    .Where(row => row.Id == subscription)
                    .ExecuteUpdateAsync(update =>
                        update.SetProperty(
                            row => row.PausedUntilUtcTicks,
                            pause
                        )
                    );
            }

            await fixture.Worker().ProcessAsync(claimed);

            WebhookDeliveryRecord[] rows =
            [
                .. (await fixture.DeliveriesAsync()).Where(row =>
                    row.Scope == scope
                ),
            ];
            long retry = rows.Single(row => row.Id == claimed.Id).DueUtcTicks;
            Assert.InRange(retry, now + 2, longer - 1);
            long expected = pause == longer ? longer : retry;
            Assert.Equal(
                expected,
                (
                    await fixture.SubscriptionAsync(subscription)
                ).PausedUntilUtcTicks
            );
            Assert.Equal(
                due,
                rows.Single(row => row.Id != claimed.Id).DueUtcTicks
            );
            Assert.Empty(await fixture.Worker().ClaimAsync(default));
        }
    }

    // The mark of a message with no match runs without a transaction, so the
    // lease token alone keeps a late one from marking another node's claim.
    private static async Task LostLeaseAsync(bool server)
    {
        var access = new ScriptedAccess();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server, extra: services =>
                services.AddSingleton<IWebhookTypeAccess>(access)
            );
        await fixture.PublishAsync();
        WebhookWorker second = Second(fixture);
        Task<int>? taken = null;
        var claimed = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        access.Calls.Enqueue(async () =>
        {
            // The first lease ends and the second node takes the message.
            fixture.Clock.Advance(
                WebhookWorker.FanOutLease + TimeSpan.FromSeconds(1)
            );
            taken = Task.Run(() => second.FanOutAsync(default));
            await claimed.Task.WaitAsync(TimeSpan.FromSeconds(30));
        });
        access.Calls.Enqueue(async () =>
        {
            claimed.SetResult();
            await release.Task;
        });

        Assert.Equal(0, await fixture.Worker().FanOutAsync(default));
        WebhookMessageRecord held = await MessageAsync(fixture);
        Assert.Equal(WebhookMessageState.FanningOut, held.State);
        Assert.NotNull(held.LeaseToken);

        release.SetResult();
        Assert.Equal(1, await taken!);
        WebhookMessageRecord marked = await MessageAsync(fixture);
        Assert.Equal(WebhookMessageState.FannedOut, marked.State);
        Assert.Null(marked.LeaseToken);
        Assert.Null(marked.LeaseExpiresUtcTicks);
        Assert.Empty(await fixture.DeliveriesAsync());
    }

    private static async Task FewSlotsAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        long due = fixture.Clock.GetUtcNow().AddMinutes(-1).UtcTicks;
        const int scopes = 10;
        for (int index = 0; index < scopes; index++)
        {
            string scope = "s" + index;
            Guid subscription = await fixture.SubscribeAsync(scope);
            await InsertAsync(fixture, scope, subscription, 1, due);
        }
        WebhookWorker second = Second(fixture);

        var claimed = new List<WebhookDeliveryRecord>();
        for (int round = 0; round < 40 && claimed.Count < scopes; round++)
        {
            WebhookDeliveryRecord[][] won = await Task.WhenAll(
                Task.Run(() => fixture.Worker().ClaimAsync(default, 2)),
                Task.Run(() => second.ClaimAsync(default, 2))
            );
            Assert.All(won, rows => Assert.True(rows.Length <= 2));
            claimed.AddRange(won.SelectMany(rows => rows));
        }

        Assert.Equal(scopes, claimed.Count);
        Assert.Equal(scopes, claimed.Select(row => row.Id).Distinct().Count());
        Assert.Equal(
            scopes,
            claimed.Select(row => row.Scope).Distinct().Count()
        );
    }

    private static WebhookWorker Second(WebhookStoreFixture fixture) =>
        new(
            fixture.Runtime,
            async cancellationToken =>
                await fixture.Router.OpenAsync(
                    new(0),
                    Tasselli.Tenancy.TenantDatabaseAccess.Application,
                    cancellationToken
                ),
            0
        );

    private static Task<WebhookMessageRecord> MessageAsync(
        WebhookStoreFixture fixture
    ) =>
        fixture.ReadAsync(context =>
            context.Set<WebhookMessageRecord>().AsNoTracking().SingleAsync()
        );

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

    // Runs one step per call, then lets the type through.
    private sealed class ScriptedAccess : IWebhookTypeAccess
    {
        public ConcurrentQueue<Func<Task>> Calls { get; } = new();

        public async ValueTask<bool> VisibleAsync(
            string scope,
            string type,
            CancellationToken cancellationToken
        )
        {
            if (Calls.TryDequeue(out Func<Task>? call))
            {
                await call();
            }
            return true;
        }
    }

    // Runs once, right before the next read of the subscriptions.
    private sealed class BeforeSubscriptionRead : DbCommandInterceptor
    {
        public Func<Task>? Run { get; set; }

        public override async ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                Run is { } run
                && command.CommandText.Contains(
                    "FROM \"webhook_subscriptions\"",
                    StringComparison.Ordinal
                )
            )
            {
                Run = null;
                await run();
            }
            return await base.ReaderExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }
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
