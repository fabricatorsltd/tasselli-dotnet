using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Every scope with work gets its turn within a bounded number of claims,
// however many others have older rows, are at their caps or have a delivery
// check that fails.
public sealed class WebhookFairnessTests
{
    private const int Slots = 8;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ScopesAtTheirCapTakeNoPlaceOfAClaim(bool wholeScope) =>
        CappedAsync(false, wholeScope);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerScopesAtTheirCapTakeNoPlaceOfAClaim()
    {
        await CappedAsync(true, false);
        await CappedAsync(true, true);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task EveryScopeIsServedWithinOneRound(bool ends) =>
        RoundAsync(false, ends);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerEveryScopeIsServedWithinOneRound()
    {
        await RoundAsync(true, false);
        await RoundAsync(true, true);
    }

    [Fact]
    public Task EveryScopeHasAPlaceInAFullPage() => PageAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerEveryScopeHasAPlaceInAFullPage() => PageAsync(true);

    // The order reads every waiting message, so it is not made for each page.
    [Fact]
    public async Task TheOrderOfTheScopesServesPagesForFiveSeconds()
    {
        var sent = new SentCommands();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(interceptors: [sent]);
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            for (int index = 0; index < 5 * WebhookWorker.FanOutBatch; index++)
            {
                AddWaiting(context, index % 2 == 0 ? "many" : "other", index);
            }
            await context.SaveChangesAsync();
        }

        await fixture.Worker().FanOutAsync(default);
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            AddWaiting(context, "late", 10_000);
            await context.SaveChangesAsync();
        }
        Assert.Equal(
            WebhookWorker.FanOutBatch,
            await fixture.Worker().FanOutAsync(default)
        );
        Assert.Equal((1, false), await StateAsync());

        fixture.Clock.Advance(TimeSpan.FromSeconds(5));
        await fixture.Worker().FanOutAsync(default);
        Assert.Equal((2, true), await StateAsync());

        async Task<(int Orders, bool Late)> StateAsync() =>
            (
                sent.Queries.Count(query =>
                    query.Text.Contains("GROUP BY", StringComparison.Ordinal)
                ),
                await fixture.ReadAsync(context =>
                    context
                        .Set<WebhookMessageRecord>()
                        .AnyAsync(row =>
                            row.Scope == "late"
                            && row.State == WebhookMessageState.FannedOut
                        )
                )
            );
    }

    [Fact]
    public Task ASubscriptionAtItsCapDoesNotHideAnotherOfItsScope() =>
        HiddenAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerASubscriptionAtItsCapDoesNotHideAnotherOfItsScope() =>
        HiddenAsync(true);

    // Two sends at a time and two scopes a claim reads, so three scopes whose
    // check fails and one that is well need two claims. Real time for the
    // check that hangs: its budget runs on the timers of the clock.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailingCheckOfOtherScopesDoesNotHoldAScopeBack(
        bool hangs
    )
    {
        var never = new TaskCompletionSource<WebhookGateDecision>();
        var gate = new ScriptedGate
        {
            Ask = (check, _) =>
                check.Scope == "well" ? new(WebhookGateDecision.Send)
                : hangs ? new(never.Task)
                : throw new InvalidOperationException("down"),
        };
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                configure: options =>
                {
                    options.Parallelism = 2;
                    options.PerScopeInFlight = 1;
                    options.PerSubscriptionInFlight = 1;
                },
                store: options => options.BatchSize = 2,
                extra: services =>
                    services.AddSingleton<IWebhookDeliveryGate>(gate)
            );
        foreach (string scope in new[] { "a", "b", "c" })
        {
            await fixture.SubscribeAsync(scope);
            for (int index = 0; index < 8; index++)
            {
                await fixture.PublishAsync(scope);
            }
        }
        await fixture.SubscribeAsync("well");
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await fixture.PublishAsync("well");
        await fixture.Worker().FanOutAsync(default);

        for (int pass = 0; pass < 2; pass++)
        {
            await fixture.Worker().DispatchOnceAsync(default);
            fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        }

        Assert.Single(fixture.Receiver.Requests);
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            (await fixture.DeliveriesAsync())
                .Single(row => row.Scope == "well")
                .State
        );
    }

    [Fact]
    public async Task TheWaitAfterAFailedCheckGrowsForItsScopeOnly()
    {
        var down = new HashSet<string> { "down", "other" };
        var gate = new ScriptedGate
        {
            Ask = (check, _) =>
                down.Contains(check.Scope)
                    ? throw new InvalidOperationException("down")
                    : new(WebhookGateDecision.Send),
        };
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(extra: services =>
                services.AddSingleton<IWebhookDeliveryGate>(gate)
            );
        await fixture.SubscribeAsync("down");
        await fixture.SubscribeAsync("other");
        // Two deliveries checked together count as one failure.
        await fixture.PublishAsync("down");
        await fixture.PublishAsync("down");
        var waits = new List<double>();
        for (int check = 0; check < 6; check++)
        {
            await fixture.PassAsync();
            waits.Add(await WaitAsync("down"));
            fixture.Clock.Advance(TimeSpan.FromSeconds(waits[^1]));
        }
        // The lease first, then twice the last one, up to ten minutes.
        Assert.Equal([45, 90, 180, 360, 600, 600], waits);
        Assert.Equal(12, gate.Checks.Count);

        // Another scope starts from its own first wait.
        await fixture.PublishAsync("other");
        await fixture.PassAsync();
        Assert.Equal(45, await WaitAsync("other"));

        // An answer ends the growth.
        down.Remove("down");
        fixture.Clock.Advance(TimeSpan.FromMinutes(10));
        await fixture.PassAsync();
        Assert.Equal(2, fixture.Receiver.Requests.Count);
        down.Add("down");
        await fixture.PublishAsync("down");
        await fixture.PassAsync();
        Assert.Equal(45, await WaitAsync("down"));

        // Every delivery of the scope waits until the same time.
        async Task<double> WaitAsync(string scope)
        {
            long until = Assert.Single(
                (await fixture.DeliveriesAsync())
                    .Where(row =>
                        row.Scope == scope
                        && row.State == WebhookDeliveryState.Leased
                    )
                    .Select(row => row.LeaseExpiresUtcTicks!.Value)
                    .Distinct()
            );
            return TimeSpan
                .FromTicks(until - fixture.Clock.GetUtcNow().UtcTicks)
                .TotalSeconds;
        }
    }

    // Fifty scopes with older rows and no room: one subscription with two in
    // flight, or two of them that fill the scope before a third.
    private static async Task CappedAsync(bool server, bool wholeScope)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        long old = now - TimeSpan.TicksPerHour;
        var rows = new Seed();
        for (int index = 0; index < 50; index++)
        {
            string scope = "busy" + index;
            Guid waiting = rows.Subscribe(scope);
            rows.Add(scope, waiting, 3, old);
            Guid[] sending = wholeScope
                ? [rows.Subscribe(scope), rows.Subscribe(scope)]
                : [waiting];
            foreach (Guid subscription in sending)
            {
                rows.Add(
                    scope,
                    subscription,
                    2,
                    old,
                    now + TimeSpan.TicksPerMinute
                );
            }
        }
        rows.Add("quiet", rows.Subscribe("quiet"), 1, now);
        await rows.SaveAsync(fixture);

        Assert.Equal(
            "quiet",
            Assert
                .Single(await fixture.Worker().ClaimAsync(default, Slots))
                .Scope
        );
    }

    // More scopes than a claim reads, all with more work than a round takes,
    // which either stays in flight or ends before the next claim.
    private static async Task RoundAsync(bool server, bool ends)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        const int scopes = 120;
        var rows = new Seed();
        for (int index = 0; index < scopes; index++)
        {
            string scope = "s" + index;
            rows.Add(scope, rows.Subscribe(scope), 20, now - scopes + index);
        }
        await rows.SaveAsync(fixture);

        var served = new HashSet<string>();
        for (int pass = 0; pass < scopes / Slots; pass++)
        {
            WebhookDeliveryRecord[] claimed = await fixture
                .Worker()
                .ClaimAsync(default, Slots);
            Assert.Equal(Slots, claimed.Length);
            served.UnionWith(claimed.Select(row => row.Scope));
            if (ends)
            {
                await fixture.ReadAsync(context =>
                    context
                        .Set<WebhookDeliveryRecord>()
                        .Where(row => row.State == WebhookDeliveryState.Leased)
                        .ExecuteDeleteAsync()
                );
            }
        }

        Assert.Equal(scopes, served.Count);
    }

    // One place left in the scope; the subscription with the oldest rows has
    // none.
    private static async Task HiddenAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        long lease = now + TimeSpan.TicksPerMinute;
        var rows = new Seed();
        Guid full = rows.Subscribe("tenant");
        rows.Add("tenant", full, 3, now - TimeSpan.TicksPerHour);
        rows.Add("tenant", full, 2, now, lease);
        Guid open = rows.Subscribe("tenant");
        rows.Add("tenant", open, 3, now - TimeSpan.TicksPerMinute);
        rows.Add("tenant", open, 1, now, lease);
        await rows.SaveAsync(fixture);

        Assert.Equal(
            open,
            Assert
                .Single(await fixture.Worker().ClaimAsync(default))
                .SubscriptionId
        );
    }

    // One scope has more than a page of older messages, and the page is still
    // full: what the others leave free goes to it, oldest first.
    private static async Task PageAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            for (int index = 0; index < WebhookWorker.FanOutBatch + 50; index++)
            {
                AddWaiting(context, "many", index);
            }
            AddWaiting(context, "one", 1_000);
            AddWaiting(context, "two", 1_001);
            AddWaiting(context, "two", 1_002);
            await context.SaveChangesAsync();
        }

        Assert.Equal(
            WebhookWorker.FanOutBatch,
            await fixture.Worker().FanOutAsync(default)
        );

        string[] fanned = await fixture.ReadAsync(context =>
            context
                .Set<WebhookMessageRecord>()
                .Where(row => row.State == WebhookMessageState.FannedOut)
                .OrderBy(row => row.CreatedUtcTicks)
                .Select(row => row.Id)
                .ToArrayAsync()
        );
        Assert.Equal(
            [
                .. Enumerable
                    .Range(0, WebhookWorker.FanOutBatch - 3)
                    .Select(index => "m" + index),
                "m1000",
                "m1001",
                "m1002",
            ],
            fanned
        );
        Assert.Equal(53, await fixture.Worker().FanOutAsync(default));
    }

    private static void AddWaiting(
        WebhookStoreFixture.WebhookContext context,
        string scope,
        int index
    ) =>
        WebhookMessageRecord.Add(
            context,
            new()
            {
                Id = "m" + index,
                Scope = scope,
                Type = WebhookStoreFixture.Type,
                SourceKey = "k" + index,
                CreatedUtcTicks = WebhookStoreFixture.Start.UtcTicks + index,
                State = WebhookMessageState.Pending,
                Sealed = [],
            }
        );

    // Subscriptions and deliveries saved together: the claim reads neither the
    // messages nor the secrets.
    internal sealed class Seed
    {
        private readonly List<object> _rows = [];

        public Guid Subscribe(string scope)
        {
            var id = Guid.NewGuid();
            _rows.Add(
                new WebhookSubscriptionRecord
                {
                    Id = id,
                    Scope = scope,
                    Url = WebhookStoreFixture.DefaultUrl,
                    AllTypes = true,
                    State = WebhookSubscriptionState.Enabled,
                }
            );
            return id;
        }

        public void Add(
            string scope,
            Guid subscription,
            int count,
            long due,
            long? lease = null,
            bool ping = false
        )
        {
            for (int index = 0; index < count; index++)
            {
                _rows.Add(
                    new WebhookDeliveryRecord
                    {
                        Id = Guid.NewGuid(),
                        MessageId = "msg_" + Guid.NewGuid().ToString("N"),
                        SubscriptionId = subscription,
                        Scope = scope,
                        State = lease is null
                            ? WebhookDeliveryState.Pending
                            : WebhookDeliveryState.Leased,
                        LeaseToken = lease is null ? null : Guid.NewGuid(),
                        LeaseExpiresUtcTicks = lease,
                        CreatedUtcTicks = due,
                        DueUtcTicks = due,
                        AgeFromUtcTicks = due,
                        Ping = ping,
                    }
                );
            }
        }

        public async Task SaveAsync(WebhookStoreFixture fixture)
        {
            await using WebhookStoreFixture.WebhookContext context =
                fixture.Open();
            context.AddRange(_rows);
            await context.SaveChangesAsync();
        }
    }
}
