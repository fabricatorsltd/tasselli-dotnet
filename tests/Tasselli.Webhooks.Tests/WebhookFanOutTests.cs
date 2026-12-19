using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookFanOutTests
{
    [Fact]
    public Task EachMatchingEnabledSubscriptionGetsOneDelivery() =>
        MatchesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerEachMatchingEnabledSubscriptionGetsOneDelivery() =>
        MatchesAsync(true);

    [Fact]
    public Task TwoDispatchersFanOutAMessageOnce() => TwoWorkersAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTwoDispatchersFanOutAMessageOnce() =>
        TwoWorkersAsync(true);

    [Fact]
    public Task AnExpiredFanOutLeaseIsReclaimed() => LeaseAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAnExpiredFanOutLeaseIsReclaimed() => LeaseAsync(true);

    [Fact]
    public Task ADeliveryThatSurvivedACrashIsNotInsertedTwice() =>
        CrashAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerADeliveryThatSurvivedACrashIsNotInsertedTwice() =>
        CrashAsync(true);

    [Fact]
    public async Task AHiddenTypeGetsNothing()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(extra: services =>
                services.AddSingleton<IWebhookTypeAccess>(new HiddenType())
            );
        await fixture.SubscribeAsync();
        await fixture.PublishAsync(type: WebhookStoreFixture.OtherType);
        await fixture.PublishAsync(type: WebhookStoreFixture.Type);
        await fixture.PassAsync();
        Assert.Single(await fixture.DeliveriesAsync());
    }

    [Fact]
    public async Task AMessageThatThrowsDoesNotStopTheOthers()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(extra: services =>
                services.AddSingleton<IWebhookTypeAccess>(new ThrowingType())
            );
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync(type: WebhookStoreFixture.OtherType);
        WebhookPublishResult healthy = await fixture.PublishAsync(
            type: WebhookStoreFixture.Type
        );
        Assert.Equal(1, await fixture.Worker().FanOutAsync(default));
        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(healthy.MessageId, delivery.MessageId);
        Assert.Equal(subscription, delivery.SubscriptionId);
    }

    [Fact]
    public async Task AReservedTypeIsNeverFannedOut()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        await fixture.SubscribeAsync();
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            context
                .Set<WebhookMessageRecord>()
                .Add(
                    new()
                    {
                        Id = "msg_ping",
                        Scope = "tenant",
                        Type = WebhookKeys.PingType,
                        SourceKey = "tasselli:ping:1",
                        CreatedUtcTicks = fixture.Clock.GetUtcNow().UtcTicks,
                        State = WebhookMessageState.Pending,
                        Sealed = [1],
                    }
                );
            await context.SaveChangesAsync();
        }
        await fixture.Worker().FanOutAsync(default);
        Assert.Empty(await fixture.DeliveriesAsync());
        Assert.Equal(
            WebhookMessageState.FannedOut,
            await fixture.ReadAsync(context =>
                context
                    .Set<WebhookMessageRecord>()
                    .Select(row => row.State)
                    .SingleAsync()
            )
        );
    }

    [Fact]
    public async Task ASubscriptionOfAnotherScopeNeverGetsAMessage()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        Guid mine = await fixture.SubscribeAsync("tenant-a");
        await fixture.SubscribeAsync("tenant-b");
        await fixture.PublishAsync("tenant-a");
        await fixture.Worker().FanOutAsync(default);
        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(mine, delivery.SubscriptionId);
        Assert.Equal("tenant-a", delivery.Scope);
    }

    [Fact]
    public async Task ADatabasePassFansOutItsOwnScopesOnly()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(databases: 2);
        await fixture.SubscribeAsync("tenant", database: 0);
        await fixture.SubscribeAsync("b/tenant", database: 1);
        await fixture.PublishAsync("tenant");
        await fixture.PublishAsync("b/tenant");
        await fixture.Worker(0).FanOutAsync(default);
        Assert.Single(await fixture.DeliveriesAsync(0));
        Assert.Empty(await fixture.DeliveriesAsync(1));
        await fixture.Worker(1).FanOutAsync(default);
        WebhookDeliveryRecord second = Assert.Single(
            await fixture.DeliveriesAsync(1)
        );
        Assert.Equal("b/tenant", second.Scope);
    }

    private static async Task MatchesAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        Guid all = await fixture.SubscribeAsync();
        Guid listed = await fixture.SubscribeAsync(
            types: [WebhookStoreFixture.Type],
            allTypes: false
        );
        await fixture.SubscribeAsync(
            types: [WebhookStoreFixture.OtherType],
            allTypes: false
        );
        await fixture.SubscribeAsync(state: WebhookSubscriptionState.Disabled);
        await fixture.SubscribeAsync(
            createdAt: fixture.Clock.GetUtcNow().AddHours(1)
        );
        WebhookPublishResult published = await fixture.PublishAsync();
        Assert.Equal(1, await fixture.Worker().FanOutAsync(default));
        WebhookDeliveryRecord[] deliveries = await fixture.DeliveriesAsync();
        Assert.Equal(
            new[] { all, listed }.Order(),
            deliveries.Select(row => row.SubscriptionId).Order()
        );
        WebhookMessageRecord message = await fixture.ReadAsync(context =>
            context.Set<WebhookMessageRecord>().AsNoTracking().SingleAsync()
        );
        Assert.Equal(WebhookMessageState.FannedOut, message.State);
        Assert.Null(message.LeaseToken);
        Assert.All(deliveries, row =>
        {
            Assert.Equal(published.MessageId, row.MessageId);
            Assert.Equal(WebhookDeliveryState.Pending, row.State);
            Assert.Equal(message.CreatedUtcTicks, row.AgeFromUtcTicks);
            Assert.Equal(message.CreatedUtcTicks, row.DueUtcTicks);
            Assert.False(row.Ping);
        });
        // A second pass finds nothing to do.
        Assert.Equal(0, await fixture.Worker().FanOutAsync(default));
    }

    private static async Task TwoWorkersAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        await fixture.SubscribeAsync();
        for (int index = 0; index < 20; index++)
        {
            await fixture.PublishAsync();
        }
        WebhookWorker second = new(
            fixture.Runtime,
            async cancellationToken =>
                await fixture.Router.OpenAsync(
                    new(0),
                    Tasselli.Tenancy.TenantDatabaseAccess.Application,
                    cancellationToken
                ),
            0
        );
        int[] fanned = await Task.WhenAll(
            Task.Run(() => fixture.Worker().FanOutAsync(default)),
            Task.Run(() => second.FanOutAsync(default))
        );
        Assert.Equal(20, fanned.Sum());
        Assert.Equal(20, (await fixture.DeliveriesAsync()).Length);
    }

    private static async Task LeaseAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookMessageRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            WebhookMessageState.FanningOut
                        )
                        .SetProperty(
                            row => row.LeaseToken,
                            (Guid?)Guid.NewGuid()
                        )
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            (long?)(now + TimeSpan.FromMinutes(1).Ticks)
                        )
                );
        }
        // A live lease is left alone, an expired one is taken over.
        Assert.Equal(0, await fixture.Worker().FanOutAsync(default));
        Assert.Empty(await fixture.DeliveriesAsync());
        fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(1, await fixture.Worker().FanOutAsync(default));
        Assert.Single(await fixture.DeliveriesAsync());
    }

    private static async Task CrashAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        Guid subscription = await fixture.SubscribeAsync();
        WebhookPublishResult message = await fixture.PublishAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            context
                .Set<WebhookDeliveryRecord>()
                .Add(
                    new()
                    {
                        Id = Guid.NewGuid(),
                        MessageId = message.MessageId,
                        SubscriptionId = subscription,
                        Scope = "tenant",
                        State = WebhookDeliveryState.Pending,
                        CreatedUtcTicks = now,
                        DueUtcTicks = now,
                        AgeFromUtcTicks = now,
                    }
                );
            await context.SaveChangesAsync();
        }
        Assert.Equal(1, await fixture.Worker().FanOutAsync(default));
        Assert.Single(await fixture.DeliveriesAsync());
    }

    private sealed class ThrowingType : IWebhookTypeAccess
    {
        public ValueTask<bool> VisibleAsync(
            string scope,
            string type,
            CancellationToken cancellationToken
        ) =>
            type == WebhookStoreFixture.OtherType
                ? throw new InvalidOperationException("Plan lookup failed.")
                : ValueTask.FromResult(true);
    }

    private sealed class HiddenType : IWebhookTypeAccess
    {
        public ValueTask<bool> VisibleAsync(
            string scope,
            string type,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(type != WebhookStoreFixture.OtherType);
    }
}
