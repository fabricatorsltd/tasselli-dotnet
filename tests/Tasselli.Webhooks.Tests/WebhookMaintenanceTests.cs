using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookMaintenanceTests
{
    [Fact]
    public Task ASubscriptionFailingForDisableAfterWithTenFailuresIsDisabled() =>
        AutoDisableAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerASubscriptionFailingForDisableAfterWithTenFailuresIsDisabled() =>
        AutoDisableAsync(true);

    [Fact]
    public Task DisabledAndStuckRowsEndAndRetentionKeepsWhatWaits() =>
        EndsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerDisabledAndStuckRowsEndAndRetentionKeepsWhatWaits() =>
        EndsAsync(true);

    [Fact]
    public async Task TheObserverRunsOncePerTransitionAndItsFailureKeepsTheState()
    {
        var observer = new CapturedObserver();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(extra: services =>
                services.AddSingleton<IWebhookSubscriptionObserver>(observer)
            );
        Guid subscription = await fixture.SubscribeAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await Set(fixture, subscription, now - TimeSpan.FromHours(25).Ticks, 4);
        await fixture.Worker().MaintainAsync(default);
        await fixture.Worker().MaintainAsync(default);
        WebhookSubscriptionNotice failing = Assert.Single(observer.Failing);
        Assert.Equal("http://hooks.example.com:8080", failing.UrlOrigin);
        Assert.Equal("tenant", failing.Scope);
        Assert.Null(failing.Reason);
        Assert.Empty(observer.Disabled);
        await Set(fixture, subscription, now - TimeSpan.FromDays(6).Ticks, 10);
        observer.Throw = true;
        await fixture.Worker().MaintainAsync(default);
        await fixture.Worker().MaintainAsync(default);
        WebhookSubscriptionNotice disabled = Assert.Single(observer.Disabled);
        Assert.Equal(WebhookDisableReason.Failing, disabled.Reason);
        Assert.DoesNotContain(
            "token",
            disabled.UrlOrigin,
            StringComparison.Ordinal
        );
        Assert.Equal(
            WebhookSubscriptionState.Disabled,
            (await fixture.SubscriptionAsync(subscription)).State
        );
    }

    [Fact]
    public async Task AutoDisableChecksItsConditionAgainInTheUpdate()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        // A 2xx cleared the failure state after the read found the row.
        await fixture
            .Worker()
            .DisableOneAsync(
                subscription,
                WebhookDisableReason.Failing,
                now,
                default
            );
        await fixture
            .Worker()
            .DisableOneAsync(
                subscription,
                WebhookDisableReason.Gone,
                now,
                default
            );
        Assert.Equal(
            WebhookSubscriptionState.Enabled,
            (await fixture.SubscriptionAsync(subscription)).State
        );
        await Set(fixture, subscription, now - TimeSpan.FromDays(6).Ticks, 10);
        await fixture
            .Worker()
            .DisableOneAsync(
                subscription,
                WebhookDisableReason.Gone,
                now,
                default
            );
        Assert.Equal(
            WebhookSubscriptionState.Enabled,
            (await fixture.SubscriptionAsync(subscription)).State
        );
        await fixture
            .Worker()
            .DisableOneAsync(
                subscription,
                WebhookDisableReason.Failing,
                now,
                default
            );
        WebhookSubscriptionRecord disabled = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(WebhookSubscriptionState.Disabled, disabled.State);
        Assert.Equal(WebhookDisableReason.Failing, disabled.DisabledReason);
    }

    [Fact]
    public async Task ExpiredSecretsAreDeleted()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            context
                .Set<WebhookSecretRecord>()
                .Add(
                    new()
                    {
                        Id = Guid.NewGuid(),
                        SubscriptionId = subscription,
                        Scope = "tenant",
                        Protected = "x",
                        CreatedUtcTicks = now,
                        ExpiresUtcTicks = now - 1,
                    }
                );
            await context.SaveChangesAsync();
        }
        await fixture.Worker().MaintainAsync(default);
        Assert.Equal(
            1,
            await fixture.ReadAsync(context =>
                context.Set<WebhookSecretRecord>().CountAsync()
            )
        );
    }

    private static Task<int> Set(
        WebhookStoreFixture fixture,
        Guid subscription,
        long failingSince,
        int failures
    ) =>
        fixture.ReadAsync(context =>
            context
                .Set<WebhookSubscriptionRecord>()
                .Where(row => row.Id == subscription)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.FailingSinceUtcTicks,
                            (long?)failingSince
                        )
                        .SetProperty(row => row.FailureCount, failures)
                )
        );

    private static async Task AutoDisableAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        long old = now - TimeSpan.FromDays(5).Ticks - 1;
        Guid ten = await fixture.SubscribeAsync();
        Guid nine = await fixture.SubscribeAsync();
        Guid recent = await fixture.SubscribeAsync();
        await Set(fixture, ten, old, 10);
        await Set(fixture, nine, old, 9);
        await Set(fixture, recent, now - TimeSpan.FromDays(1).Ticks, 50);
        await fixture.Worker().MaintainAsync(default);
        WebhookSubscriptionRecord disabled = await fixture.SubscriptionAsync(
            ten
        );
        Assert.Equal(WebhookSubscriptionState.Disabled, disabled.State);
        Assert.Equal(WebhookDisableReason.Failing, disabled.DisabledReason);
        Assert.True(disabled.NoticeSent);
        Assert.Equal(
            WebhookSubscriptionState.Enabled,
            (await fixture.SubscriptionAsync(nine)).State
        );
        Assert.Equal(
            WebhookSubscriptionState.Enabled,
            (await fixture.SubscriptionAsync(recent)).State
        );
    }

    private static async Task EndsAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        Guid disabled = await fixture.SubscribeAsync(
            state: WebhookSubscriptionState.Disabled
        );
        Guid paused = await fixture.SubscribeAsync();
        long old = now - TimeSpan.FromDays(10).Ticks;
        // Four deliveries of a disabled subscription: pending, a ping, a live
        // lease and an expired one; one of a paused subscription, past its age;
        // two of a subscription that is gone, one of them a ping.
        var pending = Guid.NewGuid();
        var ping = Guid.NewGuid();
        var live = Guid.NewGuid();
        var expired = Guid.NewGuid();
        var stuck = Guid.NewGuid();
        var orphan = Guid.NewGuid();
        var orphanPing = Guid.NewGuid();
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            WebhookDeliveryRecord Row(
                Guid id,
                Guid subscription,
                bool isPing = false
            ) =>
                new()
                {
                    Id = id,
                    MessageId = "msg_" + id.ToString("N"),
                    SubscriptionId = subscription,
                    Scope = "tenant",
                    State = WebhookDeliveryState.Pending,
                    CreatedUtcTicks = now,
                    DueUtcTicks = now,
                    AgeFromUtcTicks = now,
                    Ping = isPing,
                };
            context
                .Set<WebhookDeliveryRecord>()
                .AddRange(
                    Row(pending, disabled),
                    Row(ping, disabled, true),
                    Row(live, disabled),
                    Row(expired, disabled),
                    Row(stuck, paused),
                    Row(orphan, Guid.NewGuid()),
                    Row(orphanPing, Guid.NewGuid(), true)
                );
            await context.SaveChangesAsync();
            await context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.Id == live)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            WebhookDeliveryState.Leased
                        )
                        .SetProperty(
                            row => row.LeaseToken,
                            (Guid?)Guid.NewGuid()
                        )
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            (long?)(now + TimeSpan.FromMinutes(5).Ticks)
                        )
                );
            await context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.Id == expired)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            WebhookDeliveryState.Leased
                        )
                        .SetProperty(
                            row => row.LeaseToken,
                            (Guid?)Guid.NewGuid()
                        )
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            (long?)(now - 1)
                        )
                );
            await context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.Id == stuck)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.AgeFromUtcTicks, old)
                );
        }
        await fixture.Worker().MaintainAsync(default);
        Dictionary<Guid, WebhookDeliveryRecord> rows = (
            await fixture.DeliveriesAsync()
        ).ToDictionary(row => row.Id);
        Assert.Equal(
            WebhookDeliveryEndReason.Disabled,
            rows[pending].EndReason
        );
        Assert.Equal(
            WebhookDeliveryEndReason.Disabled,
            rows[expired].EndReason
        );
        Assert.Equal(WebhookDeliveryEndReason.Disabled, rows[orphan].EndReason);
        Assert.Equal(
            WebhookDeliveryEndReason.Disabled,
            rows[orphanPing].EndReason
        );
        Assert.Equal(WebhookDeliveryState.Pending, rows[ping].State);
        Assert.Equal(WebhookDeliveryState.Leased, rows[live].State);
        Assert.Equal(WebhookDeliveryEndReason.Expired, rows[stuck].EndReason);
        // Retention: an old message with a waiting delivery stays, a finished
        // one goes with its subjects, deliveries and attempts.
        fixture.Clock.Advance(TimeSpan.FromDays(15));
        long later = fixture.Clock.GetUtcNow().UtcTicks;
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            string[] ids = [.. rows.Values.Select(row => row.MessageId)];
            foreach (string id in ids)
            {
                context
                    .Set<WebhookMessageRecord>()
                    .Add(
                        new()
                        {
                            Id = id,
                            Scope = "tenant",
                            Type = WebhookStoreFixture.Type,
                            SourceKey = id,
                            CreatedUtcTicks = now,
                            State = WebhookMessageState.FannedOut,
                            Sealed = [1],
                        }
                    );
                context
                    .Set<WebhookMessageSubjectRecord>()
                    .Add(new() { MessageId = id, SubjectKey = "acct" });
            }
            context
                .Set<WebhookAttemptRecord>()
                .Add(
                    new()
                    {
                        DeliveryId = pending,
                        Number = 1,
                        Scope = "tenant",
                        AtUtcTicks = now,
                        Class = WebhookAttemptClass.Status,
                    }
                );
            context
                .Set<WebhookMessageRecord>()
                .Add(
                    new()
                    {
                        Id = "msg_notfanned",
                        Scope = "tenant",
                        Type = WebhookStoreFixture.Type,
                        SourceKey = "nf",
                        CreatedUtcTicks = now,
                        State = WebhookMessageState.Pending,
                        Sealed = [1],
                    }
                );
            await context.SaveChangesAsync();
            // The ping's delivery waits again, with a fresh age.
            await context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.Id == ping)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.AgeFromUtcTicks, later)
                );
        }
        await fixture.Worker().MaintainAsync(default);
        string[] kept = await fixture.ReadAsync(context =>
            context
                .Set<WebhookMessageRecord>()
                .Select(row => row.Id)
                .OrderBy(id => id)
                .ToArrayAsync()
        );
        Assert.Contains("msg_notfanned", kept);
        Assert.Contains(rows[ping].MessageId, kept);
        Assert.DoesNotContain(rows[pending].MessageId, kept);
        Assert.DoesNotContain(rows[stuck].MessageId, kept);
        Assert.Equal(
            0,
            await fixture.ReadAsync(context =>
                context.Set<WebhookAttemptRecord>().CountAsync()
            )
        );
        Assert.Equal(
            kept.Length - 1,
            await fixture.ReadAsync(context =>
                context.Set<WebhookMessageSubjectRecord>().CountAsync()
            )
        );
    }

    private sealed class CapturedObserver : IWebhookSubscriptionObserver
    {
        public List<WebhookSubscriptionNotice> Failing { get; } = [];

        public List<WebhookSubscriptionNotice> Disabled { get; } = [];

        public bool Throw { get; set; }

        public Task FailingAsync(
            WebhookSubscriptionNotice notice,
            CancellationToken cancellationToken
        )
        {
            Failing.Add(notice);
            return Task.CompletedTask;
        }

        public Task DisabledAsync(
            WebhookSubscriptionNotice notice,
            CancellationToken cancellationToken
        )
        {
            Disabled.Add(notice);
            return Throw
                ? Task.FromException(new InvalidOperationException("observer"))
                : Task.CompletedTask;
        }
    }
}
