using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// DisableOnStatus of RFC 0015: an answer the host calls final disables the
// subscription at once.
public sealed class WebhookFinalAnswerTests
{
    [Theory]
    [InlineData(404, WebhookDisableReason.Rejected, false)]
    [InlineData(302, WebhookDisableReason.Rejected, false)]
    [InlineData(410, WebhookDisableReason.Gone, false)]
    [InlineData(404, WebhookDisableReason.Rejected, true)]
    public async Task TheFirstMatchDisablesTheSubscription(
        int status,
        WebhookDisableReason reason,
        bool retry
    )
    {
        using var watch = new DisableWatch();
        var commit = new FailingCommit();
        await using WebhookStoreFixture fixture = await CreateAsync(
            value => value == status,
            watch,
            interceptors: [commit],
            retry: retry
        );
        fixture.Receiver.Answer = _ => new ReceiverAnswer(status);
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        if (retry)
        {
            // The first commit fails, so the unit runs twice.
            commit.Arm();
        }

        await fixture.Worker().DispatchOnceAsync(default);

        Assert.False(commit.Armed);
        Assert.Single(fixture.Receiver.Requests);
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Failed, row.State);
        Assert.Equal(WebhookDeliveryEndReason.Disabled, row.EndReason);
        Assert.Equal(now, row.CompletedUtcTicks);
        Assert.Equal(status, row.LastStatus);
        Assert.Null(row.LeaseToken);
        WebhookAttemptRecord attempt = await fixture.ReadAsync(context =>
            context.Set<WebhookAttemptRecord>().AsNoTracking().SingleAsync()
        );
        Assert.Equal(status, attempt.Status);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(WebhookSubscriptionState.Disabled, record.State);
        Assert.Equal(reason, record.DisabledReason);
        Assert.Equal(now, record.FailingSinceUtcTicks);
        Assert.Equal(1, record.FailureCount);
        Assert.Null(record.PausedUntilUtcTicks);
        Assert.True(record.NoticeSent);
        Assert.Equal(1, record.Version);
        Assert.Equal(retry ? 2 : 1, watch.Drafts.Count);
        Assert.Equal(
            "webhooks.subscription-auto-disabled",
            watch.Drafts.Last().Reason!.Code
        );
        Assert.Equal(
            new WebhookSubscriptionNotice(
                "tenant",
                subscription,
                "http://hooks.example.com:8080",
                reason,
                new DateTimeOffset(now, TimeSpan.Zero),
                status,
                status == 410
                    ? WebhookAttemptClass.Gone
                    : WebhookAttemptClass.Status
            ),
            Assert.Single(watch.Notices)
        );
        // Already disabled: the maintenance tells no one again.
        await fixture.Worker().MaintainAsync(default);
        Assert.Single(watch.Notices);
    }

    [Theory]
    [InlineData(404, false)]
    [InlineData(404, true)]
    [InlineData(410, false)]
    [InlineData(410, true)]
    public async Task AStatusThatDoesNotMatchOrACallbackThatThrowsIsAnOrdinaryFailure(
        int status,
        bool throws
    )
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            _ =>
                throws
                    ? throw new InvalidOperationException("private detail")
                    : false,
            watch
        );
        fixture.Receiver.Answer = _ => new ReceiverAnswer(status);
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();

        await fixture.PassAsync();

        await AssertRetriedAsync(fixture, subscription);
        Assert.Equal(
            status == 410 ? 1 : 0,
            (await fixture.SubscriptionAsync(subscription)).GoneStreak
        );
        Assert.Empty(watch.Drafts);
        Assert.Empty(watch.Notices);
        string log = string.Join('\n', watch.Lines);
        Assert.Equal(
            throws,
            log.Contains(
                nameof(InvalidOperationException),
                StringComparison.Ordinal
            )
        );
        Assert.DoesNotContain("private", log, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OnlyANon2xxStatusOfAnEventIsAskedAbout()
    {
        var asked = new ConcurrentQueue<int>();
        await using WebhookStoreFixture fixture = await CreateAsync(
            status =>
            {
                asked.Enqueue(status);
                return true;
            },
            configure: options => options.Timeout = TimeSpan.FromSeconds(5)
        );
        Guid subscription = await fixture.SubscribeAsync();
        // A test message that fails.
        fixture.Receiver.Answer = _ => new ReceiverAnswer(404);
        await WebhookGateTests
            .Service(fixture)
            .SendTestAsync("tenant", subscription, default);
        await fixture.PassAsync();
        // A 2xx.
        fixture.Receiver.Answer = _ => new ReceiverAnswer(204);
        await fixture.PublishAsync();
        await fixture.PassAsync();
        // A timeout.
        fixture.Receiver.Answer = _ => new ReceiverAnswer(
            404,
            Delay: TimeSpan.FromMinutes(1)
        );
        await fixture.PublishAsync();
        await fixture.PassAsync();
        // An endpoint that does not resolve.
        fixture.Network.Names.Clear();
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await fixture.PassAsync();

        Assert.Empty(asked);
        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        Assert.Equal(
            WebhookDeliveryEndReason.Attempted,
            rows.Single(row => row.Ping).EndReason
        );
        Assert.Single(rows, row =>
            row.LastClass == WebhookAttemptClass.Unreachable
            && row.Attempts == 2
        );
        Assert.Equal(
            WebhookSubscriptionState.Enabled,
            (await fixture.SubscriptionAsync(subscription)).State
        );
    }

    [Fact]
    public async Task AVersionThatMovedMakesItAnOrdinaryFailure()
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            _ => true,
            watch
        );
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        fixture.Receiver.Answer = _ =>
        {
            // A person acts while the POST runs.
            WebhookGateTests
                .Service(fixture)
                .SetEnabledAsync("tenant", subscription, true, 1, default)
                .GetAwaiter()
                .GetResult();
            return new ReceiverAnswer(404);
        };

        await fixture.PassAsync();

        await AssertRetriedAsync(fixture, subscription);
        Assert.Empty(watch.Notices);
        // The retry reads the new version, so the next match disables.
        fixture.Receiver.Answer = _ => new ReceiverAnswer(404);
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await fixture.PassAsync();
        Assert.Equal(
            WebhookDisableReason.Rejected,
            (await fixture.SubscriptionAsync(subscription)).DisabledReason
        );
        Assert.Single(watch.Notices);
    }

    [Fact]
    public async Task AFinalAnswerWhoseLeaseIsGoneLeavesTheSubscriptionEnabled()
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            _ => true,
            watch
        );
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        fixture.Receiver.Answer = _ =>
        {
            WebhookGateTests.TakeLeaseAsync(fixture).GetAwaiter().GetResult();
            return new ReceiverAnswer(404);
        };

        await fixture.PassAsync();

        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(WebhookSubscriptionState.Enabled, record.State);
        Assert.Equal(0, record.FailureCount);
        Assert.Empty(watch.Drafts);
        Assert.Empty(watch.Notices);
    }

    // The message is older than the failure it caused, so the failing time
    // alone would miss it.
    [Fact]
    public async Task ARecoveryFromTheFailureMinusTheAgeReachesWhatWasRejected()
    {
        await using WebhookStoreFixture fixture = await CreateAsync(_ => true);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(404);
        Guid subscription = await fixture.SubscribeAsync(
            createdAt: WebhookStoreFixture.Start.AddDays(-1)
        );
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        fixture.Clock.Advance(TimeSpan.FromHours(3));
        await fixture.Worker().DispatchOnceAsync(default);
        IWebhookSubscriptions service = WebhookGateTests.Service(fixture);
        WebhookSubscription disabled = (
            await service.GetAsync("tenant", subscription, default)
        )!;
        DateTimeOffset failing = disabled.FailingSince!.Value;
        await service.SetEnabledAsync(
            "tenant",
            subscription,
            true,
            disabled.Version,
            default
        );
        Assert.Equal(
            0,
            (
                await service.RecoverAsync(
                    "tenant",
                    subscription,
                    failing,
                    false,
                    default
                )
            ).Reset
        );

        WebhookRecovery recovery = await service.RecoverAsync(
            "tenant",
            subscription,
            failing - fixture.Runtime.Options.MaximumAge,
            false,
            default
        );

        Assert.Equal(1, recovery.Reset);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(200);
        await fixture.PassAsync();
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );
    }

    [Fact]
    public Task TwoFinalAnswersAtOnceDisableAndTellOnce() => RaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTwoFinalAnswersAtOnceDisableAndTellOnce() =>
        RaceAsync(true);

    [Fact]
    public Task AFinalAnswerRacingAnEnableByAPersonLeavesItEnabled() =>
        RaceEnableAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAFinalAnswerRacingAnEnableByAPersonLeavesItEnabled() =>
        RaceEnableAsync(true);

    private static Task<WebhookStoreFixture> CreateAsync(
        Func<int, bool> matches,
        DisableWatch? watch = null,
        bool server = false,
        Action<WebhookOptions>? configure = null,
        IInterceptor[]? interceptors = null,
        bool retry = false
    ) =>
        WebhookStoreFixture.CreateAsync(
            server,
            configure: options =>
            {
                options.DisableOnStatus = matches;
                configure?.Invoke(options);
            },
            extra: services => watch?.Register(services),
            interceptors: interceptors,
            retry: retry
        );

    private static async Task AssertRetriedAsync(
        WebhookStoreFixture fixture,
        Guid subscription
    )
    {
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Pending, row.State);
        Assert.Null(row.EndReason);
        Assert.Null(row.CompletedUtcTicks);
        Assert.Equal(1, row.Attempts);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(WebhookSubscriptionState.Enabled, record.State);
        Assert.Null(record.DisabledReason);
        Assert.Equal(row.DueUtcTicks, record.PausedUntilUtcTicks);
        Assert.Equal(1, record.FailureCount);
    }

    private static async Task RaceAsync(bool server)
    {
        using var both = new Barrier(2);
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            _ => true,
            watch,
            server
        );
        fixture.Receiver.Answer = _ =>
        {
            both.SignalAndWait(TimeSpan.FromSeconds(10));
            return new ReceiverAnswer(404);
        };
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.PublishAsync();

        await fixture.PassAsync();

        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(WebhookDisableReason.Rejected, record.DisabledReason);
        Assert.Equal(2, record.FailureCount);
        Assert.Single(watch.Drafts);
        Assert.Single(watch.Notices);
        // The other one failed as usual and ends with its subscription.
        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        Assert.Single(rows, row =>
            row.EndReason == WebhookDeliveryEndReason.Disabled
        );
        Assert.Single(rows, row => row.State == WebhookDeliveryState.Pending);
        await fixture.Worker().MaintainAsync(default);
        Assert.All(await fixture.DeliveriesAsync(), row =>
            Assert.Equal(WebhookDeliveryEndReason.Disabled, row.EndReason)
        );
    }

    private static async Task RaceEnableAsync(bool server)
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            _ => true,
            watch,
            server
        );
        for (int round = 0; round < 10; round++)
        {
            string scope = "s" + round;
            Guid subscription = await fixture.SubscribeAsync(scope);
            await fixture.PublishAsync(scope);
            await fixture.Worker().FanOutAsync(default);
            WebhookDeliveryRecord claimed = Assert.Single(
                await fixture.Worker().ClaimAsync(default)
            );
            Task? enable = null;
            fixture.Receiver.Answer = _ =>
            {
                enable = Task.Run(() =>
                    WebhookGateTests
                        .Service(fixture)
                        .SetEnabledAsync(scope, subscription, true, 1, default)
                );
                return new ReceiverAnswer(404);
            };
            int before = watch.Notices.Count;

            await fixture.Worker().ProcessAsync(claimed);
            await enable!;

            // Whoever commits first, the person's enable holds.
            WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
                subscription
            );
            Assert.Equal(WebhookSubscriptionState.Enabled, record.State);
            Assert.Null(record.DisabledReason);
            WebhookDeliveryRecord row = (
                await fixture.DeliveriesAsync()
            ).Single(item => item.Id == claimed.Id);
            bool disabled = row.State == WebhookDeliveryState.Failed;
            Assert.Equal(
                disabled ? WebhookDeliveryEndReason.Disabled : null,
                row.EndReason
            );
            Assert.Equal(disabled ? 1 : 0, watch.Notices.Count - before);
        }
    }
}
