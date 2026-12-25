using System.Net;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Secrets;
using Tasselli.Kernel.Webhooks;
using Tasselli.Security.DataProtection;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookDeliveryTests
{
    [Fact]
    public Task ADeliveredPostCompletesAndClearsTheFailureState() =>
        DeliveredAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerADeliveredPostCompletesAndClearsTheFailureState() =>
        DeliveredAsync(true);

    [Theory]
    [InlineData(400)]
    [InlineData(401)]
    [InlineData(404)]
    [InlineData(429)]
    [InlineData(500)]
    [InlineData(302)]
    public async Task EveryNon2xxIsRetriedWithABackoffAndPausesTheSubscription(
        int status
    )
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        fixture.Receiver.Answer = _ => new ReceiverAnswer(
            status,
            Location: "https://other.example.com/"
        );
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.PassAsync();
        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        Assert.Equal(WebhookDeliveryState.Pending, delivery.State);
        Assert.Equal(1, delivery.Attempts);
        Assert.Equal(WebhookAttemptClass.Status, delivery.LastClass);
        Assert.Equal(status, delivery.LastStatus);
        Assert.InRange(
            delivery.DueUtcTicks - now,
            TimeSpan.FromSeconds(5).Ticks,
            TimeSpan.FromSeconds(10).Ticks
        );
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(delivery.DueUtcTicks, record.PausedUntilUtcTicks);
        Assert.Equal(now, record.FailingSinceUtcTicks);
        Assert.Equal(1, record.FailureCount);
        Assert.Single(fixture.Receiver.Requests);
    }

    [Fact]
    public async Task ARetryAfterAnswerLengthensTheDelayUpToItsCap()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        await fixture.SubscribeAsync();
        long start = fixture.Clock.GetUtcNow().UtcTicks;
        foreach (
            (string header, int least, int most) in new[]
            {
                ("120", 120, 120),
                ("0", 5, 10),
                ("999999", 3600, 3600),
            }
        )
        {
            fixture.Receiver.Answer = _ => new ReceiverAnswer(
                503,
                RetryAfter: header
            );
            await fixture.PublishAsync();
            await fixture.PassAsync();
            WebhookDeliveryRecord delivery = (
                await fixture.DeliveriesAsync()
            ).Last();
            Assert.InRange(
                delivery.DueUtcTicks - start,
                TimeSpan.FromSeconds(least).Ticks,
                TimeSpan.FromSeconds(most).Ticks
            );
            // Reset the clock-bound state for the next publication.
            await using WebhookStoreFixture.WebhookContext context =
                fixture.Open();
            await context.Set<WebhookDeliveryRecord>().ExecuteDeleteAsync();
            await context
                .Set<WebhookSubscriptionRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.PausedUntilUtcTicks,
                        (long?)null
                    )
                );
        }
    }

    // The attempts of two hours at the growing pace, whatever the receiver
    // asks for: a due time ten seconds away each time would make them 720.
    [Fact]
    public async Task ARetryAfterOfZeroKeepsTheGrowingPace()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        fixture.Receiver.Answer = _ => new ReceiverAnswer(503, RetryAfter: "0");
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();

        await FollowPausesAsync(fixture, subscription, TimeSpan.FromHours(2));

        Assert.InRange(fixture.Receiver.Requests.Count, 9, 12);
    }

    // Each pause lets two of the rows that wait go, often on their first
    // attempt, and is still longer than the one before.
    [Theory]
    [InlineData(6, 20, 32)]
    [InlineData(24, 40, 68)]
    public async Task ADeadEndpointWithManyWaitingDeliveriesIsTriedAtTheGrowingPace(
        int hours,
        int least,
        int most
    )
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        Guid subscription = await fixture.SubscribeAsync();
        for (int index = 0; index < 60; index++)
        {
            await fixture.PublishAsync();
        }
        await fixture.Worker().FanOutAsync(default);

        await FollowPausesAsync(
            fixture,
            subscription,
            TimeSpan.FromHours(hours)
        );

        Assert.InRange(fixture.Receiver.Requests.Count, least, most);
    }

    [Fact]
    public async Task AfterAnOutageTheFirstSuccessLetsTheBacklogFlow()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        Guid subscription = await fixture.SubscribeAsync();
        for (int index = 0; index < 20; index++)
        {
            await fixture.PublishAsync();
        }
        await fixture.Worker().FanOutAsync(default);
        await FollowPausesAsync(fixture, subscription, TimeSpan.FromHours(1));
        fixture.Receiver.Answer = _ => new ReceiverAnswer(200);
        // No pause is longer than MaximumBackoff.
        fixture.Clock.Advance(TimeSpan.FromHours(2));

        // The clock stands still: nothing else has to be waited for.
        while (await fixture.Worker().DispatchOnceAsync(default) > 0) { }

        Assert.All(await fixture.DeliveriesAsync(), row =>
            Assert.Equal(WebhookDeliveryState.Delivered, row.State)
        );
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(0, record.FailureCount);
        Assert.Null(record.FailingSinceUtcTicks);
        Assert.Null(record.PausedUntilUtcTicks);
    }

    // A failure costs the same however many deliveries wait behind it.
    [Fact]
    public Task AFailureLeavesTheRowsOfTheWaitingDeliveriesAlone() =>
        UntouchedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAFailureLeavesTheRowsOfTheWaitingDeliveriesAlone() =>
        UntouchedAsync(true);

    [Fact]
    public Task AfterAPauseATestGoesFirstAndTheOtherSubscriptionsKeepTheirTurn() =>
        AfterPauseAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAfterAPauseATestGoesFirstAndTheOtherSubscriptionsKeepTheirTurn() =>
        AfterPauseAsync(true);

    [Fact]
    public async Task ASlowReceiverIsATimeoutWithADuration()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(configure: options =>
                options.Timeout = TimeSpan.FromSeconds(1)
            );
        fixture.Receiver.Answer = _ => new ReceiverAnswer(
            200,
            Delay: TimeSpan.FromSeconds(5)
        );
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.PassAsync();
        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Pending, delivery.State);
        Assert.Equal(WebhookAttemptClass.Timeout, delivery.LastClass);
        WebhookAttemptRecord attempt = await fixture.ReadAsync(context =>
            context.Set<WebhookAttemptRecord>().AsNoTracking().SingleAsync()
        );
        Assert.NotNull(attempt.DurationMilliseconds);
    }

    [Fact]
    public Task ASlowEndpointOfOneScopeDoesNotHoldAnotherScopesDelivery() =>
        SlowScopeAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerASlowEndpointOfOneScopeDoesNotHoldAnotherScopesDelivery() =>
        SlowScopeAsync(true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheNodeNeverSendsMoreThanDatabaseParallelismTimesParallelism(
        bool catalog
    ) => NodeBoundAsync(false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTheNodeNeverSendsMoreThanDatabaseParallelismTimesParallelism() =>
        NodeBoundAsync(true, false);

    [Fact]
    public Task AnEndedSendPassesItsDatabaseAgainOnlyWithHalfTheSlotsFree() =>
        EndedHintsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAnEndedSendPassesItsDatabaseAgainOnlyWithHalfTheSlotsFree() =>
        EndedHintsAsync(true);

    // Whatever ends the attempt, no decoded key outlives it.
    [Theory]
    [InlineData("sent")]
    [InlineData("challenge")]
    [InlineData("skipped")]
    [InlineData("gate-down")]
    [InlineData("lease-lost")]
    [InlineData("unreachable")]
    public async Task TheDecodedSigningKeysAreClearedAfterTheAttempt(
        string outcome
    )
    {
        var gate = new ScriptedGate();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                configure: options =>
                    options.VerifyEndpoints = outcome == "challenge",
                extra: services =>
                    services.AddSingleton<IWebhookDeliveryGate>(gate)
            );
        Guid subscription = await fixture.SubscribeAsync();
        if (outcome == "challenge")
        {
            await fixture
                .Services.GetRequiredService<IWebhookVerification>()
                .SendChallengeAsync("tenant", subscription, default);
        }
        else
        {
            await fixture.PublishAsync();
            await fixture.Worker().FanOutAsync(default);
        }
        if (outcome == "unreachable")
        {
            fixture.Network.Names["hooks.example.com"] =
            [
                IPAddress.Parse("10.0.0.5"),
            ];
        }
        WebhookDeliveryRecord claimed = Assert.Single(
            await fixture.Worker().ClaimAsync(default)
        );
        List<byte[]> keys = [];
        bool decoded = false;
        gate.Ask = (_, _) =>
        {
            decoded = keys.Count == 1 && keys[0].Any(value => value != 0);
            if (outcome == "lease-lost")
            {
                fixture.Clock.Advance(TimeSpan.FromHours(1));
            }
            return outcome switch
            {
                "skipped" => new(WebhookGateDecision.Skip),
                "gate-down" => throw new InvalidOperationException("down"),
                _ => new(WebhookGateDecision.Send),
            };
        };

        await fixture.Worker().ProcessAsync(claimed, keys);

        Assert.True(decoded);
        Assert.All(Assert.Single(keys), value => Assert.Equal(0, value));
        Assert.Equal(
            outcome is "sent" or "challenge" ? 1 : 0,
            fixture.Receiver.Requests.Count
        );
    }

    // Past 4,096 fresh keys nothing is dropped, and the limit of each key and
    // its end after an hour stay exact.
    [Fact]
    public void ManySignalKeysKeepTheirLimitAndAreAllRaised()
    {
        const int Many = 5_000;
        var written = new CapturedSignals();
        var clock = new TestClock(WebhookStoreFixture.Start);
        using ServiceProvider provider = new ServiceCollection()
            .AddSingleton<ISecuritySignalWriter>(written)
            .BuildServiceProvider();
        var signals = new WebhookSignals(new WebhookPorts(provider), clock);
        for (int round = 1; round <= 3; round++)
        {
            Raise();
            Raise();
            Assert.Equal(round * Many, written.Written.Count);
            clock.Advance(TimeSpan.FromHours(1) - TimeSpan.FromSeconds(1));
            Raise();
            Assert.Equal(round * Many, written.Written.Count);
            clock.Advance(TimeSpan.FromSeconds(1));
        }

        void Raise()
        {
            for (int index = 0; index < Many; index++)
            {
                signals.UrlRefusedFor("scope" + index, null);
            }
        }
    }

    [Theory]
    [InlineData("10.0.0.5")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("1.2.3.4")]
    public async Task ARefusedAddressIsUnreachableWithNoDurationAndOneSignal(
        string address
    )
    {
        var signals = new CapturedSignals();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                configure: options =>
                    options.DeniedNetworks = [IPNetwork.Parse("1.2.3.0/24")],
                extra: services =>
                    services.AddSingleton<ISecuritySignalWriter>(signals)
            );
        fixture.Network.Names["hooks.example.com"] = [IPAddress.Parse(address)];
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.PassAsync();
        await fixture.PublishAsync();
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await fixture.PassAsync();
        WebhookAttemptRecord[] attempts = await fixture.ReadAsync(context =>
            context.Set<WebhookAttemptRecord>().AsNoTracking().ToArrayAsync()
        );
        // The first delivery is tried again with the second.
        Assert.Equal(3, attempts.Length);
        Assert.All(attempts, attempt =>
        {
            Assert.Equal(WebhookAttemptClass.Unreachable, attempt.Class);
            Assert.Null(attempt.DurationMilliseconds);
            Assert.Null(attempt.Status);
        });
        Assert.Empty(fixture.Receiver.Requests);
        SecuritySignal signal = Assert.Single(signals.Written);
        Assert.Equal("tasselli.webhook.address-refused", signal.Rule);
        Assert.Equal(SecuritySeverity.Medium, signal.Severity);
        Assert.DoesNotContain("token", signal.Detail, StringComparison.Ordinal);
        // The operator can find the subscription the signal is about.
        Assert.Contains(
            subscription.ToString("D"),
            signal.Detail,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ADeliveryPastItsAgeEndsExpiredWithoutASend()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(configure: options =>
                options.MaximumAge = TimeSpan.FromHours(1)
            );
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        fixture.Clock.Advance(TimeSpan.FromHours(2));
        await fixture.Worker().DispatchOnceAsync(default);
        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Failed, delivery.State);
        Assert.Equal(WebhookDeliveryEndReason.Expired, delivery.EndReason);
        Assert.Empty(fixture.Receiver.Requests);
    }

    [Fact]
    public async Task ARetryThatWouldComeAfterTheAgeEndsExpired()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(configure: options =>
                options.MaximumAge = TimeSpan.FromHours(1)
            );
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        fixture.Clock.Advance(TimeSpan.FromHours(1) - TimeSpan.FromSeconds(2));
        await fixture.Worker().DispatchOnceAsync(default);
        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Failed, delivery.State);
        Assert.Equal(WebhookDeliveryEndReason.Expired, delivery.EndReason);
        Assert.Equal(WebhookAttemptClass.Status, delivery.LastClass);
        Assert.Equal(
            1,
            await fixture.ReadAsync(context =>
                context.Set<WebhookAttemptRecord>().CountAsync()
            )
        );
    }

    [Fact]
    public async Task ThreeGoneAnswersOverAnHourDisableTheSubscription()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        fixture.Receiver.Answer = _ => new ReceiverAnswer(410);
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        for (int attempt = 0; attempt < 3; attempt++)
        {
            await fixture.PassAsync();
            if (attempt < 2)
            {
                fixture.Clock.Advance(TimeSpan.FromMinutes(40));
            }
        }
        WebhookSubscriptionRecord before = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(3, before.GoneStreak);
        Assert.Equal(WebhookSubscriptionState.Enabled, before.State);
        await fixture.Worker().MaintainAsync(default);
        WebhookSubscriptionRecord after = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(WebhookSubscriptionState.Disabled, after.State);
        Assert.Equal(WebhookDisableReason.Gone, after.DisabledReason);
        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryEndReason.Disabled, delivery.EndReason);
    }

    [Fact]
    public async Task ThreeGoneAnswersWithinAnHourDoNot()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        fixture.Receiver.Answer = _ => new ReceiverAnswer(410);
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        for (int attempt = 0; attempt < 3; attempt++)
        {
            await fixture.PassAsync();
            fixture.Clock.Advance(TimeSpan.FromMinutes(20));
        }
        await fixture.Worker().MaintainAsync(default);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(3, record.GoneStreak);
        Assert.Equal(WebhookSubscriptionState.Enabled, record.State);
    }

    [Fact]
    public async Task ASuccessOrAnotherStatusResetsTheGoneStreak()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        int[] statuses = [410, 410, 500, 410];
        int[] expected = [1, 2, 0, 1];
        for (int index = 0; index < statuses.Length; index++)
        {
            int status = statuses[index];
            fixture.Receiver.Answer = _ => new ReceiverAnswer(status);
            await fixture.PassAsync();
            Assert.Equal(
                expected[index],
                (await fixture.SubscriptionAsync(subscription)).GoneStreak
            );
            fixture.Clock.Advance(TimeSpan.FromMinutes(30));
        }
        fixture.Receiver.Answer = _ => new ReceiverAnswer(200);
        await fixture.PassAsync();
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(0, record.GoneStreak);
        Assert.Null(record.GoneSinceUtcTicks);
    }

    [Fact]
    public async Task AFailingSubscriptionIsPausedAndOthersAreStillClaimed()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        fixture.Receiver.Answer = request => new ReceiverAnswer(
            request.Path.StartsWith("/dead", StringComparison.Ordinal)
                ? 500
                : 200
        );
        Guid dead = await fixture.SubscribeAsync(
            "tenant",
            "http://hooks.example.com:8080/dead"
        );
        for (int index = 0; index < 5; index++)
        {
            await fixture.PublishAsync();
        }
        (int fanned, int claimed) = await fixture.PassAsync();
        Assert.Equal(5, fanned);
        // PerSubscriptionInFlight is 2: two attempts, then the pause.
        Assert.Equal(2, claimed);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            dead
        );
        Assert.NotNull(record.PausedUntilUtcTicks);
        WebhookDeliveryRecord[] pending =
        [
            .. (await fixture.DeliveriesAsync()).Where(row =>
                row.Attempts == 0
            ),
        ];
        Assert.Equal(3, pending.Length);
        // The pause alone holds them back.
        Assert.Empty(await fixture.Worker().ClaimAsync(default));
        // Another subscription of the scope is not held back by the pause.
        Guid healthy = await fixture.SubscribeAsync(
            "tenant",
            "http://hooks.example.com:8080/ok"
        );
        await fixture.PublishAsync();
        (_, int again) = await fixture.PassAsync();
        Assert.Equal(1, again);
        Assert.Contains(await fixture.DeliveriesAsync(), row =>
            row.SubscriptionId == healthy
            && row.State == WebhookDeliveryState.Delivered
        );
        Assert.Equal(
            2,
            (await fixture.DeliveriesAsync()).Count(row =>
                row.SubscriptionId == dead && row.Attempts == 1
            )
        );
    }

    [Fact]
    public Task CapsAndRoundRobinKeepOneScopeFromFillingTheBatch() =>
        CapsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerCapsAndRoundRobinKeepOneScopeFromFillingTheBatch() =>
        CapsAsync(true);

    [Fact]
    public Task ARoundRobinBatchTakesRowsFromEveryScope() =>
        RoundRobinAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerARoundRobinBatchTakesRowsFromEveryScope() =>
        RoundRobinAsync(true);

    [Fact]
    public Task TwoDispatchersNeverSendADeliveryTwiceWithinALease() =>
        TwoDispatchersAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTwoDispatchersNeverSendADeliveryTwiceWithinALease() =>
        TwoDispatchersAsync(true);

    [Fact]
    public Task ARowWhoseLeaseRanOutBeforeItsTurnIsNotCounted() =>
        StaleLeaseAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerARowWhoseLeaseRanOutBeforeItsTurnIsNotCounted() =>
        StaleLeaseAsync(true);

    [Fact]
    public async Task ASecretThatDoesNotOpenIsSkippedAndTheOthersSign()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        var broken = Guid.NewGuid();
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            // Sealed for another secret id, so it fails to open here.
            context
                .Set<WebhookSecretRecord>()
                .Add(
                    new()
                    {
                        Id = broken,
                        SubscriptionId = subscription,
                        Scope = "tenant",
                        Protected = fixture.Runtime.Secrets.Protect(
                            WebhookProtection.Secret(
                                "webhooks",
                                0,
                                subscription,
                                Guid.NewGuid()
                            ),
                            StandardWebhookSigner.GenerateSecret()
                        ),
                        CreatedUtcTicks = now + 1,
                    }
                );
            await context.SaveChangesAsync();
        }
        await fixture.PublishAsync();
        await fixture.PassAsync();
        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Delivered, delivery.State);
        Assert.True(
            fixture.Receiver.Requests.TryDequeue(out ReceivedWebhook? seen)
        );
        Assert.Single(seen.Headers["webhook-signature"].Split(' '));
        Assert.Equal(
            WebhookVerification.Valid,
            StandardWebhookSigner.Verify(
                [
                    Convert.FromBase64String(
                        fixture.Secrets[subscription]["whsec_".Length..]
                    ),
                ],
                seen.Headers["webhook-id"],
                seen.Headers["webhook-timestamp"],
                seen.Body,
                seen.Headers["webhook-signature"],
                fixture.Clock.GetUtcNow(),
                TimeSpan.FromMinutes(5)
            )
        );
    }

    [Fact]
    public async Task ARowThatThrowsDoesNotStopTheBatch()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        Guid broken = await fixture.SubscribeAsync(url: "::not a url");
        Guid good = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        (int fanned, int claimed) = await fixture.PassAsync();
        Assert.Equal(1, fanned);
        Assert.Equal(2, claimed);
        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            rows.Single(row => row.SubscriptionId == good).State
        );
        // The row that threw keeps its lease and is taken again after it.
        Assert.Equal(
            WebhookDeliveryState.Leased,
            rows.Single(row => row.SubscriptionId == broken).State
        );
        Assert.Single(fixture.Receiver.Requests);
    }

    [Fact]
    public async Task EveryLiveSecretSignsAndAnExpiredOneDoesNot()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        var second = Guid.NewGuid();
        string text = StandardWebhookSigner.GenerateSecret();
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            context
                .Set<WebhookSecretRecord>()
                .Add(
                    new()
                    {
                        Id = second,
                        SubscriptionId = subscription,
                        Scope = "tenant",
                        Protected = fixture.Runtime.Secrets.Protect(
                            WebhookProtection.Secret(
                                "webhooks",
                                0,
                                subscription,
                                second
                            ),
                            text
                        ),
                        CreatedUtcTicks = now + 1,
                        ExpiresUtcTicks = now + TimeSpan.FromHours(1).Ticks,
                    }
                );
            await context.SaveChangesAsync();
        }
        await fixture.PublishAsync();
        await fixture.PassAsync();
        Assert.True(
            fixture.Receiver.Requests.TryDequeue(out ReceivedWebhook? first)
        );
        Assert.Equal(2, first.Headers["webhook-signature"].Split(' ').Length);
        await fixture.PublishAsync();
        fixture.Clock.Advance(TimeSpan.FromHours(2));
        await fixture.PassAsync();
        Assert.True(
            fixture.Receiver.Requests.TryDequeue(out ReceivedWebhook? later)
        );
        Assert.Single(later.Headers["webhook-signature"].Split(' '));
    }

    [Fact]
    public async Task AMessageOlderThanTheUrlChangeEndsWithoutASendUnlessAccepted()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        long changed = fixture.Clock.GetUtcNow().UtcTicks;
        WebhookDeliveryRecord[] deliveries = await fixture.DeliveriesAsync();
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookSubscriptionRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.UrlChangedUtcTicks, changed)
                );
            Guid accepted = deliveries[0].Id;
            await context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.Id == accepted)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.UrlAcceptedUtcTicks,
                        (long?)changed
                    )
                );
        }
        await fixture.Worker().DispatchOnceAsync(default);
        WebhookDeliveryRecord[] after = await fixture.DeliveriesAsync();
        Assert.Single(fixture.Receiver.Requests);
        Assert.Equal(
            1,
            after.Count(row =>
                row.EndReason == WebhookDeliveryEndReason.UrlChanged
            )
        );
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            after.Single(row => row.Id == deliveries[0].Id).State
        );
        Assert.Equal(
            WebhookDeliveryEndReason.UrlChanged,
            after.Single(row => row.Id == deliveries[1].Id).EndReason
        );
        _ = subscription;
    }

    [Fact]
    public async Task AnUnreadablePayloadEndsUnreadable()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookMessageRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Sealed, [1, 2, 3])
                );
        }
        await fixture.PassAsync();
        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryEndReason.Unreadable, delivery.EndReason);
        Assert.Empty(fixture.Receiver.Requests);
    }

    [Fact]
    public Task APayloadOpensOnlyInTheScopeItWasPublishedIn() =>
        OwnScopeAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAPayloadOpensOnlyInTheScopeItWasPublishedIn() =>
        OwnScopeAsync(true);

    [Fact]
    public Task AMessageWithTheEarlierSealIsDelivered() =>
        EarlierSealAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAMessageWithTheEarlierSealIsDelivered() =>
        EarlierSealAsync(true);

    // Data Protection reports a key store it cannot reach with the type of a
    // value that does not open; the delivery waits for its lease instead.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnUnreachableKeyStoreDoesNotEndTheDelivery(bool payload)
    {
        var store = new WebhookKeyStore();
        // Never fails, so one path is tested at a time.
        var other = new DataProtectionSecretProtector(
            new EphemeralDataProtectionProvider()
        );
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(extra: Protect);
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);

        store.Down = true;
        await DispatchAsync();
        WebhookDeliveryRecord waiting = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Leased, waiting.State);
        Assert.Equal(0, waiting.Attempts);
        Assert.Empty(fixture.Receiver.Requests);

        store.Down = false;
        fixture.Clock.Advance(TimeSpan.FromMinutes(30));
        await DispatchAsync();
        Assert.Single(fixture.Receiver.Requests);
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );

        // A node with no key in memory.
        async Task DispatchAsync()
        {
            using IHost node = fixture.BuildHost(extra: Protect);
            var worker = new WebhookWorker(
                node.Services.GetRequiredService<WebhookRuntime>(),
                fixture.Router,
                new(0)
            );
            Assert.Equal(1, await worker.DispatchOnceAsync(default));
        }

        void Protect(IServiceCollection services)
        {
            DataProtectionSecretProtector cold = store.Protector();
            services.AddSingleton<IBinarySecretProtector>(
                payload ? cold : other
            );
            services.AddSingleton<ISecretProtector>(payload ? other : cold);
        }
    }

    private static async Task OwnScopeAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        await fixture.SubscribeAsync(scope: "tenant-b");
        await fixture.PublishAsync();
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookMessageRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Scope, "tenant-b")
                );
        }

        await fixture.PassAsync();

        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Failed, delivery.State);
        Assert.Equal(WebhookDeliveryEndReason.Unreadable, delivery.EndReason);
        Assert.Empty(fixture.Receiver.Requests);
    }

    private static async Task EarlierSealAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        await fixture.SubscribeAsync();
        WebhookPublishResult published = await fixture.PublishAsync();
        byte[] earlier = fixture.Runtime.Payloads.Protect(
            new("webhooks", ["message", "0", published.MessageId]),
            "{\"type\":\"invoice.paid\"}"u8,
            1_000
        );
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookMessageRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Sealed, earlier)
                );
        }

        await fixture.PassAsync();

        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Delivered, delivery.State);
        Assert.Single(fixture.Receiver.Requests);
    }

    private static async Task DeliveredAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        Guid subscription = await fixture.SubscribeAsync();
        // A failure first, so the success has something to clear.
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookSubscriptionRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.FailingSinceUtcTicks, (long?)1)
                        .SetProperty(row => row.FailureCount, 3)
                        .SetProperty(row => row.PausedUntilUtcTicks, (long?)1)
                );
        }
        WebhookPublishResult published = await fixture.PublishAsync();
        (int fanned, int claimed) = await fixture.PassAsync();
        Assert.Equal((1, 1), (fanned, claimed));
        WebhookDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Delivered, delivery.State);
        Assert.Equal(1, delivery.Attempts);
        Assert.Equal(WebhookAttemptClass.Delivered, delivery.LastClass);
        Assert.Equal(200, delivery.LastStatus);
        Assert.NotNull(delivery.CompletedUtcTicks);
        Assert.Null(delivery.LeaseToken);
        WebhookAttemptRecord attempt = await fixture.ReadAsync(context =>
            context.Set<WebhookAttemptRecord>().AsNoTracking().SingleAsync()
        );
        Assert.Equal(1, attempt.Number);
        Assert.NotNull(attempt.DurationMilliseconds);
        Assert.Null(attempt.SealedExcerpt);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Null(record.FailingSinceUtcTicks);
        Assert.Null(record.PausedUntilUtcTicks);
        Assert.Equal(0, record.FailureCount);
        Assert.True(
            fixture.Receiver.Requests.TryDequeue(out ReceivedWebhook? seen)
        );
        Assert.Equal(published.MessageId, seen.Headers["webhook-id"]);
        Assert.StartsWith(
            "{\"type\":\"invoice.paid\"",
            seen.Text,
            StringComparison.Ordinal
        );
        Assert.True(
            StandardWebhookSigner.TryParseSecret(
                fixture.Secrets[subscription],
                out byte[] key
            )
        );
        Assert.Equal(
            WebhookVerification.Valid,
            StandardWebhookSigner.Verify(
                [key],
                seen.Headers["webhook-id"],
                seen.Headers["webhook-timestamp"],
                seen.Body,
                seen.Headers["webhook-signature"],
                fixture.Clock.GetUtcNow(),
                TimeSpan.FromMinutes(5)
            )
        );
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

    // Passes at the end of each pause until the time given has gone by.
    private static async Task FollowPausesAsync(
        WebhookStoreFixture fixture,
        Guid subscription,
        TimeSpan span
    )
    {
        long end = (fixture.Clock.GetUtcNow() + span).UtcTicks;
        while (true)
        {
            await fixture.PassAsync();
            long now = fixture.Clock.GetUtcNow().UtcTicks;
            long until = (await fixture.SubscriptionAsync(subscription))
                .PausedUntilUtcTicks!
                .Value;
            Assert.True(until > now);
            if (until > end)
            {
                return;
            }
            fixture.Clock.Advance(TimeSpan.FromTicks(until - now));
        }
    }

    private static async Task UntouchedAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        WebhookDeliveryRecord claimed = Assert.Single(
            await fixture.Worker().ClaimAsync(default)
        );
        long due = fixture.Clock.GetUtcNow().AddMinutes(-1).UtcTicks;
        await InsertAsync(fixture, "tenant", subscription, 5, due);

        await fixture.Worker().ProcessAsync(claimed);

        long[] waiting =
        [
            .. (await fixture.DeliveriesAsync())
                .Where(row => row.Id != claimed.Id)
                .Select(row => row.DueUtcTicks)
                .Order(),
        ];
        Assert.Equal([due, due + 1, due + 2, due + 3, due + 4], waiting);
        Assert.Empty(await fixture.Worker().ClaimAsync(default));
        fixture.Clock.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(2, (await fixture.Worker().ClaimAsync(default)).Length);
    }

    // The deliveries that a pause held back count as due from its end, so
    // they do not go before a delivery of another subscription of the scope
    // that was due during the pause. Those not tried yet go before the others.
    private static async Task AfterPauseAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        Guid dead = await fixture.SubscribeAsync();
        for (int index = 0; index < 6; index++)
        {
            await fixture.PublishAsync();
        }
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal((6, 2), await fixture.PassAsync());
        Guid healthy = await fixture.SubscribeAsync();
        await InsertAsync(
            fixture,
            "tenant",
            healthy,
            1,
            fixture.Clock.GetUtcNow().UtcTicks - 1
        );
        await fixture
            .Services.GetRequiredService<IWebhookSubscriptions>()
            .SendTestAsync("tenant", dead, default);
        fixture.Clock.Advance(TimeSpan.FromSeconds(10));

        Assert.Equal(
            healthy,
            Assert
                .Single(await fixture.Worker().ClaimAsync(default, 1))
                .SubscriptionId
        );
        WebhookDeliveryRecord next = Assert.Single(
            await fixture.Worker().ClaimAsync(default, 1)
        );
        Assert.Equal(dead, next.SubscriptionId);
        Assert.True(next.Ping);
        next = Assert.Single(await fixture.Worker().ClaimAsync(default, 1));
        Assert.Equal(dead, next.SubscriptionId);
        Assert.Equal(0, next.Attempts);
    }

    private static async Task CapsAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        long due = fixture.Clock.GetUtcNow().AddMinutes(-1).UtcTicks;
        foreach (string url in new[] { "/a", "/b", "/c" })
        {
            Guid subscription = await fixture.SubscribeAsync(
                "big",
                "http://hooks.example.com:8080" + url
            );
            await InsertAsync(fixture, "big", subscription, 340, due);
        }
        foreach (string url in new[] { "/d", "/e" })
        {
            Guid subscription = await fixture.SubscribeAsync(
                "small",
                "http://hooks.example.com:8080" + url
            );
            await InsertAsync(
                fixture,
                "small",
                subscription,
                3,
                due + 1_000_000
            );
        }
        WebhookDeliveryRecord[] claimed = await fixture
            .Worker()
            .ClaimAsync(default);
        // PerScopeInFlight 4 and PerSubscriptionInFlight 2: four rows of each
        // scope, two of each subscription.
        Assert.Equal(4, claimed.Count(row => row.Scope == "big"));
        Assert.Equal(4, claimed.Count(row => row.Scope == "small"));
        Assert.All(claimed.GroupBy(row => row.SubscriptionId), group =>
            Assert.True(group.Count() <= 2)
        );
        // The leased rows stay counted: a second claim finds no room.
        Assert.Empty(await fixture.Worker().ClaimAsync(default));
        WebhookDeliveryRecord[] all = await fixture.DeliveriesAsync();
        Assert.Equal(
            4,
            all.Count(row =>
                row.Scope == "big" && row.State == WebhookDeliveryState.Leased
            )
        );
    }

    // The dispatcher as the host runs it: while one scope's sends hang,
    // another scope's new delivery still goes out. The slow answers are held
    // until the end of the checks, so a pass that waited for its sends would
    // never send the other scope's delivery in time.
    private static async Task SlowScopeAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                server,
                configure: options =>
                    options.Timeout = TimeSpan.FromSeconds(30),
                store: options =>
                {
                    options.PollInterval = TimeSpan.FromMilliseconds(10);
                    options.IdleInterval = TimeSpan.FromMilliseconds(50);
                }
            );
        var slow = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        fixture.Receiver.Answer = request =>
            request.Path.StartsWith("/slow", StringComparison.Ordinal)
                ? new ReceiverAnswer(200, Hold: slow.Task)
                : new ReceiverAnswer(200);
        await fixture.SubscribeAsync(
            "slow",
            "http://hooks.example.com:8080/slow/1"
        );
        await fixture.SubscribeAsync(
            "slow",
            "http://hooks.example.com:8080/slow/2"
        );
        // The same host: tenants share its connection pool.
        await fixture.SubscribeAsync(
            "fast",
            "http://hooks.example.com:8080/fast"
        );
        await fixture.PublishAsync("slow");
        await fixture.PublishAsync("slow");
        WebhookDispatcher dispatcher =
            fixture.Services.GetRequiredService<WebhookDispatcher>();
        await dispatcher.StartAsync(default);
        try
        {
            // Every slot the slow scope may hold is busy.
            Assert.True(
                await WaitAsync(() => fixture.Receiver.Requests.Count == 4)
            );
            await fixture.PublishAsync("fast");
            // The hint the store's save interceptor gives a host.
            dispatcher.Passes.Hint(0);
            Assert.True(
                await WaitAsync(() =>
                    fixture.Receiver.Requests.Any(request =>
                        request.Path == "/fast"
                    )
                )
            );
            // The slow sends still hang: the other scope did not wait.
            Assert.Equal(
                4,
                (await fixture.DeliveriesAsync()).Count(row =>
                    row.Scope == "slow"
                    && row.State == WebhookDeliveryState.Leased
                )
            );
        }
        finally
        {
            slow.TrySetResult();
            await dispatcher.StopAsync(default);
        }
        // Shutdown waited for the sends that started.
        Assert.All(await fixture.DeliveriesAsync(), row =>
            Assert.Equal(WebhookDeliveryState.Delivered, row.State)
        );
    }

    // Two databases passed one at a time, two slots each: the node holds two
    // sends at most, though each database alone would allow two of its own,
    // and the database it refused sends once those end.
    private static async Task NodeBoundAsync(bool server, bool catalog)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                server,
                databases: 2,
                configure: options =>
                {
                    options.Timeout = TimeSpan.FromSeconds(30);
                    options.Parallelism = 2;
                    options.PerScopeInFlight = 1;
                    options.PerSubscriptionInFlight = 1;
                },
                store: options =>
                {
                    options.DatabaseParallelism = 1;
                    options.PollInterval = TimeSpan.FromMilliseconds(10);
                    options.IdleInterval = TimeSpan.FromMilliseconds(50);
                },
                catalog: catalog
            );
        var held = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        fixture.Receiver.Answer = _ => new ReceiverAnswer(200, Hold: held.Task);
        foreach (string scope in new[] { "a1", "a2", "b/1", "b/2" })
        {
            await fixture.SubscribeAsync(
                scope,
                database: (short)(scope.StartsWith('b') ? 1 : 0)
            );
            await fixture.PublishAsync(scope);
        }
        WebhookDispatcher dispatcher =
            fixture.Services.GetRequiredService<WebhookDispatcher>();
        await dispatcher.StartAsync(default);
        try
        {
            Assert.True(
                await WaitAsync(() => fixture.Receiver.Requests.Count == 2)
            );
            // The refused database waits for a node slot: no third send.
            await Task.Delay(TimeSpan.FromMilliseconds(500));
            Assert.Equal(2, fixture.Receiver.Requests.Count);
            // The test clock never moves, so no idle interval ends: only a
            // node slot that frees passes the refused database again.
            held.SetResult();
            Assert.True(
                await WaitAsync(() => fixture.Receiver.Requests.Count == 4)
            );
        }
        finally
        {
            held.TrySetResult();
            await dispatcher.StopAsync(default);
        }
        Assert.All(
            [
                .. await fixture.DeliveriesAsync(0),
                .. await fixture.DeliveriesAsync(1),
            ],
            row => Assert.Equal(WebhookDeliveryState.Delivered, row.State)
        );
    }

    // Eight sends end one by one: only those that leave at least four of the
    // eight slots free pass the database again.
    private static async Task EndedHintsAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        foreach (string scope in new[] { "one", "two" })
        {
            foreach (string url in new[] { "/a", "/b" })
            {
                await fixture.SubscribeAsync(
                    scope,
                    "http://hooks.example.com:8080/" + scope + url
                );
            }
            await fixture.PublishAsync(scope);
            await fixture.PublishAsync(scope);
        }
        WebhookWorker worker = fixture.Worker();
        await worker.FanOutAsync(default);
        var held = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        fixture.Receiver.Answer = _ => new ReceiverAnswer(200, Hold: held.Task);
        int hints = 0;
        Assert.Equal(
            8,
            await worker.StartAsync(
                () => Interlocked.Increment(ref hints),
                default
            )
        );
        Assert.True(
            await WaitAsync(() => fixture.Receiver.Requests.Count == 8)
        );
        held.SetResult();
        await worker.DrainAsync();
        // Four, five, six, seven and eight slots free.
        Assert.Equal(5, hints);
        Assert.All(await fixture.DeliveriesAsync(), row =>
            Assert.Equal(WebhookDeliveryState.Delivered, row.State)
        );
    }

    // The limit only ends a wait for something that never comes: on a busy
    // machine a pass can take seconds.
    private static async Task<bool> WaitAsync(Func<bool> done)
    {
        DateTime end = DateTime.UtcNow + TimeSpan.FromSeconds(30);
        while (!done())
        {
            if (DateTime.UtcNow > end)
            {
                return false;
            }
            await Task.Delay(20);
        }
        return true;
    }

    private static async Task RoundRobinAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server, store: options =>
                options.BatchSize = 6
            );
        long early = fixture.Clock.GetUtcNow().AddHours(-2).UtcTicks;
        long late = fixture.Clock.GetUtcNow().AddMinutes(-1).UtcTicks;
        foreach (string url in new[] { "/a", "/b" })
        {
            Guid subscription = await fixture.SubscribeAsync(
                "busy",
                "http://hooks.example.com:8080" + url
            );
            await InsertAsync(fixture, "busy", subscription, 500, early);
        }
        Guid other = await fixture.SubscribeAsync(
            "quiet",
            "http://hooks.example.com:8080/q"
        );
        await InsertAsync(fixture, "quiet", other, 5, late);
        Guid another = await fixture.SubscribeAsync(
            "quiet",
            "http://hooks.example.com:8080/r"
        );
        await InsertAsync(fixture, "quiet", another, 5, late);
        WebhookDeliveryRecord[] claimed = await fixture
            .Worker()
            .ClaimAsync(default);
        // The busy scope's earlier rows do not hide the quiet scope: one row
        // per scope per turn, so the batch of six holds three of each.
        Assert.Equal(6, claimed.Length);
        Assert.Equal(3, claimed.Count(row => row.Scope == "busy"));
        Assert.Equal(3, claimed.Count(row => row.Scope == "quiet"));
    }

    private static async Task StaleLeaseAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        WebhookDeliveryRecord stale = Assert.Single(
            await fixture.Worker().ClaimAsync(default)
        );
        Assert.Equal(0, stale.Attempts);
        // The lease, the timeout and a margin, runs out while the row waits.
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await fixture.Worker().ProcessAsync(stale);
        Assert.Empty(fixture.Receiver.Requests);
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Leased, row.State);
        Assert.Equal(0, row.Attempts);
        // Claimed again, it is sent as its first attempt.
        (_, int claimed) = await fixture.PassAsync();
        Assert.Equal(1, claimed);
        row = Assert.Single(await fixture.DeliveriesAsync());
        Assert.Equal(WebhookDeliveryState.Delivered, row.State);
        Assert.Equal(1, row.Attempts);
        int[] numbers = await fixture.ReadAsync(context =>
            context
                .Set<WebhookAttemptRecord>()
                .Select(attempt => attempt.Number)
                .ToArrayAsync()
        );
        Assert.Equal([1], numbers);
    }

    private static async Task TwoDispatchersAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        await fixture.SubscribeAsync();
        for (int index = 0; index < 24; index++)
        {
            await fixture.PublishAsync();
        }
        WebhookWorker second = new(fixture.Runtime, fixture.Router, new(0));
        await fixture.Worker().FanOutAsync(default);
        static async Task Drain(WebhookWorker worker)
        {
            for (int round = 0; round < 40; round++)
            {
                await worker.DispatchOnceAsync(default);
            }
        }
        await Task.WhenAll(
            Task.Run(() => Drain(fixture.Worker())),
            Task.Run(() => Drain(second))
        );
        string[] ids =
        [
            .. fixture.Receiver.Requests.Select(request =>
                request.Headers["webhook-id"]
            ),
        ];
        Assert.Equal(24, ids.Length);
        Assert.Equal(24, ids.Distinct().Count());
        Assert.All(await fixture.DeliveriesAsync(), row =>
            Assert.Equal(WebhookDeliveryState.Delivered, row.State)
        );
    }

    private sealed class CapturedSignals : ISecuritySignalWriter
    {
        public List<SecuritySignal> Written { get; } = [];

        public bool TryWrite(SecuritySignal signal)
        {
            lock (Written)
            {
                Written.Add(signal);
            }
            return true;
        }
    }
}
