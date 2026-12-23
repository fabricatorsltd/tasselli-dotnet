using System.Collections.Concurrent;
using System.Data.Common;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Auditing;
using Tasselli.Kernel.Webhooks;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// VerifyEndpoints of RFC 0015: an endpoint echoes a challenge before it
// receives events.
public sealed class WebhookVerificationTests
{
    private const WebhookSubscriptionState Enabled =
        WebhookSubscriptionState.Enabled;

    private const WebhookSubscriptionState Disabled =
        WebhookSubscriptionState.Disabled;

    private const WebhookSubscriptionState Unverified =
        WebhookSubscriptionState.Unverified;

    private const string NewUrl = "http://hooks.example.com:8080/new";

    // Past the interval between two pings.
    private static readonly TimeSpan NextPing = TimeSpan.FromSeconds(61);

    [Fact]
    public async Task ANewSubscriptionReceivesNothingUntilItsEndpointEchoesTheChallenge()
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            watch,
            configure: options => options.StoreResponseExcerpt = true
        );
        fixture.Receiver.Answer = Echo;
        IWebhookSubscriptions service = WebhookGateTests.Service(fixture);
        (WebhookSubscription created, WebhookSecretIssued secret) =
            await service.CreateAsync(
                "tenant",
                new WebhookSubscriptionRequest(
                    new Uri(WebhookStoreFixture.DefaultUrl),
                    []
                )
                {
                    AllTypes = true,
                },
                default
            );
        Assert.Equal(Unverified, created.State);
        Assert.Null(created.VerifiedAt);

        // Creation sends no challenge, and an event adds no delivery.
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await fixture.PublishAsync();
        Assert.Equal((1, 0), await fixture.PassAsync());
        Assert.Empty(await fixture.DeliveriesAsync());

        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        Guid delivery = await Verification(fixture)
            .SendChallengeAsync("tenant", created.Id, default);
        WebhookMessageRecord message = await fixture.ReadAsync(context =>
            context
                .Set<WebhookMessageRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.Type == WebhookKeys.ChallengeType)
        );
        Assert.Equal(WebhookMessageState.FannedOut, message.State);
        Assert.StartsWith(
            "tasselli:challenge:",
            message.SourceKey,
            StringComparison.Ordinal
        );
        await fixture.PassAsync();

        ReceivedWebhook request = Assert.Single(fixture.Receiver.Requests);
        string nonce = Nonce(request);
        Assert.Matches("^[A-Za-z0-9_-]{43}$", nonce);
        Assert.Equal(
            "{\"type\":\"tasselli.webhook.challenge\",\"timestamp\":\"2026-12-19T12:00:02.000Z\",\"data\":{\"challenge\":\""
                + nonce
                + "\"}}",
            request.Text
        );
        Assert.True(
            StandardWebhookSigner.TryParseSecret(secret.Secret, out byte[] key)
        );
        Assert.Equal(
            WebhookVerification.Valid,
            StandardWebhookSigner.Verify(
                [key],
                request.Headers["webhook-id"],
                request.Headers["webhook-timestamp"],
                request.Body,
                request.Headers["webhook-signature"],
                fixture.Clock.GetUtcNow(),
                TimeSpan.FromMinutes(5)
            )
        );
        WebhookSubscription verified = (
            await service.GetAsync("tenant", created.Id, default)
        )!;
        Assert.Equal(Enabled, verified.State);
        Assert.Equal(fixture.Clock.GetUtcNow(), verified.VerifiedAt);
        // As every write of the dispatcher, it does not raise the version.
        Assert.Equal(1, verified.Version);
        WebhookDeliveryDetail detail = (
            await service.GetDeliveryAsync("tenant", delivery, default)
        )!;
        Assert.Equal(WebhookDeliveryState.Delivered, detail.Delivery.State);
        Assert.Null(detail.Delivery.EndReason);
        WebhookAttemptInfo attempt = Assert.Single(detail.Attempts);
        Assert.Equal(WebhookAttemptClass.Delivered, attempt.Class);
        Assert.Null(attempt.Excerpt);

        // Later events arrive; the one published before does not by itself.
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await fixture.PublishAsync();
        await fixture.PassAsync();
        Assert.Equal(2, fixture.Receiver.Requests.Count);
        Assert.Contains(
            "\"invoice.paid\"",
            fixture.Receiver.Requests.Last().Text,
            StringComparison.Ordinal
        );
        // A plain recovery reaches what was published since the creation.
        Assert.Equal(
            1,
            (
                await service.RecoverAsync(
                    "tenant",
                    created.Id,
                    created.CreatedAt,
                    false,
                    default
                )
            ).Inserted
        );

        // The nonce is in the sealed payload and nowhere else.
        Assert.Equal(
            [
                "webhooks.subscription-created",
                "webhooks.challenge-sent",
                "webhooks.subscription-verified",
                "webhooks.recovered",
            ],
            watch.Drafts.Select(draft => draft.Reason!.Code)
        );
        AuditFieldChange change = Assert.Single(
            watch.Drafts.ElementAt(2).Changes
        );
        Assert.Equal("url", change.Name);
        Assert.Equal(
            "http://hooks.example.com:8080",
            change.NewValue?.GetString()
        );
        Assert.DoesNotContain(
            nonce,
            string.Join('\n', watch.Lines)
                + JsonSerializer.Serialize(detail)
                + JsonSerializer.Serialize(verified)
                + JsonSerializer.Serialize(
                    watch.Drafts.SelectMany(draft =>
                        draft.Changes.Select(item => item.NewValue)
                    )
                )
                + message.SourceKey
                + System.Text.Encoding.UTF8.GetString(message.Sealed),
            StringComparison.Ordinal
        );
        Assert.Null(
            (
                await fixture.ReadAsync(context =>
                    context
                        .Set<WebhookAttemptRecord>()
                        .AsNoTracking()
                        .SingleAsync(row => row.DeliveryId == delivery)
                )
            ).SealedExcerpt
        );
    }

    [Fact]
    public async Task TwoChallengesNeverShareAValue()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        Guid id = await fixture.SubscribeAsync(state: Unverified);
        for (int round = 0; round < 2; round++)
        {
            await Verification(fixture)
                .SendChallengeAsync("tenant", id, default);
            await fixture.PassAsync();
            fixture.Clock.Advance(NextPing);
        }
        Assert.Equal(
            2,
            fixture.Receiver.Requests.Select(Nonce).Distinct().Count()
        );
    }

    // Every row of the state table, with the option on, and what the option
    // off changes in it.
    [Theory]
    [InlineData(true, "url", Enabled, true, Unverified, "null")]
    [InlineData(true, "url", Enabled, false, Unverified, "null")]
    [InlineData(true, "url", Unverified, false, Unverified, "null")]
    [InlineData(true, "url", Disabled, true, Disabled, "null")]
    [InlineData(true, "url", Disabled, false, Disabled, "null")]
    [InlineData(true, "enable", Enabled, true, Enabled, "kept")]
    [InlineData(true, "enable", Enabled, false, Enabled, "null")]
    [InlineData(true, "enable", Disabled, true, Enabled, "kept")]
    [InlineData(true, "enable", Unverified, true, Enabled, "kept")]
    [InlineData(true, "enable", Disabled, false, Unverified, "null")]
    [InlineData(true, "enable", Unverified, false, Unverified, "null")]
    [InlineData(true, "disable", Enabled, true, Disabled, "kept")]
    [InlineData(true, "disable", Unverified, false, Disabled, "null")]
    [InlineData(true, "disable", Disabled, true, Disabled, "kept")]
    [InlineData(true, "types", Enabled, true, Enabled, "kept")]
    [InlineData(true, "types", Enabled, false, Enabled, "null")]
    [InlineData(true, "types", Unverified, false, Unverified, "null")]
    [InlineData(false, "url", Enabled, true, Enabled, "null")]
    [InlineData(false, "url", Unverified, false, Unverified, "null")]
    [InlineData(false, "url", Disabled, true, Disabled, "null")]
    [InlineData(false, "enable", Unverified, false, Enabled, "null")]
    [InlineData(false, "enable", Disabled, false, Enabled, "null")]
    [InlineData(false, "disable", Unverified, false, Disabled, "null")]
    [InlineData(false, "types", Unverified, false, Unverified, "null")]
    public async Task EachChangeGivesTheStateOfTheTable(
        bool option,
        string change,
        WebhookSubscriptionState before,
        bool verified,
        WebhookSubscriptionState after,
        string proof
    )
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            watch,
            option
        );
        Guid id = await fixture.SubscribeAsync(state: before);
        long stored = fixture.Clock.GetUtcNow().UtcTicks;
        await SetAsync(fixture, id, before, verified ? stored : null);
        fixture.Clock.Advance(TimeSpan.FromMinutes(5));

        WebhookSubscription answer = await ChangeAsync(fixture, id, change);

        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(id);
        Assert.Equal(after, record.State);
        Assert.Equal(proof == "kept" ? stored : null, record.VerifiedUtcTicks);
        Assert.Equal(2, record.Version);
        Assert.Equal(after, answer.State);
        Assert.Equal(record.VerifiedUtcTicks, answer.VerifiedAt?.UtcTicks);
        Assert.Equal(
            change == "disable" ? WebhookDisableReason.Person : null,
            record.DisabledReason
        );
        // The audit names the real states; a URL change of a host without the
        // option records what it always did.
        AuditFieldChange? state = Assert
            .Single(watch.Drafts)
            .Changes.SingleOrDefault(item => item.Name == "state");
        if (change == "types" || change == "url" && !option)
        {
            Assert.Null(state);
            return;
        }
        Assert.Equal(
            (WebhookTelemetry.Name(before), WebhookTelemetry.Name(after)),
            (state!.OldValue?.GetString(), state.NewValue?.GetString())
        );
    }

    // A confirmation and an automatic disable raise no version, so the state a
    // change read before its update can be old when the update runs.
    [Theory]
    [InlineData("enable", Unverified, true, Enabled)]
    [InlineData("url", Enabled, true, Unverified)]
    [InlineData("url", Disabled, false, Disabled)]
    public async Task AChangeComputesTheStateFromTheRowAsItIsNow(
        string change,
        WebhookSubscriptionState meanwhile,
        bool proof,
        WebhookSubscriptionState after
    )
    {
        using var watch = new DisableWatch();
        var actors = new ActorHook();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                configure: options => options.VerifyEndpoints = true,
                extra: services =>
                {
                    watch.Register(services);
                    services.AddSingleton<IAuditActorSource>(actors);
                }
            );
        // What the change reads: Disabled before an enable, the opposite of
        // what it finds otherwise.
        WebhookSubscriptionState read =
            change == "enable" ? Disabled
            : meanwhile == Enabled ? Unverified
            : Enabled;
        Guid id = await fixture.SubscribeAsync(state: read);
        // The author is asked for between the read and the transaction.
        actors.Run = () =>
            SetAsync(
                fixture,
                id,
                meanwhile,
                proof ? fixture.Clock.GetUtcNow().UtcTicks : null
            );

        await ChangeAsync(fixture, id, change);

        Assert.Null(actors.Run);
        Assert.Equal(after, (await fixture.SubscriptionAsync(id)).State);
        AuditFieldChange state = Assert
            .Single(watch.Drafts)
            .Changes.Single(item => item.Name == "state");
        Assert.Equal(
            (WebhookTelemetry.Name(meanwhile), WebhookTelemetry.Name(after)),
            (state.OldValue?.GetString(), state.NewValue?.GetString())
        );
    }

    [Theory]
    [InlineData(Unverified, Enabled)]
    [InlineData(Enabled, Enabled)]
    [InlineData(Disabled, Disabled)]
    public async Task AConfirmationSetsTheProofAndEnablesOnlyAnUnverifiedSubscription(
        WebhookSubscriptionState before,
        WebhookSubscriptionState after
    )
    {
        var commit = new FailingCommit();
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            watch,
            interceptors: [commit],
            retry: true
        );
        fixture.Receiver.Answer = Echo;
        Guid id = await fixture.SubscribeAsync(state: before);
        await Verification(fixture).SendChallengeAsync("tenant", id, default);
        WebhookDeliveryRecord claimed = Assert.Single(
            await fixture.Worker().ClaimAsync(default)
        );
        fixture.Clock.Advance(TimeSpan.FromSeconds(3));
        // The first commit of the marks fails, so the unit runs twice.
        commit.Arm();

        await fixture.Worker().ProcessAsync(claimed);

        Assert.False(commit.Armed);
        Assert.Single(fixture.Receiver.Requests);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(id);
        Assert.Equal(after, record.State);
        Assert.Equal(
            fixture.Clock.GetUtcNow().UtcTicks,
            record.VerifiedUtcTicks
        );
        Assert.Equal(1, record.Version);
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );
        Assert.Equal(
            "webhooks.subscription-verified",
            watch.Drafts.Last().Reason!.Code
        );
    }

    [Fact]
    public async Task AConfirmationLocksTheSubscriptionBeforeTheDelivery()
    {
        var writes = new WriteLog();
        await using WebhookStoreFixture fixture = await CreateAsync(
            interceptors: [writes]
        );
        fixture.Receiver.Answer = Echo;
        Guid id = await fixture.SubscribeAsync(state: Unverified);
        await Verification(fixture).SendChallengeAsync("tenant", id, default);
        WebhookDeliveryRecord claimed = Assert.Single(
            await fixture.Worker().ClaimAsync(default)
        );
        writes.Tables.Clear();

        await fixture.Worker().ProcessAsync(claimed);

        // The renewal, then the two marks.
        Assert.Equal(
            [
                "webhook_deliveries",
                "webhook_subscriptions",
                "webhook_deliveries",
            ],
            writes.Tables
        );
    }

    [Theory]
    [InlineData(200, "")]
    [InlineData(200, "$")]
    [InlineData(200, "\"$\"")]
    [InlineData(200, "null")]
    [InlineData(200, "[\"$\"]")]
    [InlineData(200, "{}")]
    [InlineData(200, "{\"challenge\":\"wrong\"}")]
    [InlineData(200, "{\"challenge\":\"$x\"}")]
    [InlineData(200, "{\"challenge\":\" $\"}")]
    [InlineData(200, "{\"challenge\":null}")]
    [InlineData(200, "{\"challenge\":[\"$\"]}")]
    [InlineData(200, "{\"challenge\":\"\\ud800\"}")]
    [InlineData(200, "{\"Challenge\":\"$\"}")]
    [InlineData(200, "{\"data\":{\"challenge\":\"$\"}}")]
    [InlineData(200, "{\"challenge\":\"wrong\",\"challenge\":\"$\"}")]
    [InlineData(200, "{\"challenge\":\"$\",\"challenge\":\"$\"}")]
    [InlineData(200, "{\"challenge\":\"$\"} trailing")]
    [InlineData(200, "{\"challenge\":\"$\"")]
    [InlineData(200, "challenge=$")]
    [InlineData(200, "reflect")]
    [InlineData(200, "oversized")]
    [InlineData(200, "deep")]
    [InlineData(201, "{\"challenge\":\"$\"}")]
    [InlineData(202, "{\"challenge\":\"$\"}")]
    [InlineData(204, "")]
    public async Task A2xxWithoutTheExactEchoIsUnconfirmed(
        int status,
        string body
    )
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            configure: options => options.StoreResponseExcerpt = true
        );
        fixture.Receiver.Answer = request => new ReceiverAnswer(
            status,
            body switch
            {
                "reflect" => request.Text,
                "oversized" => "{\"pad\":\""
                    + new string('x', 1024)
                    + "\",\"challenge\":\""
                    + Nonce(request)
                    + "\"}",
                "deep" => "{\"pad\":"
                    + new string('[', 100)
                    + new string(']', 100)
                    + ",\"challenge\":\""
                    + Nonce(request)
                    + "\"}",
                _ => body.Replace(
                    "$",
                    Nonce(request),
                    StringComparison.Ordinal
                ),
            }
        );
        Guid id = await fixture.SubscribeAsync(state: Unverified);

        await ChallengeAsync(fixture, id);

        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Failed, row.State);
        Assert.Equal(WebhookDeliveryEndReason.Unconfirmed, row.EndReason);
        Assert.Equal(WebhookAttemptClass.Delivered, row.LastClass);
        Assert.Equal(status, row.LastStatus);
        await AssertUnprovenAsync(fixture, id);
    }

    [Theory]
    [InlineData(302)]
    [InlineData(404)]
    [InlineData(410)]
    [InlineData(500)]
    [InlineData(0)]
    [InlineData(-1)]
    public async Task AnyOtherAnswerIsAttemptedOnceAndTouchesNoCounter(
        int status
    )
    {
        var asked = new ConcurrentQueue<int>();
        await using WebhookStoreFixture fixture = await CreateAsync(
            configure: options =>
            {
                options.StoreResponseExcerpt = true;
                // Real time: a busy machine needs more than a second to
                // answer the cases that are not about the timeout.
                options.Timeout = TimeSpan.FromSeconds(status == 0 ? 5 : 30);
                options.DisableOnStatus = value =>
                {
                    asked.Enqueue(value);
                    return true;
                };
            }
        );
        // A redirect to a place that would confirm is not followed.
        fixture.Receiver.Answer = request =>
            Echo(request) with
            {
                Status = Math.Max(status, 200),
                Location = status == 302 ? NewUrl : null,
                Delay = status == 0 ? TimeSpan.FromMinutes(1) : null,
            };
        if (status == -1)
        {
            fixture.Network.Names.Clear();
        }
        Guid id = await fixture.SubscribeAsync(state: Unverified);

        await ChallengeAsync(fixture, id);
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        await fixture.PassAsync();

        Assert.Equal(status == -1 ? 0 : 1, fixture.Receiver.Requests.Count);
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Failed, row.State);
        Assert.Equal(WebhookDeliveryEndReason.Attempted, row.EndReason);
        Assert.Empty(asked);
        await AssertUnprovenAsync(fixture, id);
    }

    // The change ends the delivery, and the proof is tied to the URL on its
    // own too: either is enough.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AReplyOfTheOldUrlVerifiesNothing(bool throughTheService)
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(watch);
        Guid id = await fixture.SubscribeAsync(state: Unverified);
        fixture.Receiver.Answer = request =>
        {
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            long now = fixture.Clock.GetUtcNow().UtcTicks;
            (
                throughTheService
                    ? (Task)ChangeAsync(fixture, id, "url")
                    : fixture.ReadAsync(context =>
                        context
                            .Set<WebhookSubscriptionRecord>()
                            .ExecuteUpdateAsync(update =>
                                update
                                    .SetProperty(row => row.Url, NewUrl)
                                    .SetProperty(
                                        row => row.UrlChangedUtcTicks,
                                        now
                                    )
                            )
                    )
            )
                .GetAwaiter()
                .GetResult();
            return Echo(request);
        };

        await ChallengeAsync(fixture, id);

        await AssertUnprovenAsync(fixture, id);
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.NotEqual(WebhookDeliveryState.Delivered, row.State);
        Assert.DoesNotContain(watch.Drafts, draft =>
            draft.Reason!.Code == "webhooks.subscription-verified"
        );
        // The enable that follows finds no proof of the new URL.
        await WebhookGateTests
            .Service(fixture)
            .SetEnabledAsync(
                "tenant",
                id,
                true,
                (await fixture.SubscriptionAsync(id)).Version,
                default
            );
        await AssertUnprovenAsync(fixture, id);
        // Nor does another turn of the same message reach the new URL.
        fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        await fixture.PassAsync();
        Assert.Single(fixture.Receiver.Requests);
        Assert.Equal(
            WebhookDeliveryEndReason.UrlChanged,
            Assert.Single(await fixture.DeliveriesAsync()).EndReason
        );
    }

    [Fact]
    public async Task AConfirmationWhoseLeaseIsGoneVerifiesNothing()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        Guid id = await fixture.SubscribeAsync(state: Unverified);
        fixture.Receiver.Answer = request =>
        {
            WebhookGateTests.TakeLeaseAsync(fixture).GetAwaiter().GetResult();
            return Echo(request);
        };

        await ChallengeAsync(fixture, id);

        await AssertUnprovenAsync(fixture, id);
        Assert.Equal(
            WebhookDeliveryState.Leased,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );
    }

    [Fact]
    public async Task AReplyAfterADisableKeepsItDisabledAndTheProofCounts()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        Guid id = await fixture.SubscribeAsync(state: Unverified);
        fixture.Receiver.Answer = request =>
        {
            ChangeAsync(fixture, id, "disable").GetAwaiter().GetResult();
            return Echo(request);
        };

        await ChallengeAsync(fixture, id);

        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(id);
        Assert.Equal(Disabled, record.State);
        Assert.Equal(WebhookDisableReason.Person, record.DisabledReason);
        Assert.NotNull(record.VerifiedUtcTicks);
        WebhookSubscription enabled = await WebhookGateTests
            .Service(fixture)
            .SetEnabledAsync("tenant", id, true, 2, default);
        Assert.Equal(Enabled, enabled.State);
    }

    // Every way an event can reach a subscription.
    [Fact]
    public async Task AnUnverifiedSubscriptionGetsNoEventFromAnyPath()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        IWebhookSubscriptions service = WebhookGateTests.Service(fixture);
        Guid id = await fixture.SubscribeAsync();
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await fixture.PublishAsync();
        await fixture.PassAsync();
        Assert.Single(fixture.Receiver.Requests);
        // A second one waits when the proof is asked for.
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        await SetAsync(fixture, id, Unverified, null);
        // A third is published after.
        await fixture.PublishAsync();

        Assert.Equal((1, 0), await fixture.PassAsync());
        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        Assert.Equal(2, rows.Length);
        WebhookDeliveryRecord sent = rows.Single(row =>
            row.State == WebhookDeliveryState.Delivered
        );
        await RefusedAsync(
            WebhookErrors.NotRedeliverable,
            service.RedeliverAsync("tenant", sent.Id, default)
        );
        foreach (bool across in new[] { false, true })
        {
            await RefusedAsync(
                WebhookErrors.Conflict,
                service.RecoverAsync(
                    "tenant",
                    id,
                    WebhookStoreFixture.Start,
                    across,
                    default
                )
            );
        }
        await RefusedAsync(
            WebhookErrors.NotVerified,
            service.SendTestAsync("tenant", id, default)
        );
        // A row claimed while the subscription was still enabled.
        await SetAsync(fixture, id, Enabled, null);
        WebhookDeliveryRecord claimed = Assert.Single(
            await fixture.Worker().ClaimAsync(default)
        );
        await SetAsync(fixture, id, Unverified, null);
        await fixture.Worker().ProcessAsync(claimed);

        Assert.Single(fixture.Receiver.Requests);
        Assert.Equal(
            WebhookDeliveryEndReason.Disabled,
            (await fixture.DeliveriesAsync())
                .Single(row => row.Id == claimed.Id)
                .EndReason
        );
    }

    [Fact]
    public async Task MaintenanceEndsTheEventsOfAnUnverifiedSubscriptionAndKeepsItsChallenge()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        fixture.Receiver.Answer = Echo;
        Guid id = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        await SetAsync(fixture, id, Unverified, null);
        await Verification(fixture).SendChallengeAsync("tenant", id, default);

        await fixture.Worker().MaintainAsync(default);

        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        Assert.Equal(
            WebhookDeliveryEndReason.Disabled,
            rows.Single(row => !row.Ping).EndReason
        );
        Assert.Equal(
            WebhookDeliveryState.Pending,
            rows.Single(row => row.Ping).State
        );
        await fixture.PassAsync();
        Assert.Equal(Enabled, (await fixture.SubscriptionAsync(id)).State);
        Assert.Single(fixture.Receiver.Requests);
    }

    [Theory]
    [InlineData(Unverified, false, false)]
    [InlineData(Disabled, false, false)]
    [InlineData(Disabled, true, true)]
    [InlineData(Enabled, false, true)]
    [InlineData(Enabled, true, true)]
    public async Task ATestNeedsAProofOrAnEnabledSubscription(
        WebhookSubscriptionState state,
        bool verified,
        bool sent
    )
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        Guid id = await fixture.SubscribeAsync(state: state);
        await SetAsync(
            fixture,
            id,
            state,
            verified ? fixture.Clock.GetUtcNow().UtcTicks : null
        );
        Task<Guid> test = WebhookGateTests
            .Service(fixture)
            .SendTestAsync("tenant", id, default);
        if (sent)
        {
            await test;
        }
        else
        {
            await RefusedAsync(WebhookErrors.NotVerified, test);
        }
        await fixture.PassAsync();
        Assert.Equal(sent ? 1 : 0, fixture.Receiver.Requests.Count);
    }

    [Fact]
    public async Task AChallengeSharesTheLimitOfATestAndIsRefusedOnceVerified()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        fixture.Receiver.Answer = Echo;
        IWebhookSubscriptions service = WebhookGateTests.Service(fixture);
        IWebhookVerification verification = Verification(fixture);
        Guid id = await fixture.SubscribeAsync();
        await service.SendTestAsync("tenant", id, default);
        await RefusedAsync(
            WebhookErrors.TestPending,
            verification.SendChallengeAsync("tenant", id, default)
        );
        await fixture.PassAsync();
        await RefusedAsync(
            WebhookErrors.TestPending,
            verification.SendChallengeAsync("tenant", id, default)
        );
        fixture.Clock.Advance(NextPing);
        await verification.SendChallengeAsync("tenant", id, default);
        await RefusedAsync(
            WebhookErrors.TestPending,
            service.SendTestAsync("tenant", id, default)
        );
        // Unanswered, it holds the limit for as long as it waits.
        fixture.Clock.Advance(NextPing);
        await RefusedAsync(
            WebhookErrors.TestPending,
            verification.SendChallengeAsync("tenant", id, default)
        );
        await fixture.PassAsync();
        fixture.Clock.Advance(NextPing);
        await RefusedAsync(
            WebhookErrors.Conflict,
            verification.SendChallengeAsync("tenant", id, default)
        );
        Assert.Equal(2, fixture.Receiver.Requests.Count);
    }

    [Fact]
    public async Task AChallengeOfAnotherTenantIsNotFoundAndLeavesNothing()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        Guid id = await fixture.SubscribeAsync(state: Unverified);
        foreach (
            (string scope, Guid target) in new[]
            {
                ("other", id),
                ("tenant", Guid.NewGuid()),
                ("tasselli:account", id),
            }
        )
        {
            await RefusedAsync(
                WebhookErrors.NotFound,
                Verification(fixture).SendChallengeAsync(scope, target, default)
            );
        }
        Assert.Empty(await fixture.DeliveriesAsync());
        Assert.Equal(
            0,
            await fixture.ReadAsync(context =>
                context.Set<WebhookMessageRecord>().CountAsync()
            )
        );
    }

    [Theory]
    [InlineData(
        WebhookGateDecision.Send,
        Unverified,
        WebhookDeliveryEndReason.Unconfirmed
    )]
    [InlineData(
        WebhookGateDecision.Skip,
        Unverified,
        WebhookDeliveryEndReason.Refused
    )]
    [InlineData(
        WebhookGateDecision.Disable,
        Unverified,
        WebhookDeliveryEndReason.Refused
    )]
    [InlineData(
        default(WebhookGateDecision),
        Unverified,
        WebhookDeliveryEndReason.Attempted
    )]
    [InlineData(
        WebhookGateDecision.Disable,
        Enabled,
        WebhookDeliveryEndReason.Refused
    )]
    public async Task TheGateIsAskedAboutAChallenge(
        WebhookGateDecision decision,
        WebhookSubscriptionState state,
        WebhookDeliveryEndReason ended
    )
    {
        var gate = new ScriptedGate { Decision = decision };
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                configure: options => options.VerifyEndpoints = true,
                extra: services =>
                    services.AddSingleton<IWebhookDeliveryGate>(gate)
            );
        Guid id = await fixture.SubscribeAsync(state: state);

        await ChallengeAsync(fixture, id);

        Assert.Equal(
            WebhookKeys.ChallengeType,
            Assert.Single(gate.Checks).Type
        );
        Assert.Equal(
            decision == WebhookGateDecision.Send ? 1 : 0,
            fixture.Receiver.Requests.Count
        );
        Assert.Equal(
            ended,
            Assert.Single(await fixture.DeliveriesAsync()).EndReason
        );
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(id);
        Assert.Equal(state == Enabled ? Disabled : Unverified, record.State);
        Assert.Null(record.VerifiedUtcTicks);
    }

    [Fact]
    public async Task AChallengeWaitsOutThePauseOfItsSubscription()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        fixture.Receiver.Answer = Echo;
        Guid id = await fixture.SubscribeAsync(state: Disabled);
        long until = fixture.Clock.GetUtcNow().AddMinutes(5).UtcTicks;
        await fixture.ReadAsync(context =>
            context
                .Set<WebhookSubscriptionRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.PausedUntilUtcTicks,
                        (long?)until
                    )
                )
        );
        await ChallengeAsync(fixture, id);
        Assert.Empty(fixture.Receiver.Requests);
        fixture.Clock.Advance(TimeSpan.FromMinutes(6));
        await fixture.PassAsync();
        Assert.Single(fixture.Receiver.Requests);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(id);
        Assert.Equal(Disabled, record.State);
        Assert.NotNull(record.VerifiedUtcTicks);
        // A confirmation is not a success of the endpoint's deliveries.
        Assert.Equal(until, record.PausedUntilUtcTicks);
    }

    [Fact]
    public async Task AChallengeIsNeverSentAgain()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        fixture.Receiver.Answer = Echo;
        IWebhookSubscriptions service = WebhookGateTests.Service(fixture);
        Guid id = await fixture.SubscribeAsync(state: Unverified);
        await ChallengeAsync(fixture, id);
        Guid delivery = Assert.Single(await fixture.DeliveriesAsync()).Id;

        await RefusedAsync(
            WebhookErrors.NotRedeliverable,
            service.RedeliverAsync("tenant", delivery, default)
        );
        WebhookRecovery recovery = await service.RecoverAsync(
            "tenant",
            id,
            WebhookStoreFixture.Start,
            true,
            default
        );
        Assert.Equal(new WebhookRecovery(0, 0, 0, false), recovery);
    }

    // A host turns the option on, then off again.
    [Fact]
    public async Task ExistingSubscriptionsKeepReceivingWhenTheOptionIsTurnedOn()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        fixture.Receiver.Answer = Echo;
        IWebhookSubscriptions off = WebhookGateTests.Service(fixture);
        using IHost host = fixture.BuildHost(options =>
            options.VerifyEndpoints = true
        );
        IWebhookSubscriptions on =
            host.Services.GetRequiredService<IWebhookSubscriptions>();
        Guid id = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.PassAsync();
        Assert.Single(fixture.Receiver.Requests);

        // Disabled and enabled again, it needs a proof.
        await on.SetEnabledAsync("tenant", id, false, 1, default);
        Assert.Equal(
            Unverified,
            (await on.SetEnabledAsync("tenant", id, true, 2, default)).State
        );
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await fixture.PublishAsync();
        await fixture.PassAsync();
        Assert.Single(fixture.Receiver.Requests);

        // Turned off, the row waits for a person, who needs no proof.
        await fixture.PublishAsync();
        await fixture.PassAsync();
        Assert.Single(fixture.Receiver.Requests);
        WebhookSubscription enabled = await off.SetEnabledAsync(
            "tenant",
            id,
            true,
            3,
            default
        );
        Assert.Equal(Enabled, enabled.State);
        Assert.Null(enabled.VerifiedAt);
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await fixture.PublishAsync();
        await fixture.PassAsync();
        Assert.Equal(2, fixture.Receiver.Requests.Count);
    }

    [Fact]
    public async Task WithoutTheOptionThereIsNoChallengeAndATestAlwaysLeaves()
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            option: false
        );
        foreach (
            WebhookSubscriptionState state in Enum.GetValues<WebhookSubscriptionState>()
        )
        {
            string scope = "s" + state;
            Guid id = await fixture.SubscribeAsync(scope, state: state);
            await RefusedAsync(
                WebhookErrors.Conflict,
                Verification(fixture).SendChallengeAsync(scope, id, default)
            );
            await WebhookGateTests
                .Service(fixture)
                .SendTestAsync(scope, id, default);
        }
        await fixture.PassAsync();
        Assert.Equal(3, fixture.Receiver.Requests.Count);
    }

    // Management without network access: the process that dispatches sends the
    // challenge and confirms it, whatever its own option says.
    [Fact]
    public async Task AChallengeOfAProcessThatDoesNotDispatchIsConfirmedByTheOneThatDoes()
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            option: false
        );
        fixture.Receiver.Answer = Echo;
        Guid id = await fixture.SubscribeAsync(state: Unverified);
        using IHost management = fixture.BuildHost(
            options => options.VerifyEndpoints = true,
            store => store.Dispatch = false
        );

        await management
            .Services.GetRequiredService<IWebhookVerification>()
            .SendChallengeAsync("tenant", id, default);
        Assert.Empty(fixture.Receiver.Requests);
        await fixture.PassAsync();

        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(id);
        Assert.Equal(Enabled, record.State);
        Assert.NotNull(record.VerifiedUtcTicks);
    }

    // The statements of a host without the option, as before it existed.
    [Theory]
    [InlineData("enable", 3, 1)]
    [InlineData("disable", 3, 1)]
    [InlineData("url", 3, 2)]
    [InlineData("types", 3, 1)]
    [InlineData("test", 4, 1)]
    public async Task WithoutTheOptionAChangeSendsNoOtherStatement(
        string change,
        int reads,
        int writes
    )
    {
        var log = new WriteLog();
        await using WebhookStoreFixture fixture = await CreateAsync(
            option: false,
            interceptors: [log]
        );
        Guid id = await fixture.SubscribeAsync();
        log.Clear();

        if (change == "test")
        {
            await WebhookGateTests
                .Service(fixture)
                .SendTestAsync("tenant", id, default);
        }
        else
        {
            await ChangeAsync(fixture, id, change);
        }

        Assert.Equal((reads, writes), (log.Reads, log.Tables.Count));
    }

    [Fact]
    public Task AReplyRacingAUrlChangeNeverVerifiesTheNewUrl() =>
        RaceUrlAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAReplyRacingAUrlChangeNeverVerifiesTheNewUrl() =>
        RaceUrlAsync(true);

    [Fact]
    public Task AReplyRacingADisableNeverEnables() => RaceDisableAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAReplyRacingADisableNeverEnables() =>
        RaceDisableAsync(true);

    [Fact]
    public Task AReplyRacingAnEnableEndsEnabled() => RaceEnableAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAReplyRacingAnEnableEndsEnabled() =>
        RaceEnableAsync(true);

    [Fact]
    public Task ChallengesAtOnceQueueOne() => RaceChallengesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerChallengesAtOnceQueueOne() => RaceChallengesAsync(true);

    internal static ReceiverAnswer Echo(ReceivedWebhook request) =>
        new(
            200,
            request.Text.Contains(
                WebhookKeys.ChallengeType,
                StringComparison.Ordinal
            )
                ? "{\"challenge\":\"" + Nonce(request) + "\"}"
                : ""
        );

    private static string Nonce(ReceivedWebhook request)
    {
        using var document = JsonDocument.Parse(request.Body);
        return document
            .RootElement.GetProperty("data")
            .GetProperty("challenge")
            .GetString()!;
    }

    private static IWebhookVerification Verification(
        WebhookStoreFixture fixture
    ) => fixture.Services.GetRequiredService<IWebhookVerification>();

    private static Task<WebhookStoreFixture> CreateAsync(
        DisableWatch? watch = null,
        bool option = true,
        bool server = false,
        Action<WebhookOptions>? configure = null,
        IInterceptor[]? interceptors = null,
        bool retry = false
    ) =>
        WebhookStoreFixture.CreateAsync(
            server,
            configure: options =>
            {
                options.VerifyEndpoints = option;
                configure?.Invoke(options);
            },
            extra: services => watch?.Register(services),
            interceptors: interceptors,
            retry: retry
        );

    private static async Task ChallengeAsync(
        WebhookStoreFixture fixture,
        Guid id
    )
    {
        await Verification(fixture).SendChallengeAsync("tenant", id, default);
        await fixture.PassAsync();
    }

    private static Task<WebhookSubscription> ChangeAsync(
        WebhookStoreFixture fixture,
        Guid id,
        string change,
        string scope = "tenant"
    )
    {
        IWebhookSubscriptions service = WebhookGateTests.Service(fixture);
        return change is "enable" or "disable"
            ? service.SetEnabledAsync(scope, id, change == "enable", 1, default)
            : service.UpdateAsync(
                scope,
                id,
                new WebhookSubscriptionRequest(
                    new Uri(
                        change == "url"
                            ? NewUrl
                            : WebhookStoreFixture.DefaultUrl
                    ),
                    [WebhookStoreFixture.Type]
                ),
                1,
                default
            );
    }

    private static Task<int> SetAsync(
        WebhookStoreFixture fixture,
        Guid id,
        WebhookSubscriptionState state,
        long? verified
    ) =>
        fixture.ReadAsync(context =>
            context
                .Set<WebhookSubscriptionRecord>()
                .Where(row => row.Id == id)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.State, state)
                        .SetProperty(row => row.VerifiedUtcTicks, verified)
                )
        );

    private static async Task RefusedAsync(string code, Task call) =>
        Assert.Equal(
            code,
            (await Assert.ThrowsAsync<WebhookException>(() => call)).Code
        );

    private static async Task AssertUnprovenAsync(
        WebhookStoreFixture fixture,
        Guid id
    )
    {
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(id);
        Assert.Equal(Unverified, record.State);
        Assert.Null(record.VerifiedUtcTicks);
        Assert.Null(record.FailingSinceUtcTicks);
        Assert.Null(record.PausedUntilUtcTicks);
        Assert.Equal(0, record.FailureCount);
        Assert.Equal(0, record.GoneStreak);
        Assert.All(
            await fixture.ReadAsync(context =>
                context
                    .Set<WebhookAttemptRecord>()
                    .AsNoTracking()
                    .ToArrayAsync()
            ),
            attempt => Assert.Null(attempt.SealedExcerpt)
        );
    }

    // Sends a challenge whose reply runs against one change of a person, and
    // returns the subscription and the delivery both leave.
    private static async Task<(
        WebhookSubscriptionRecord Subscription,
        WebhookDeliveryRecord Delivery
    )> RaceAsync(WebhookStoreFixture fixture, string scope, string change)
    {
        Guid id = await fixture.SubscribeAsync(scope, state: Unverified);
        await Verification(fixture).SendChallengeAsync(scope, id, default);
        WebhookDeliveryRecord claimed = Assert.Single(
            await fixture.Worker().ClaimAsync(default)
        );
        Task? person = null;
        fixture.Receiver.Answer = request =>
        {
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(1));
            person = Task.Run(() => ChangeAsync(fixture, id, change, scope));
            return Echo(request);
        };

        await fixture.Worker().ProcessAsync(claimed);
        await person!;

        return (
            await fixture.SubscriptionAsync(id),
            (await fixture.DeliveriesAsync()).Single(row =>
                row.Id == claimed.Id
            )
        );
    }

    private static async Task RaceUrlAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            server: server
        );
        for (int round = 0; round < 10; round++)
        {
            (
                WebhookSubscriptionRecord subscription,
                WebhookDeliveryRecord delivery
            ) = await RaceAsync(fixture, "s" + round, "url");

            Assert.Equal(NewUrl, subscription.Url);
            Assert.Equal(Unverified, subscription.State);
            Assert.Null(subscription.VerifiedUtcTicks);
            Assert.Equal(
                delivery.State == WebhookDeliveryState.Delivered
                    ? null
                    : WebhookDeliveryEndReason.UrlChanged,
                delivery.EndReason
            );
        }
    }

    // Whoever commits first, the disable holds and the proof is kept.
    private static async Task RaceDisableAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            server: server
        );
        for (int round = 0; round < 10; round++)
        {
            (
                WebhookSubscriptionRecord subscription,
                WebhookDeliveryRecord delivery
            ) = await RaceAsync(fixture, "s" + round, "disable");

            Assert.Equal(Disabled, subscription.State);
            Assert.NotNull(subscription.VerifiedUtcTicks);
            Assert.Equal(WebhookDeliveryState.Delivered, delivery.State);
        }
    }

    private static async Task RaceEnableAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            server: server
        );
        for (int round = 0; round < 10; round++)
        {
            (WebhookSubscriptionRecord subscription, _) = await RaceAsync(
                fixture,
                "s" + round,
                "enable"
            );

            Assert.Equal(Enabled, subscription.State);
            Assert.NotNull(subscription.VerifiedUtcTicks);
        }
    }

    private static async Task RaceChallengesAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            server: server
        );
        Guid id = await fixture.SubscribeAsync(state: Unverified);

        string?[] codes = await Task.WhenAll(
            Enumerable
                .Range(0, 6)
                .Select(_ =>
                    Task.Run(async () =>
                    {
                        try
                        {
                            await Verification(fixture)
                                .SendChallengeAsync("tenant", id, default);
                            return null;
                        }
                        catch (WebhookException error)
                        {
                            return error.Code;
                        }
                    })
                )
        );

        Assert.Single(codes, code => code is null);
        Assert.Equal(5, codes.Count(code => code == WebhookErrors.TestPending));
        Assert.Single(await fixture.DeliveriesAsync());
    }

    // Runs once, when a change asks for its author.
    private sealed class ActorHook : IAuditActorSource
    {
        public Func<Task>? Run { get; set; }

        public async ValueTask<AuditActor?> GetCurrentAsync(
            CancellationToken cancellationToken
        )
        {
            if (Run is { } run)
            {
                Run = null;
                await run();
            }
            return null;
        }
    }

    // The table each update of a context names, in order, and the reads.
    private sealed class WriteLog : DbCommandInterceptor
    {
        public List<string> Tables { get; } = [];

        public int Reads { get; private set; }

        public void Clear()
        {
            Tables.Clear();
            Reads = 0;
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
            Reads++;
            return ValueTask.FromResult(result);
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
            Tables.Add(command.CommandText.Split('"')[1]);
            return ValueTask.FromResult(result);
        }
    }
}
