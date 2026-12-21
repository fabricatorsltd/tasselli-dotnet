using System.Collections.Concurrent;
using System.Data.Common;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;
using Xunit.Abstractions;

namespace Tasselli.Integrations.Tests;

// CollapsePending() of RFC 0015: a 2xx to a first attempt ends the deliveries
// of the type that waited when it left. Every test that collapses is in this
// class, so its counts of "collapsed", a process-wide metric, see no other test.
public sealed class WebhookCollapseTests(ITestOutputHelper output)
{
    private const string Signal = WebhookStoreFixture.Type;
    private const string Tenant = "tenant";

    // Past the lease of a claim with the default timeout.
    private static readonly TimeSpan PastLease = TimeSpan.FromSeconds(46);

    [Theory]
    [InlineData("none")]
    [InlineData("before")]
    [InlineData("after")]
    public async Task AFirstAttemptThatGetsA2xxEndsWhatWaited(string failure)
    {
        using var counted = new CompletedCount();
        var commits = new CommitScript();
        await using WebhookStoreFixture fixture = await CreateAsync(
            interceptors: [commits],
            retry: failure != "none"
        );
        Guid subscription = await fixture.SubscribeAsync();
        WebhookDeliveryRecord first = await ClaimNewAsync(fixture);
        Guid[] waiting = await SeedAsync(fixture, subscription, 3);
        Guid failedBefore = waiting[2];
        await ChangeAsync(fixture, failedBefore, update =>
            update
                .SetProperty(row => row.Attempts, 2)
                .SetProperty(
                    row => row.LastClass,
                    (WebhookAttemptClass?)WebhookAttemptClass.Status
                )
                .SetProperty(row => row.LastStatus, (int?)503)
        );
        if (failure != "none")
        {
            // The first commit is the delivery's own, the second the page's.
            commits.Fail(2, failure == "after");
        }
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));

        await fixture.Worker().ProcessAsync(first);

        Assert.False(commits.Armed);
        Assert.Single(fixture.Receiver.Requests);
        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        WebhookDeliveryRecord sent = rows.Single(row => row.Id == first.Id);
        Assert.Equal(WebhookDeliveryState.Delivered, sent.State);
        Assert.Null(sent.EndReason);
        foreach (Guid id in waiting)
        {
            WebhookDeliveryRecord row = rows.Single(item => item.Id == id);
            Assert.Equal(WebhookDeliveryState.Delivered, row.State);
            Assert.Equal(WebhookDeliveryEndReason.Collapsed, row.EndReason);
            Assert.Equal(
                fixture.Clock.GetUtcNow().UtcTicks,
                row.CompletedUtcTicks
            );
            Assert.Equal(id == failedBefore ? 2 : 0, row.Attempts);
            Assert.Equal(id == failedBefore ? 503 : null, row.LastStatus);
        }
        // Only the delivery that was sent has an attempt.
        Assert.Equal(
            first.Id,
            (
                await fixture.ReadAsync(context =>
                    context.Set<WebhookAttemptRecord>().SingleAsync()
                )
            ).DeliveryId
        );
        // A page whose commit was not acknowledged runs again and finds
        // nothing: it is missed by the metric, never counted twice.
        Assert.Equal(failure == "after" ? 0 : 3, counted["collapsed"]);
    }

    [Theory]
    [InlineData(500)]
    [InlineData(410)]
    [InlineData(302)]
    public async Task AnyOtherAnswerEndsNothing(int status)
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        fixture.Receiver.Answer = _ => new ReceiverAnswer(status);
        Guid subscription = await fixture.SubscribeAsync();
        WebhookDeliveryRecord first = await ClaimNewAsync(fixture);
        Guid[] waiting = await SeedAsync(fixture, subscription, 3);

        await fixture.Worker().ProcessAsync(first);

        await AssertWaitingAsync(fixture, waiting);
    }

    // The receiver processed the message and its answer was lost; it then
    // answers 200 to the same webhook-id without looking at anything new.
    [Theory]
    [InlineData("retry")]
    [InlineData("lease")]
    [InlineData("redelivery")]
    [InlineData("recovery")]
    public async Task ARepeatedIdThatGetsA2xxEndsNothing(string path)
    {
        var processed = new ConcurrentDictionary<string, bool>();
        await using WebhookStoreFixture fixture = await CreateAsync();
        fixture.Receiver.Answer = request => new ReceiverAnswer(
            processed.TryAdd(request.Headers["webhook-id"], true) ? 500 : 200
        );
        Guid subscription = await fixture.SubscribeAsync();
        WebhookDeliveryRecord first = await ClaimNewAsync(fixture);
        await fixture.Worker().ProcessAsync(first);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        switch (path)
        {
            case "lease":
                // The node stopped between the POST and its mark.
                await ChangeAsync(fixture, first.Id, update =>
                    update
                        .SetProperty(
                            row => row.State,
                            WebhookDeliveryState.Leased
                        )
                        .SetProperty(
                            row => row.LeaseToken,
                            (Guid?)Guid.NewGuid()
                        )
                        .SetProperty(row => row.LeaseExpiresUtcTicks, now)
                        .SetProperty(row => row.DueUtcTicks, now)
                );
                break;
            case "redelivery":
            case "recovery":
                await ChangeAsync(fixture, first.Id, update =>
                    update.SetProperty(
                        row => row.State,
                        WebhookDeliveryState.Failed
                    )
                );
                if (path == "redelivery")
                {
                    await Service(fixture)
                        .RedeliverAsync(Tenant, first.Id, default);
                }
                else
                {
                    WebhookRecovery done = await Service(fixture)
                        .RecoverAsync(
                            Tenant,
                            subscription,
                            WebhookStoreFixture.Start,
                            false,
                            default
                        );
                    Assert.Equal(1, done.Reset);
                }
                break;
        }
        // Past the pause and the retry, so the repeated id is due first.
        fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        Guid[] waiting = await SeedAsync(fixture, subscription, 2);
        WebhookDeliveryRecord again = Assert.Single(
            await fixture.Worker().ClaimAsync(default, 1)
        );
        Assert.Equal(first.Id, again.Id);

        await fixture.Worker().ProcessAsync(again);

        Assert.Equal(
            WebhookDeliveryState.Delivered,
            (await RowAsync(fixture, first.Id)).State
        );
        await AssertWaitingAsync(fixture, waiting);
    }

    [Theory]
    [InlineData("gate")]
    [InlineData("post")]
    public async Task ADeliveryAddedDuringTheGateOrThePostIsNotEnded(
        string during
    )
    {
        var gate = new ScriptedGate();
        await using WebhookStoreFixture fixture = await CreateAsync(
            extra: services => services.AddSingleton<IWebhookDeliveryGate>(gate)
        );
        Guid subscription = await fixture.SubscribeAsync();
        WebhookDeliveryRecord first = await ClaimNewAsync(fixture);
        Guid[] before = await SeedAsync(fixture, subscription, 1);
        Guid[] added = [];
        async Task Add() => added = await SeedAsync(fixture, subscription, 1);
        if (during == "gate")
        {
            gate.Ask = async (_, _) =>
            {
                await Add();
                return WebhookGateDecision.Send;
            };
        }
        else
        {
            fixture.Receiver.Answer = _ => new ReceiverAnswer(200, Hold: Add());
        }

        await fixture.Worker().ProcessAsync(first);

        await AssertCollapsedAsync(fixture, before);
        Assert.Single(added);
        await AssertWaitingAsync(fixture, added);
    }

    [Fact]
    public async Task ARefusedAttemptEndsNothing()
    {
        var gate = new ScriptedGate { Decision = WebhookGateDecision.Skip };
        await using WebhookStoreFixture fixture = await CreateAsync(
            extra: services => services.AddSingleton<IWebhookDeliveryGate>(gate)
        );
        Guid subscription = await fixture.SubscribeAsync();
        WebhookDeliveryRecord first = await ClaimNewAsync(fixture);
        Guid[] waiting = await SeedAsync(fixture, subscription, 2);

        await fixture.Worker().ProcessAsync(first);

        Assert.Equal(
            WebhookDeliveryEndReason.Refused,
            (await RowAsync(fixture, first.Id)).EndReason
        );
        await AssertWaitingAsync(fixture, waiting);
    }

    // Real time for the read that does not answer: the budget runs on the
    // timers of the clock, which the test clock does not fake.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AReadThatFailsOrDoesNotAnswerStillSends(bool hangs)
    {
        using var watch = new DisableWatch();
        var read = new WaitingRead { Hangs = hangs };
        await using WebhookStoreFixture fixture = await CreateAsync(
            extra: watch.Register,
            interceptors: [read]
        );
        Guid subscription = await fixture.SubscribeAsync();
        WebhookDeliveryRecord first = await ClaimNewAsync(fixture);
        Guid[] waiting = await SeedAsync(fixture, subscription, 2);

        await fixture
            .Worker()
            .ProcessAsync(first)
            .WaitAsync(TimeSpan.FromSeconds(20));

        Assert.Equal(1, read.Seen);
        Assert.Single(fixture.Receiver.Requests);
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            (await RowAsync(fixture, first.Id)).State
        );
        await AssertWaitingAsync(fixture, waiting);
        Assert.Contains(watch.Lines, line =>
            line.Contains("can collapse failed", StringComparison.Ordinal)
        );
        Assert.DoesNotContain(watch.Lines, line =>
            line.Contains("Simulated", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task ARowClaimedMeanwhileIsSent()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        WebhookDeliveryRecord first = await ClaimNewAsync(fixture);
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        WebhookDeliveryRecord? other = null;
        Guid[] waiting = [];
        async Task ClaimOther() =>
            other = Assert.Single(await Second(fixture).ClaimAsync(default, 1));
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        waiting = await SeedAsync(fixture, subscription, 1);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(
            200,
            Hold: ClaimOther()
        );

        await fixture.Worker().ProcessAsync(first);

        Assert.Equal(
            WebhookDeliveryState.Leased,
            (await RowAsync(fixture, other!.Id)).State
        );
        await AssertCollapsedAsync(fixture, waiting);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(200);
        await Second(fixture).ProcessAsync(other);
        Assert.Equal(2, fixture.Receiver.Requests.Count);
        WebhookDeliveryRecord sent = await RowAsync(fixture, other.Id);
        Assert.Equal(WebhookDeliveryState.Delivered, sent.State);
        Assert.Null(sent.EndReason);
    }

    [Fact]
    public async Task AtMostAThousandEndEarliestDueFirst()
    {
        using var counted = new CompletedCount();
        await using WebhookStoreFixture fixture = await CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        WebhookDeliveryRecord first = await ClaimNewAsync(fixture);
        Guid[] waiting = await SeedAsync(fixture, subscription, 1003);

        await fixture.Worker().ProcessAsync(first);

        await AssertCollapsedAsync(fixture, waiting[..1000]);
        await AssertWaitingAsync(fixture, waiting[1000..]);
        Assert.Equal(1000, counted["collapsed"]);
    }

    // The rows wait again when the page starts, as a recovery across the URL
    // change leaves them, so only the check of the URL spares them.
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task AUrlChangeStopsAtTheNextPage(int page)
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        WebhookDeliveryRecord first = await ClaimNewAsync(fixture);
        Guid[] waiting = await SeedAsync(fixture, subscription, 502);
        int started = 0;
        fixture.Worker().CollapsePageStarting = async () =>
        {
            if (++started != page)
            {
                return;
            }
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            await MoveAsync(fixture, subscription);
            WebhookRecovery done = await Service(fixture)
                .RecoverAsync(
                    Tenant,
                    subscription,
                    WebhookStoreFixture.Start,
                    true,
                    default
                );
            Assert.Equal(page == 1 ? 502 : 2, done.Reset);
        };

        await fixture.Worker().ProcessAsync(first);

        Assert.Equal(page, started);
        int ended = page == 1 ? 0 : 500;
        await AssertCollapsedAsync(fixture, waiting[..ended]);
        await AssertWaitingAsync(fixture, waiting[ended..]);
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            (await RowAsync(fixture, first.Id)).State
        );
    }

    [Fact]
    public async Task AStoreErrorInAPageLeavesTheRestWaitingAndTheDeliveryDelivered()
    {
        using var counted = new CompletedCount();
        using var watch = new DisableWatch();
        var commits = new CommitScript
        {
            Failure = () => new TransientDbException(),
        };
        await using WebhookStoreFixture fixture = await CreateAsync(
            extra: watch.Register,
            interceptors: [commits]
        );
        Guid subscription = await fixture.SubscribeAsync();
        WebhookDeliveryRecord first = await ClaimNewAsync(fixture);
        Guid[] waiting = await SeedAsync(fixture, subscription, 1000);
        int started = 0;
        fixture.Worker().CollapsePageStarting = () =>
        {
            started++;
            return Task.CompletedTask;
        };
        // The delivery's own commit, the first page's and the second's.
        commits.Fail(3, after: false);

        await fixture.Worker().ProcessAsync(first);

        Assert.False(commits.Armed);
        Assert.Equal(2, started);
        WebhookDeliveryRecord sent = await RowAsync(fixture, first.Id);
        Assert.Equal(WebhookDeliveryState.Delivered, sent.State);
        Assert.Equal(1, sent.Attempts);
        await AssertCollapsedAsync(fixture, waiting[..500]);
        await AssertWaitingAsync(fixture, waiting[500..]);
        Assert.Equal(500, counted["collapsed"]);
        string line = Assert.Single(watch.Lines, text =>
            text.Contains("Collapsing", StringComparison.Ordinal)
        );
        Assert.Contains(
            nameof(TransientDbException),
            line,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("Simulated", line, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ACrashAfterTheMarksLeavesTheRowsForTheNextFirstAttempt()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        await fixture.SubscribeAsync();
        await PublishAsync(fixture, 4);
        WebhookDeliveryRecord first = Assert.Single(
            await fixture.Worker().ClaimAsync(default, 1)
        );
        fixture.Worker().CollapsePageStarting = () =>
            throw new InvalidOperationException("The node stops here.");
        await fixture.Worker().ProcessAsync(first);
        Assert.Equal(
            3,
            (await fixture.DeliveriesAsync()).Count(row =>
                row.State == WebhookDeliveryState.Pending
            )
        );

        fixture.Worker().CollapsePageStarting = null;
        await fixture
            .Worker()
            .ProcessAsync(
                Assert.Single(await fixture.Worker().ClaimAsync(default, 1))
            );

        Assert.Equal(2, fixture.Receiver.Requests.Count);
        Assert.All(await fixture.DeliveriesAsync(), row =>
            Assert.Equal(WebhookDeliveryState.Delivered, row.State)
        );
    }

    // Without a mark of its own that it knows committed, a send ends nothing.
    [Theory]
    [InlineData("lease")]
    [InlineData("acknowledgement")]
    public async Task ASendThatDoesNotKnowItsMarkCommittedEndsNothing(
        string lost
    )
    {
        var commits = new CommitScript();
        await using WebhookStoreFixture fixture = await CreateAsync(
            interceptors: [commits],
            retry: true
        );
        Guid subscription = await fixture.SubscribeAsync();
        WebhookDeliveryRecord first = await ClaimNewAsync(fixture);
        Guid[] waiting = await SeedAsync(fixture, subscription, 2);
        if (lost == "lease")
        {
            fixture.Receiver.Answer = _ => new ReceiverAnswer(
                200,
                Hold: WebhookGateTests.TakeLeaseAsync(fixture)
            );
        }
        else
        {
            commits.Fail(1, after: true);
        }

        await fixture.Worker().ProcessAsync(first);

        Assert.False(commits.Armed);
        Assert.Single(fixture.Receiver.Requests);
        Assert.Equal(
            lost == "lease"
                ? WebhookDeliveryState.Leased
                : WebhookDeliveryState.Delivered,
            (await RowAsync(fixture, first.Id)).State
        );
        await AssertWaitingAsync(fixture, waiting);
    }

    [Fact]
    public async Task OtherTypesSubscriptionsScopesAndTestsAreLeftAlone()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        WebhookDeliveryRecord first = await ClaimNewAsync(fixture);
        Guid sibling = await fixture.SubscribeAsync();
        Guid stranger = await fixture.SubscribeAsync("other");
        Guid[] test = await SeedAsync(fixture, subscription, 1);
        await ChangeAsync(fixture, test[0], update =>
            update.SetProperty(row => row.Ping, true)
        );
        Guid[] others =
        [
            .. test,
            .. await SeedAsync(
                fixture,
                subscription,
                1,
                type: WebhookStoreFixture.OtherType
            ),
            .. await SeedAsync(fixture, sibling, 1),
            .. await SeedAsync(fixture, stranger, 1, scope: "other"),
        ];
        Guid[] waiting = await SeedAsync(fixture, subscription, 1);

        await fixture.Worker().ProcessAsync(first);

        await AssertCollapsedAsync(fixture, waiting);
        await AssertWaitingAsync(fixture, others);
    }

    [Fact]
    public async Task ATypeWithoutTheFlagEndsNothing()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync(type: WebhookStoreFixture.OtherType);
        await fixture.Worker().FanOutAsync(default);
        WebhookDeliveryRecord first = Assert.Single(
            await fixture.Worker().ClaimAsync(default)
        );
        Guid[] waiting = await SeedAsync(
            fixture,
            subscription,
            2,
            type: WebhookStoreFixture.OtherType
        );

        await fixture.Worker().ProcessAsync(first);

        await AssertWaitingAsync(fixture, waiting);
    }

    // The counts of WebhookRoundTripTests for a host that never collapses hold
    // for a type without the flag next to one that has it. The flag adds one
    // read, and per page the lock and the update, subscription first.
    [Theory]
    [InlineData(WebhookStoreFixture.OtherType, 200, 2, 3, 3)]
    [InlineData(WebhookStoreFixture.OtherType, 500, 2, 4, 4)]
    [InlineData(Signal, 200, 0, 4, 3)]
    [InlineData(Signal, 200, 2, 4, 5)]
    [InlineData(Signal, 500, 2, 5, 4)]
    public async Task OnlyATypeWithTheFlagAddsStatements(
        string type,
        int status,
        int waiting,
        int reads,
        int writes
    )
    {
        var log = new StatementLog();
        await using WebhookStoreFixture fixture = await CreateAsync(
            interceptors: [log]
        );
        fixture.Receiver.Answer = _ => new ReceiverAnswer(status);
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync(type: type);
        await fixture.Worker().FanOutAsync(default);
        WebhookDeliveryRecord first = Assert.Single(
            await fixture.Worker().ClaimAsync(default)
        );
        await SeedAsync(fixture, subscription, waiting, type: type);
        log.Clear();

        await fixture.Worker().ProcessAsync(first);

        Assert.Equal((reads, writes), (log.Reads, log.Writes.Count));
        if (writes == 5)
        {
            Assert.Equal(
                ["webhook_subscriptions", "webhook_deliveries"],
                log.Writes.TakeLast(2)
            );
        }
    }

    [Fact]
    public async Task ANightOfDowntimeEndsWithAFewRequests()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        bool down = true;
        fixture.Receiver.Answer = _ => new ReceiverAnswer(down ? 503 : 200);
        await fixture.SubscribeAsync();
        await PublishAsync(fixture, 5);
        await fixture.PassAsync();
        await PublishAsync(fixture, 200);
        int failed = fixture.Receiver.Requests.Count;
        down = false;

        for (int pass = 0; pass < 10; pass++)
        {
            fixture.Clock.Advance(TimeSpan.FromMinutes(2));
            await fixture.PassAsync();
        }

        Assert.All(await fixture.DeliveriesAsync(), row =>
            Assert.Equal(WebhookDeliveryState.Delivered, row.State)
        );
        // The rows attempted before, and the few first attempts that left
        // beside them.
        Assert.InRange(fixture.Receiver.Requests.Count - failed, 1, 8);
    }

    [Fact]
    public async Task WhatRecoveryInsertsCollapsesLikeAnyWaitingRow()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        await PublishAsync(fixture, 6);
        await fixture.ReadAsync(context =>
            context.Set<WebhookDeliveryRecord>().ExecuteDeleteAsync()
        );
        WebhookRecovery done = await Service(fixture)
            .RecoverAsync(
                Tenant,
                subscription,
                WebhookStoreFixture.Start,
                false,
                default
            );
        Assert.Equal(6, done.Inserted);

        await fixture
            .Worker()
            .ProcessAsync(
                Assert.Single(await fixture.Worker().ClaimAsync(default, 1))
            );

        Assert.Equal(
            5,
            (await fixture.DeliveriesAsync()).Count(row =>
                row.EndReason == WebhookDeliveryEndReason.Collapsed
            )
        );
    }

    [Fact]
    public async Task ACollapsedDeliveryIsListedSkippedByRecoverySentAgainByHandAndRetained()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        Guid subscription = await fixture.SubscribeAsync();
        await PublishAsync(fixture, 2);
        await fixture
            .Worker()
            .ProcessAsync(
                Assert.Single(await fixture.Worker().ClaimAsync(default, 1))
            );
        Guid collapsed = (await fixture.DeliveriesAsync())
            .Single(row => row.EndReason == WebhookDeliveryEndReason.Collapsed)
            .Id;

        IWebhookSubscriptions service = Service(fixture);
        WebhookDeliveryPage page = await service.ListDeliveriesAsync(
            Tenant,
            subscription,
            new WebhookDeliveryFilter(WebhookDeliveryState.Delivered),
            null,
            default
        );
        WebhookDeliverySummary listed = page.Items.Single(item =>
            item.Id == collapsed
        );
        Assert.Equal(WebhookDeliveryEndReason.Collapsed, listed.EndReason);
        Assert.Null(listed.LastClass);
        Assert.NotNull(listed.CompletedAt);
        Assert.Empty(
            (
                await service.GetDeliveryAsync(Tenant, collapsed, default)
            )!.Attempts
        );
        WebhookRecovery recovery = await service.RecoverAsync(
            Tenant,
            subscription,
            WebhookStoreFixture.Start,
            false,
            default
        );
        Assert.Equal(
            (0, 0, 2),
            (recovery.Inserted, recovery.Reset, recovery.Skipped)
        );

        // Its id never left, so it is a first attempt and collapses too.
        await service.RedeliverAsync(Tenant, collapsed, default);
        Assert.Null((await RowAsync(fixture, collapsed)).EndReason);
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        Guid[] waiting = await SeedAsync(fixture, subscription, 1);
        WebhookDeliveryRecord again = Assert.Single(
            await fixture.Worker().ClaimAsync(default, 1)
        );
        Assert.Equal(collapsed, again.Id);
        await fixture.Worker().ProcessAsync(again);
        WebhookDeliveryRecord sent = await RowAsync(fixture, collapsed);
        Assert.Null(sent.EndReason);
        Assert.Equal(1, sent.Attempts);
        await AssertCollapsedAsync(fixture, waiting);

        // Nothing waits, so the retention deletes them all.
        fixture.Clock.Advance(TimeSpan.FromDays(15));
        await fixture.Worker().MaintainAsync(default);
        Assert.Empty(await fixture.DeliveriesAsync());
    }

    [Fact]
    public async Task TheErasureOfOneMessageLeavesTheOthers()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        WebhookPublishResult named = await fixture.PublishAsync(
            subjects: ["account-key-1"]
        );
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        await fixture
            .Worker()
            .ProcessAsync(
                Assert.Single(await fixture.Worker().ClaimAsync(default, 1))
            );
        ISubjectErasureStore store = fixture
            .Services.GetServices<ISubjectErasureStore>()
            .Single(item => item.Name == "tasselli.webhooks");

        await store.EraseAsync(
            new SubjectErasureScope(
                Guid.NewGuid(),
                "test",
                "user",
                "account-key-1",
                fixture.Clock.GetUtcNow()
            ),
            default
        );

        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        Assert.Equal(2, rows.Length);
        Assert.DoesNotContain(rows, row => row.MessageId == named.MessageId);
        Assert.Single(rows, row =>
            row.EndReason == WebhookDeliveryEndReason.Collapsed
        );
    }

    // Not wanted, only documented: the id of a message is the same for every
    // subscription, so a consumer that has two for the type and deduplicates
    // across them answers 200 to a first attempt without looking. The guide
    // forbids the flag for such a consumer; the next test is the fix.
    [Fact]
    public async Task DocumentedLimitNotWantedAConsumerThatDeduplicatesAcrossTwoSubscriptionsMissesASignal() =>
        Assert.False(await SeesTheLastSignalAsync(perSubscription: false));

    [Fact]
    public async Task AConsumerThatDeduplicatesPerSubscriptionSeesEverySignal() =>
        Assert.True(await SeesTheLastSignalAsync(perSubscription: true));

    [Fact]
    public Task APauseRacingAPageKeepsBothResults() => RacePauseAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAPauseRacingAPageKeepsBothResults() =>
        RacePauseAsync(true);

    [Fact]
    public Task AUrlChangeRacingAPageEndsEveryRowOnce() => RaceMoveAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAUrlChangeRacingAPageEndsEveryRowOnce() =>
        RaceMoveAsync(true);

    [Fact]
    public Task ARemovalRacingAPageLeavesNoRow() => RaceRemovalAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerARemovalRacingAPageLeavesNoRow() =>
        RaceRemovalAsync(true);

    [Fact]
    public Task TwoSendsThatCollapseTheSameRowsEndEachOnce() =>
        RaceSendsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTwoSendsThatCollapseTheSameRowsEndEachOnce() =>
        RaceSendsAsync(true);

    [Fact]
    public Task TheReadFindsItsRowsBehindABacklogOfAnotherType() =>
        BacklogAsync(false, 2_000);

    // Reports the time and the plan of the read, for the choice of an index.
    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTheReadFindsItsRowsBehindABacklogOfAnotherType() =>
        BacklogAsync(true, 100_000);

    // Whether some read of the feed by the consumer covered the last message.
    private static async Task<bool> SeesTheLastSignalAsync(bool perSubscription)
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        var published = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var known = new HashSet<string>(StringComparer.Ordinal);
        fixture.Receiver.Answer = request =>
        {
            string id = request.Headers["webhook-id"];
            if (known.Add(perSubscription ? request.Path + " " + id : id))
            {
                seen.UnionWith(published);
            }
            return new ReceiverAnswer(200);
        };
        Guid slow = await fixture.SubscribeAsync(
            url: "http://hooks.example.com:8080/a"
        );
        Guid quick = await fixture.SubscribeAsync(
            url: "http://hooks.example.com:8080/b"
        );
        published.Add((await fixture.PublishAsync()).MessageId);
        await fixture.Worker().FanOutAsync(default);
        WebhookDeliveryRecord[] claimed = await fixture
            .Worker()
            .ClaimAsync(default);
        await fixture
            .Worker()
            .ProcessAsync(claimed.Single(row => row.SubscriptionId == quick));
        published.Add((await fixture.PublishAsync()).MessageId);
        await fixture.Worker().FanOutAsync(default);

        // The first attempt of the slow one repeats an id of the quick one,
        // which is then removed before it sends the second message.
        await fixture
            .Worker()
            .ProcessAsync(claimed.Single(row => row.SubscriptionId == slow));
        await Service(fixture).DeleteAsync(Tenant, quick, default);
        for (int pass = 0; pass < 3; pass++)
        {
            fixture.Clock.Advance(PastLease);
            await fixture.PassAsync();
        }

        Assert.All(await fixture.DeliveriesAsync(), row =>
            Assert.Equal(WebhookDeliveryState.Delivered, row.State)
        );
        return seen.Contains(published[1]);
    }

    // Two sends of one subscription: one ends the rows while the other fails
    // and moves the same rows to its retry.
    private static async Task RacePauseAsync(bool server)
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            server,
            extra: watch.Register
        );
        for (int round = 0; round < 10; round++)
        {
            string scope = "s" + round;
            Guid subscription = await fixture.SubscribeAsync(scope);
            await PublishAsync(fixture, 2, scope);
            WebhookDeliveryRecord[] claimed = await fixture
                .Worker()
                .ClaimAsync(default);
            Assert.Equal(2, claimed.Length);
            Guid[] waiting = await SeedAsync(
                fixture,
                subscription,
                100,
                scope: scope
            );
            var both = new Rendezvous(2);
            fixture.Receiver.Answer = request => new ReceiverAnswer(
                request.Headers["webhook-id"] == claimed[0].MessageId
                    ? 200
                    : 500,
                Hold: both.ArriveAsync()
            );

            await SendAsync(fixture, claimed);

            await AssertCollapsedAsync(fixture, waiting);
            Assert.Equal(
                WebhookDeliveryState.Delivered,
                (await RowAsync(fixture, claimed[0].Id)).State
            );
            WebhookDeliveryRecord failed = await RowAsync(
                fixture,
                claimed[1].Id
            );
            Assert.Equal(WebhookDeliveryState.Pending, failed.State);
            Assert.Equal(1, failed.Attempts);
        }
        AssertNoFailure(watch);
    }

    private static async Task RaceMoveAsync(bool server)
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            server,
            extra: watch.Register
        );
        for (int round = 0; round < 10; round++)
        {
            string scope = "s" + round;
            Guid subscription = await fixture.SubscribeAsync(scope);
            WebhookDeliveryRecord first = await ClaimNewAsync(fixture, scope);
            Guid[] waiting = await SeedAsync(
                fixture,
                subscription,
                100,
                scope: scope
            );
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            Task move = Task.CompletedTask;
            fixture.Worker().CollapsePageStarting = () =>
            {
                move = Task.Run(() => MoveAsync(fixture, subscription, scope));
                return Task.CompletedTask;
            };

            await fixture.Worker().ProcessAsync(first);
            await move;

            // Whoever locks the subscription first ends them all.
            WebhookDeliveryRecord[] rows =
            [
                .. (await fixture.DeliveriesAsync()).Where(row =>
                    waiting.Contains(row.Id)
                ),
            ];
            Assert.Equal(100, rows.Length);
            WebhookDeliveryEndReason? reason = rows[0].EndReason;
            Assert.True(
                reason
                    is WebhookDeliveryEndReason.Collapsed
                        or WebhookDeliveryEndReason.UrlChanged
            );
            Assert.All(rows, row =>
            {
                Assert.Equal(reason, row.EndReason);
                Assert.Equal(
                    reason == WebhookDeliveryEndReason.Collapsed
                        ? WebhookDeliveryState.Delivered
                        : WebhookDeliveryState.Failed,
                    row.State
                );
            });
            Assert.Null((await RowAsync(fixture, first.Id)).EndReason);
        }
        AssertNoFailure(watch);
    }

    private static async Task RaceRemovalAsync(bool server)
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            server,
            extra: watch.Register
        );
        for (int round = 0; round < 10; round++)
        {
            string scope = "s" + round;
            Guid subscription = await fixture.SubscribeAsync(scope);
            WebhookDeliveryRecord first = await ClaimNewAsync(fixture, scope);
            await SeedAsync(fixture, subscription, 100, scope: scope);
            Task removal = Task.CompletedTask;
            fixture.Worker().CollapsePageStarting = () =>
            {
                removal = Task.Run(() =>
                    Service(fixture).DeleteAsync(scope, subscription, default)
                );
                return Task.CompletedTask;
            };

            await fixture.Worker().ProcessAsync(first);
            await removal;

            Assert.Empty(await fixture.DeliveriesAsync());
        }
        Assert.Equal(10, fixture.Receiver.Requests.Count);
        AssertNoFailure(watch);
    }

    private static async Task RaceSendsAsync(bool server)
    {
        using var counted = new CompletedCount();
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            server,
            extra: watch.Register
        );
        for (int round = 0; round < 10; round++)
        {
            string scope = "s" + round;
            Guid subscription = await fixture.SubscribeAsync(scope);
            await PublishAsync(fixture, 2, scope);
            WebhookDeliveryRecord[] claimed = await fixture
                .Worker()
                .ClaimAsync(default);
            Assert.Equal(2, claimed.Length);
            Guid[] waiting = await SeedAsync(
                fixture,
                subscription,
                600,
                scope: scope
            );
            var both = new Rendezvous(2);
            fixture.Receiver.Answer = _ => new ReceiverAnswer(
                200,
                Hold: both.ArriveAsync()
            );

            await SendAsync(fixture, claimed);

            await AssertCollapsedAsync(fixture, waiting);
            foreach (WebhookDeliveryRecord row in claimed)
            {
                Assert.Null((await RowAsync(fixture, row.Id)).EndReason);
            }
        }
        Assert.Equal(6_000, counted["collapsed"]);
        AssertNoFailure(watch);
    }

    private async Task BacklogAsync(bool server, int backlog)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        Guid subscription = await fixture.SubscribeAsync();
        await SeedAsync(
            fixture,
            subscription,
            backlog,
            type: WebhookStoreFixture.OtherType
        );
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        Guid[] waiting = await SeedAsync(fixture, subscription, 10);
        await using WebhookStoreFixture.WebhookContext context = fixture.Open();
        context.Database.SetCommandTimeout(TimeSpan.FromMinutes(5));
        IQueryable<Guid> query = WebhookWorker.Waiting(
            context,
            Tenant,
            subscription,
            Guid.NewGuid(),
            Signal
        );
        for (int run = 1; run <= 4; run++)
        {
            if (run == 3 && server)
            {
                await context.Database.ExecuteSqlRawAsync(
                    TestServer.UsesSqlServer ? "EXEC sp_updatestats" : "ANALYZE"
                );
            }
            var time = Stopwatch.StartNew();
            Guid[] found = await query.ToArrayAsync();
            time.Stop();
            Assert.Equal(waiting, found);
            output.WriteLine(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"{(server ? TestServer.Provider : "SQLite")}, {backlog} rows of another type, run {run}{(run > 2 && server ? " with fresh statistics" : "")}: {time.Elapsed.TotalMilliseconds:F1} ms"
                )
            );
        }
        string plan = await PlanAsync(context, query, server);
        Assert.NotEmpty(plan);
        output.WriteLine(plan);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Security",
        "CA2100",
        Justification = "The text is a constant and the SQL EF generated."
    )]
    private static async Task<string> PlanAsync(
        DbContext context,
        IQueryable<Guid> query,
        bool server
    )
    {
        await context.Database.OpenConnectionAsync();
        bool sqlServer = server && TestServer.UsesSqlServer;
        if (sqlServer)
        {
            await context.Database.ExecuteSqlRawAsync(
                "SET STATISTICS PROFILE ON"
            );
        }
        await using DbCommand command = query.CreateDbCommand();
        command.CommandTimeout = 300;
        if (!sqlServer)
        {
            command.CommandText =
                (server ? "EXPLAIN (ANALYZE, BUFFERS) " : "EXPLAIN QUERY PLAN ")
                + command.CommandText;
        }
        var plan = new StringBuilder();
        await using DbDataReader reader = await command.ExecuteReaderAsync();
        if (sqlServer)
        {
            // The profile follows the rows of the query.
            await reader.NextResultAsync();
        }
        while (await reader.ReadAsync())
        {
            plan.AppendLine(
                sqlServer
                    ? string.Create(
                        CultureInfo.InvariantCulture,
                        $"rows {reader["Rows"]}, executes {reader["Executes"]}: {reader["StmtText"]}"
                    )
                    : reader.GetValue(reader.FieldCount - 1).ToString()
            );
        }
        return plan.ToString();
    }

    private static Task<WebhookStoreFixture> CreateAsync(
        bool server = false,
        Action<IServiceCollection>? extra = null,
        IInterceptor[]? interceptors = null,
        bool retry = false
    ) =>
        WebhookStoreFixture.CreateAsync(
            server,
            extra: extra,
            interceptors: interceptors,
            retry: retry,
            collapsing: [Signal]
        );

    private static IWebhookSubscriptions Service(WebhookStoreFixture fixture) =>
        WebhookGateTests.Service(fixture);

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

    private static Task SendAsync(
        WebhookStoreFixture fixture,
        WebhookDeliveryRecord[] claimed
    ) =>
        Task.WhenAll(
            claimed.Select(row =>
                Task.Run(() => fixture.Worker().ProcessAsync(row))
            )
        );

    private static async Task PublishAsync(
        WebhookStoreFixture fixture,
        int count,
        string scope = Tenant
    )
    {
        for (int index = 0; index < count; index++)
        {
            await fixture.PublishAsync(scope);
        }
        while (await fixture.Worker().FanOutAsync(default) > 0) { }
    }

    private static async Task<WebhookDeliveryRecord> ClaimNewAsync(
        WebhookStoreFixture fixture,
        string scope = Tenant
    )
    {
        await PublishAsync(fixture, 1, scope);
        return Assert.Single(await fixture.Worker().ClaimAsync(default));
    }

    private static Task<WebhookSubscription> MoveAsync(
        WebhookStoreFixture fixture,
        Guid subscription,
        string scope = Tenant
    ) =>
        Service(fixture)
            .UpdateAsync(
                scope,
                subscription,
                new WebhookSubscriptionRequest(
                    new Uri("http://hooks.example.com:8080/moved"),
                    []
                )
                {
                    AllTypes = true,
                },
                1,
                default
            );

    // Waiting deliveries with their messages, each due one tick after the one
    // before. Their payload does not open: a test that sends one publishes it.
    private static async Task<Guid[]> SeedAsync(
        WebhookStoreFixture fixture,
        Guid subscription,
        int count,
        string type = Signal,
        string scope = Tenant
    )
    {
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        var ids = new List<Guid>(count);
        foreach (int[] page in Enumerable.Range(0, count).Chunk(5_000))
        {
            await using WebhookStoreFixture.WebhookContext context =
                fixture.Open();
            foreach (int index in page)
            {
                string message = "msg_" + Guid.NewGuid().ToString("N");
                var id = Guid.NewGuid();
                ids.Add(id);
                context.Add(
                    new WebhookMessageRecord
                    {
                        Id = message,
                        Scope = scope,
                        Type = type,
                        SourceKey = message,
                        CreatedUtcTicks = now,
                        State = WebhookMessageState.FannedOut,
                        Sealed = [1],
                    }
                );
                context.Add(
                    new WebhookDeliveryRecord
                    {
                        Id = id,
                        MessageId = message,
                        SubscriptionId = subscription,
                        Scope = scope,
                        State = WebhookDeliveryState.Pending,
                        CreatedUtcTicks = now,
                        DueUtcTicks = now + index,
                        AgeFromUtcTicks = now,
                    }
                );
            }
            await context.SaveChangesAsync();
        }
        return [.. ids];
    }

    private static Task<int> ChangeAsync(
        WebhookStoreFixture fixture,
        Guid id,
        Action<Microsoft.EntityFrameworkCore.Query.UpdateSettersBuilder<WebhookDeliveryRecord>> update
    ) =>
        fixture.ReadAsync(context =>
            context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.Id == id)
                .ExecuteUpdateAsync(update)
        );

    private static async Task<WebhookDeliveryRecord> RowAsync(
        WebhookStoreFixture fixture,
        Guid id
    ) => (await fixture.DeliveriesAsync()).Single(row => row.Id == id);

    private static Task AssertWaitingAsync(
        WebhookStoreFixture fixture,
        Guid[] ids
    ) => AssertAllAsync(fixture, ids, WebhookDeliveryState.Pending, null);

    private static Task AssertCollapsedAsync(
        WebhookStoreFixture fixture,
        Guid[] ids
    ) =>
        AssertAllAsync(
            fixture,
            ids,
            WebhookDeliveryState.Delivered,
            WebhookDeliveryEndReason.Collapsed
        );

    private static async Task AssertAllAsync(
        WebhookStoreFixture fixture,
        Guid[] ids,
        WebhookDeliveryState state,
        WebhookDeliveryEndReason? reason
    )
    {
        HashSet<Guid> wanted = ids.ToHashSet();
        WebhookDeliveryRecord[] rows =
        [
            .. (await fixture.DeliveriesAsync()).Where(row =>
                wanted.Contains(row.Id)
            ),
        ];
        Assert.Equal(ids.Length, rows.Length);
        Assert.All(rows, row =>
            Assert.Equal((state, reason), (row.State, row.EndReason))
        );
    }

    // A deadlock or a lost page is logged and costs only spare requests, so
    // the log is where a race shows it.
    private static void AssertNoFailure(DisableWatch watch) =>
        Assert.DoesNotContain(watch.Lines, line =>
            line.Contains("failed with", StringComparison.Ordinal)
        );

    // Completes for everyone once the given number arrived.
    private sealed class Rendezvous(int count)
    {
        private readonly TaskCompletionSource _all = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        private int _arrived;

        public Task ArriveAsync()
        {
            if (Interlocked.Increment(ref _arrived) == count)
            {
                _all.SetResult();
            }
            return _all.Task;
        }
    }

    // Sums tasselli.webhooks.deliveries.completed by reason.
    private sealed class CompletedCount : IDisposable
    {
        private readonly ConcurrentDictionary<string, long> _sums = new();
        private readonly MeterListener _listener = new();

        public long this[string reason] => _sums.GetValueOrDefault(reason);

        public CompletedCount()
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Name == "tasselli.webhooks.deliveries.completed")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>(
                (_, value, tags, _) =>
                    _sums.AddOrUpdate((string)tags[0].Value!, value, (_, sum) =>
                        sum + value
                    )
            );
            _listener.Start();
        }

        public void Dispose() => _listener.Dispose();
    }

    // Fails one commit, counted from the call: before it reaches the database,
    // or once it landed, as a lost acknowledgement.
    private sealed class CommitScript : DbTransactionInterceptor
    {
        private int _left;
        private bool _after;

        public Func<Exception> Failure { get; init; } =
            () => new TransientCommitException();

        public bool Armed => _left > 0;

        public void Fail(int commit, bool after)
        {
            _left = commit;
            _after = after;
        }

        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        )
        {
            Count(after: false);
            return ValueTask.FromResult(result);
        }

        public override Task TransactionCommittedAsync(
            DbTransaction transaction,
            TransactionEndEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            Count(after: true);
            return Task.CompletedTask;
        }

        private void Count(bool after)
        {
            if (_left > 0 && _after == after && --_left == 0)
            {
                throw Failure();
            }
        }
    }

    // Fails the read of the waiting rows, or never answers it, token or not.
    private sealed class WaitingRead : DbCommandInterceptor
    {
        public bool Hangs { get; init; }

        public int Seen { get; private set; }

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
                command.CommandText.Contains(
                    "INNER JOIN \"webhook_messages\"",
                    StringComparison.Ordinal
                )
            )
            {
                Seen++;
                if (Hangs)
                {
                    await new TaskCompletionSource().Task;
                }
                throw new TransientDbException();
            }
            return result;
        }
    }

    // The reads, and the table each write names, in order.
    private sealed class StatementLog : DbCommandInterceptor
    {
        public int Reads { get; private set; }

        public List<string> Writes { get; } = [];

        public void Clear()
        {
            Reads = 0;
            Writes.Clear();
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
            Writes.Add(command.CommandText.Split('"')[1]);
            return ValueTask.FromResult(result);
        }
    }
}
