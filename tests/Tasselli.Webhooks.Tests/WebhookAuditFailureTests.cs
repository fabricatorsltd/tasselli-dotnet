using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The marks of an answered delivery that carry an audit entry: the disable of
// a final answer and the confirmation of a challenge.
public sealed class WebhookAuditFailureTests
{
    [Theory]
    [InlineData("throws", false)]
    [InlineData("store", false)]
    [InlineData("store", true)]
    [InlineData("hangs", false)]
    public async Task AFinalAnswerThatCannotBeAuditedIsAnOrdinaryFailure(
        string failure,
        bool retry
    )
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            watch,
            failure,
            retry: retry
        );
        (Guid id, WebhookDeliveryRecord claimed) = await ClaimAsync(
            fixture,
            challenge: false
        );
        long now = fixture.Clock.GetUtcNow().UtcTicks;

        await fixture.Worker().ProcessAsync(claimed);

        Assert.Single(fixture.Receiver.Requests);
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Pending, row.State);
        Assert.Null(row.EndReason);
        Assert.Null(row.LeaseToken);
        Assert.Equal(1, row.Attempts);
        Assert.Equal(404, row.LastStatus);
        Assert.True(row.DueUtcTicks > now);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(id);
        Assert.Equal(WebhookSubscriptionState.Enabled, record.State);
        Assert.Null(record.DisabledReason);
        Assert.Equal(1, record.FailureCount);
        Assert.Equal(now, record.FailingSinceUtcTicks);
        Assert.Equal(row.DueUtcTicks, record.PausedUntilUtcTicks);
        Assert.Equal(1, await AttemptsAsync(fixture));
        Assert.Empty(watch.Notices);
        Assert.Contains(watch.Lines, line =>
            line.Contains(
                "failed with their audit entry",
                StringComparison.Ordinal
            )
        );
    }

    [Theory]
    [InlineData("throws", false)]
    [InlineData("store", false)]
    [InlineData("store", true)]
    [InlineData("hangs", false)]
    public async Task AConfirmationThatCannotBeAuditedVerifiesNothing(
        string failure,
        bool retry
    )
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            watch,
            failure,
            retry: retry
        );
        (Guid id, WebhookDeliveryRecord claimed) = await ClaimAsync(
            fixture,
            challenge: true
        );

        await fixture.Worker().ProcessAsync(claimed);
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        await fixture.PassAsync();

        Assert.Single(fixture.Receiver.Requests);
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Failed, row.State);
        Assert.Equal(WebhookDeliveryEndReason.Attempted, row.EndReason);
        Assert.Equal(200, row.LastStatus);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(id);
        Assert.Equal(WebhookSubscriptionState.Unverified, record.State);
        Assert.Null(record.VerifiedUtcTicks);
        Assert.Equal(1, await AttemptsAsync(fixture));
    }

    // The commit landed and its answer was lost: a store failure runs the unit
    // again, any other one runs the marks without the effect. Neither finds
    // the lease, so the effect stays and nothing counts twice.
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    [InlineData(true, false, false)]
    [InlineData(true, true, false)]
    [InlineData(true, false, true)]
    public async Task ALostAcknowledgementKeepsTheEffectThatCommitted(
        bool challenge,
        bool store,
        bool retry
    )
    {
        using var watch = new DisableWatch();
        var commit = new FailingCommit();
        await using WebhookStoreFixture fixture = await CreateAsync(
            watch,
            interceptors: [commit],
            retry: retry
        );
        (Guid id, WebhookDeliveryRecord claimed) = await ClaimAsync(
            fixture,
            challenge
        );
        watch.Drafts.Clear();
        commit.Arm(
            retry ? null
                : store ? () => new TransientDbException()
                : () => new InvalidOperationException("lost"),
            afterCommit: true
        );

        await fixture.Worker().ProcessAsync(claimed);
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        await fixture.PassAsync();

        Assert.False(commit.Armed);
        Assert.Single(fixture.Receiver.Requests);
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(1, row.Attempts);
        Assert.Equal(1, await AttemptsAsync(fixture));
        // One run reached its entry, and it is the one that committed.
        Assert.Single(watch.Drafts);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(id);
        if (challenge)
        {
            Assert.Equal(WebhookDeliveryState.Delivered, row.State);
            Assert.Equal(WebhookSubscriptionState.Enabled, record.State);
            Assert.NotNull(record.VerifiedUtcTicks);
            return;
        }
        Assert.Equal(WebhookDeliveryState.Failed, row.State);
        Assert.Equal(WebhookDeliveryEndReason.Disabled, row.EndReason);
        Assert.Equal(WebhookSubscriptionState.Disabled, record.State);
        Assert.Equal(WebhookDisableReason.Rejected, record.DisabledReason);
        Assert.Equal(1, record.FailureCount);
        Assert.Null(record.PausedUntilUtcTicks);
        // At most once: the notice is lost, the entry is not.
        Assert.Empty(watch.Notices);
    }

    // A failure during the shutdown says nothing about the trail: the lease
    // stays and the delivery is sent again, as after a crash.
    [Theory]
    [InlineData("throws")]
    [InlineData("store")]
    public async Task AFailureDuringTheShutdownDropsNoEffect(string failure)
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            watch,
            failure
        );
        (Guid id, WebhookDeliveryRecord claimed) = await ClaimAsync(
            fixture,
            challenge: true
        );
        fixture.Services.GetRequiredService<WebhookRuntime>().Stopping =
            new CancellationToken(canceled: true);

        await Record.ExceptionAsync(() =>
            fixture.Worker().ProcessAsync(claimed)
        );

        Assert.Equal(
            WebhookDeliveryState.Leased,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );
        Assert.Equal(
            WebhookSubscriptionState.Unverified,
            (await fixture.SubscriptionAsync(id)).State
        );
        Assert.Equal(0, await AttemptsAsync(fixture));
    }

    private static async Task<WebhookStoreFixture> CreateAsync(
        DisableWatch watch,
        string? failure = null,
        IInterceptor[]? interceptors = null,
        bool retry = false
    )
    {
        WebhookStoreFixture fixture = await WebhookStoreFixture.CreateAsync(
            configure: options =>
            {
                options.VerifyEndpoints = true;
                options.DisableOnStatus = status => status == 404;
            },
            extra: services =>
            {
                watch.Register(services);
                if (failure is not null)
                {
                    services.AddSingleton<IAuditTrail>(
                        new BrokenTrail(failure)
                    );
                }
            },
            interceptors: interceptors,
            retry: retry
        );
        if (failure == "hangs")
        {
            fixture.Worker().MarkTimeout = TimeSpan.FromSeconds(3);
        }
        return fixture;
    }

    private static async Task<(Guid, WebhookDeliveryRecord)> ClaimAsync(
        WebhookStoreFixture fixture,
        bool challenge
    )
    {
        fixture.Receiver.Answer = challenge
            ? WebhookVerificationTests.Echo
            : _ => new ReceiverAnswer(404);
        Guid id = await fixture.SubscribeAsync(
            state: challenge
                ? WebhookSubscriptionState.Unverified
                : WebhookSubscriptionState.Enabled
        );
        if (challenge)
        {
            await fixture
                .Services.GetRequiredService<IWebhookVerification>()
                .SendChallengeAsync("tenant", id, default);
        }
        else
        {
            await fixture.PublishAsync();
            await fixture.Worker().FanOutAsync(default);
        }
        return (id, Assert.Single(await fixture.Worker().ClaimAsync(default)));
    }

    private static Task<int> AttemptsAsync(WebhookStoreFixture fixture) =>
        fixture.ReadAsync(context =>
            context.Set<WebhookAttemptRecord>().CountAsync()
        );

    // Takes the entries of a person and fails every one of the dispatcher.
    private sealed class BrokenTrail(string failure) : IAuditTrail
    {
        public async ValueTask AppendAsync(
            DbContext context,
            AuditEntryDraft draft,
            CancellationToken cancellationToken
        )
        {
            if (draft.Reason!.Code == "webhooks.challenge-sent")
            {
                return;
            }
            if (failure == "hangs")
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            throw failure == "store"
                ? new TransientDbException()
                : new AuditException(AuditErrorCodes.ActorMissing);
        }
    }
}
