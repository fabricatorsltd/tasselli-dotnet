using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Recovery;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The webhook steps of RFC 0021 against the real store and worker.
public sealed class WebhookRecoveryTests
{
    private const string Steps = "tasselli.webhooks";
    private const string Keys = "tasselli.webhooks.keys";

    [Fact]
    public Task A_withdrawn_endpoint_receives_nothing_and_another_is_repeated() =>
        WithdrawnAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Server_a_withdrawn_endpoint_receives_nothing_and_another_is_repeated() =>
        WithdrawnAsync(server: true);

    [Fact]
    public Task A_copy_ends_everything_and_calls_no_address() =>
        CopyAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Server_a_copy_ends_everything_and_calls_no_address() =>
        CopyAsync(server: true);

    [Theory]
    [InlineData(RecoveryPurpose.Production)]
    [InlineData(RecoveryPurpose.Copy)]
    public Task A_run_that_stops_anywhere_ends_like_one_that_did_not(
        RecoveryPurpose purpose
    ) => InterruptedAsync(server: false, purpose);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Server_a_run_that_stops_anywhere_ends_like_one_that_did_not() =>
        InterruptedAsync(server: true, RecoveryPurpose.Production);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Server_a_copy_that_stops_anywhere_ends_like_one_that_did_not() =>
        InterruptedAsync(server: true, RecoveryPurpose.Copy);

    [Fact]
    public Task The_key_step_fails_only_when_nothing_of_a_kind_opens() =>
        KeysAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Server_the_key_step_fails_only_when_nothing_of_a_kind_opens() =>
        KeysAsync(server: true);

    [Fact]
    public async Task The_store_brings_its_two_steps()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        await using AsyncServiceScope scope =
            fixture.Services.CreateAsyncScope();

        IRecoveryStep[] steps =
        [
            .. scope.ServiceProvider.GetServices<IRecoveryStep>(),
        ];

        Assert.Equal([Keys, Steps], steps.Select(step => step.Name));
        Assert.Equal(
            [RecoveryStage.Keys, RecoveryStage.Outgoing],
            steps.Select(step => step.Stage)
        );
        foreach (IRecoveryStep step in steps)
        {
            Assert.True(await step.AppliesAsync(default));
        }
    }

    [Fact]
    public async Task Without_a_history_every_subscription_is_disabled()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        Guid enabled = await fixture.SubscribeAsync(url: Url("a"));
        Guid disabled = await fixture.SubscribeAsync(url: Url("b"));
        await Subscriptions(fixture).SendTestAsync("tenant", disabled, default);
        await Subscriptions(fixture)
            .SetEnabledAsync("tenant", disabled, false, 1, default);
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);

        RecoveryStepResult result = await RunAsync(
            fixture,
            Steps,
            new FakeRecoveryContext { NoHistory = true }
        );

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(1, result.Counts["disabled"]);
        Assert.Equal(1, result.Counts["ended"]);
        Assert.Equal(0, result.Counts["repeated"]);
        Assert.Equal(
            WebhookSubscriptionState.Disabled,
            (await fixture.SubscriptionAsync(enabled)).State
        );
        await DrainAsync(fixture);
        Assert.Empty(fixture.Receiver.Requests);
    }

    [Fact]
    public async Task A_dry_run_counts_what_a_run_does_and_writes_nothing()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        Guid withdrawn = await fixture.SubscribeAsync(url: Url("a"));
        await fixture.SubscribeAsync(url: Url("b"));
        await Subscriptions(fixture)
            .SendTestAsync("tenant", withdrawn, default);
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        // Older than MaximumAge, then two that are not, one not fanned out.
        fixture.Clock.Advance(fixture.Runtime.Options.MaximumAge);
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        await fixture.PublishAsync();
        RecoveryEvent[] history =
        [
            new WebhookWithdrawn(withdrawn),
            new WebhookWithdrawn(withdrawn),
            new WebhookWithdrawn(Guid.NewGuid()),
        ];
        string before = await SnapshotAsync(fixture);

        FakeRecoveryContext dry = new() { History = history, Apply = false };
        RecoveryStepResult counted = await RunAsync(fixture, Steps, dry);

        Assert.Equal(RecoveryOutcome.WouldChange, counted.Outcome);
        Assert.Equal(before, await SnapshotAsync(fixture));
        RecoveryStepResult done = await RunAsync(
            fixture,
            Steps,
            new FakeRecoveryContext { History = history }
        );
        Assert.Equal(
            counted.Counts.OrderBy(item => item.Key),
            done.Counts.OrderBy(item => item.Key)
        );
        Assert.Equal(1, done.Counts["disabled"]);
        Assert.Equal(1, done.Counts["ended"]);
        Assert.Equal(1, done.Counts["repeated"]);
        Assert.Equal(1, done.Counts["expired"]);
        Assert.Equal(1, done.Counts["messages"]);
        Assert.Equal(1, done.Counts["unknown"]);
    }

    [Fact]
    public async Task A_leased_ping_that_ends_no_longer_holds_its_group()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                configure: options =>
                {
                    options.PerSubscriptionInFlight = 1;
                    options.PerScopeInFlight = 1;
                    options.PerGroupInFlight = 1;
                },
                groups: true
            );
        IWebhookScopeGroups groups =
            fixture.Services.GetRequiredService<IWebhookScopeGroups>();
        await groups.SetAsync("one", "group", default);
        await groups.SetAsync("two", "group", default);
        Guid withdrawn = await fixture.SubscribeAsync("one", Url("a"));
        await fixture.SubscribeAsync("two", Url("b"));
        await Subscriptions(fixture).SendTestAsync("one", withdrawn, default);
        await LeaseAsync(fixture, TimeSpan.FromHours(1));
        await fixture.PublishAsync("two");
        await fixture.Worker().FanOutAsync(default);
        Assert.Empty(await fixture.Worker().ClaimAsync(default));

        await RunAsync(
            fixture,
            Steps,
            new FakeRecoveryContext
            {
                History = [new WebhookWithdrawn(withdrawn)],
            }
        );

        Assert.Single(await fixture.Worker().ClaimAsync(default));
    }

    private static async Task WithdrawnAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server, configure: options =>
                options.VerifyEndpoints = true
            );
        Guid tested = await fixture.SubscribeAsync(url: Url("tested"));
        Guid challenged = await fixture.SubscribeAsync(
            url: Url("challenged"),
            state: WebhookSubscriptionState.Unverified
        );
        await fixture.SubscribeAsync(url: Url("kept"));
        await Subscriptions(fixture).SendTestAsync("tenant", tested, default);
        await fixture
            .Services.GetRequiredService<IWebhookVerification>()
            .SendChallengeAsync("tenant", challenged, default);
        // The pings were being sent at the restore point.
        await LeaseAsync(fixture, TimeSpan.FromMinutes(1));
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        WebhookDeliveryRecord kept = Assert.Single(
            await fixture.DeliveriesAsync(),
            row => !row.Ping && row.SubscriptionId != tested
        );

        RecoveryStepResult result = await RunAsync(
            fixture,
            Steps,
            new FakeRecoveryContext
            {
                History =
                [
                    new WebhookWithdrawn(tested),
                    new WebhookWithdrawn(challenged),
                ],
            }
        );

        Assert.Equal(2, result.Counts["disabled"]);
        Assert.Equal(2, result.Counts["ended"]);
        Assert.Equal(1, result.Counts["repeated"]);
        await DrainAsync(fixture);
        ReceivedWebhook only = Assert.Single(fixture.Receiver.Requests);
        Assert.StartsWith("/kept", only.Path, StringComparison.Ordinal);
        Assert.Equal(kept.MessageId, only.Headers["webhook-id"]);
        foreach (Guid id in new[] { tested, challenged })
        {
            WebhookSubscriptionRecord row = await fixture.SubscriptionAsync(id);
            Assert.Equal(WebhookSubscriptionState.Disabled, row.State);
            Assert.Equal(WebhookDisableReason.Person, row.DisabledReason);
            Assert.Equal("ops:restore", row.UpdatedBy);
            Assert.Equal(2, row.Version);
        }
        Assert.All(
            (await fixture.DeliveriesAsync()).Where(row =>
                row.SubscriptionId == tested || row.SubscriptionId == challenged
            ),
            row =>
            {
                Assert.Equal(WebhookDeliveryState.Failed, row.State);
                Assert.Equal(WebhookDeliveryEndReason.Disabled, row.EndReason);
                Assert.Null(row.LeaseToken);
            }
        );
    }

    private static async Task CopyAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        Guid tested = await fixture.SubscribeAsync(url: Url("a"));
        await fixture.SubscribeAsync(url: Url("b"));
        await Subscriptions(fixture).SendTestAsync("tenant", tested, default);
        await LeaseAsync(fixture, TimeSpan.FromMinutes(1));
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        await fixture.PublishAsync();
        // Due long after the stop: a copy ends it all the same.
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            long later = fixture.Clock.GetUtcNow().AddDays(1).UtcTicks;
            await context
                .Set<WebhookDeliveryRecord>()
                .Where(row => !row.Ping)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.DueUtcTicks, later)
                );
        }
        string before = await SnapshotAsync(fixture);
        FakeRecoveryContext dry = new()
        {
            Purpose = RecoveryPurpose.Copy,
            Apply = false,
        };
        RecoveryStepResult counted = await RunAsync(fixture, Steps, dry);
        Assert.Equal(before, await SnapshotAsync(fixture));

        RecoveryStepResult result = await RunAsync(fixture, Steps, Copy());

        Assert.Equal(
            counted.Counts.OrderBy(item => item.Key),
            result.Counts.OrderBy(item => item.Key)
        );
        Assert.Equal(2, result.Counts["disabled"]);
        Assert.Equal(1, result.Counts["closed"]);
        Assert.Equal(3, result.Counts["ended"]);
        fixture.Clock.Advance(TimeSpan.FromDays(2));
        await DrainAsync(fixture);
        Assert.Empty(fixture.Receiver.Requests);
        Assert.All(await fixture.DeliveriesAsync(), row =>
        {
            Assert.Equal(WebhookDeliveryState.Failed, row.State);
            Assert.Equal(WebhookDeliveryEndReason.Disabled, row.EndReason);
        });
        Assert.All(
            (await RunAsync(fixture, Steps, Copy())).Counts.Values,
            count => Assert.Equal(0, count)
        );
    }

    private static async Task InterruptedAsync(
        bool server,
        RecoveryPurpose purpose
    )
    {
        const int Rows = RecoveryWork.PageSize + 1;
        for (int lost = 1; ; lost++)
        {
            await using WebhookStoreFixture fixture =
                await WebhookStoreFixture.CreateAsync(server);
            Guid withdrawn = await fixture.SubscribeAsync(url: Url("a"));
            await fixture.SubscribeAsync(url: Url("b"));
            await using (
                WebhookStoreFixture.WebhookContext context = fixture.Open()
            )
            {
                long now = fixture.Clock.GetUtcNow().UtcTicks;
                context.AddRange(
                    Enumerable
                        .Range(0, Rows)
                        .Select(index => new WebhookDeliveryRecord
                        {
                            Id = Guid.NewGuid(),
                            MessageId = "msg_" + index,
                            SubscriptionId = withdrawn,
                            Scope = "tenant",
                            State = WebhookDeliveryState.Pending,
                            CreatedUtcTicks = now,
                            DueUtcTicks = now,
                            AgeFromUtcTicks = now,
                            Ping = true,
                        })
                );
                await context.SaveChangesAsync();
            }
            await fixture.PublishAsync();
            RecoveryEvent[] history = [new WebhookWithdrawn(withdrawn)];
            FakeRecoveryContext first = new()
            {
                Purpose = purpose,
                History = history,
                LoseLeaseAt = lost,
            };
            bool stopped = false;
            try
            {
                await RunAsync(fixture, Steps, first);
            }
            catch (RecoveryLeaseLostException)
            {
                stopped = true;
            }

            await RunAsync(
                fixture,
                Steps,
                new FakeRecoveryContext { Purpose = purpose, History = history }
            );

            bool copy = purpose == RecoveryPurpose.Copy;
            Assert.Equal(
                Rows,
                await fixture.ReadAsync(context =>
                    context
                        .Set<WebhookDeliveryRecord>()
                        .CountAsync(row =>
                            row.State == WebhookDeliveryState.Failed
                        )
                )
            );
            WebhookSubscriptionRecord subscription =
                await fixture.SubscriptionAsync(withdrawn);
            Assert.Equal(2, subscription.Version);
            await fixture.ReadAsync(async context =>
            {
                // A copy disables the other one too and closes the message.
                Assert.Equal(
                    copy ? 2 : 1,
                    await context
                        .Set<WebhookSubscriptionRecord>()
                        .CountAsync(row =>
                            row.State == WebhookSubscriptionState.Disabled
                            && row.Version == 2
                        )
                );
                Assert.Equal(
                    copy ? 0 : 1,
                    await context
                        .Set<WebhookMessageRecord>()
                        .CountAsync(row =>
                            row.State != WebhookMessageState.FannedOut
                        )
                );
                return true;
            });
            if (!stopped)
            {
                // Production: the history, two calls for the disable, three
                // for the pings. A copy: two for the subscriptions, two for
                // the message, three for the deliveries.
                Assert.Equal(copy ? 8 : 7, lost);
                return;
            }
        }
    }

    private static async Task KeysAsync(bool server)
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(server);
        RecoveryStepResult empty = await RunAsync(
            fixture,
            Keys,
            new FakeRecoveryContext()
        );
        Assert.Equal(RecoveryOutcome.Done, empty.Outcome);
        Guid first = await fixture.SubscribeAsync(url: Url("a"));
        await fixture.SubscribeAsync(url: Url("b"));
        await fixture.PublishAsync();
        await fixture.PublishAsync();

        RecoveryStepResult all = await RunAsync(
            fixture,
            Keys,
            new FakeRecoveryContext()
        );
        Assert.Equal(RecoveryOutcome.Done, all.Outcome);
        Assert.Equal(4, all.Counts["read"]);
        Assert.Equal(0, all.Counts["unreadable"]);

        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookSecretRecord>()
                .Where(row => row.SubscriptionId == first)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Protected, "lost")
                );
        }
        RecoveryStepResult some = await RunAsync(
            fixture,
            Keys,
            new FakeRecoveryContext()
        );
        Assert.Equal(RecoveryOutcome.Done, some.Outcome);
        Assert.Equal(1, some.Counts["unreadable"]);

        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            await context
                .Set<WebhookMessageRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Sealed, [1, 2])
                );
        }
        RecoveryStepResult none = await RunAsync(
            fixture,
            Keys,
            new FakeRecoveryContext()
        );
        Assert.Equal(RecoveryOutcome.Failed, none.Outcome);
        Assert.Equal(3, none.Counts["unreadable"]);
        FakeRecoveryContext accepted = new()
        {
            With = new(FakeRecoveryContext.RestorePoint, "ops:restore")
            {
                Apply = true,
                StoppedAt = FakeRecoveryContext.RestorePoint,
                AcceptUnreadableKeys = true,
            },
        };
        Assert.Equal(
            RecoveryOutcome.Done,
            (await RunAsync(fixture, Keys, accepted)).Outcome
        );

        // An expired secret needs no key, so none that is left opens.
        await using (
            WebhookStoreFixture.WebhookContext context = fixture.Open()
        )
        {
            long past = fixture.Clock.GetUtcNow().AddDays(-1).UtcTicks;
            await context.Set<WebhookMessageRecord>().ExecuteDeleteAsync();
            await context
                .Set<WebhookSecretRecord>()
                .Where(row => row.SubscriptionId == first)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ExpiresUtcTicks, past)
                );
        }
        RecoveryStepResult live = await RunAsync(
            fixture,
            Keys,
            new FakeRecoveryContext()
        );
        Assert.Equal(1, live.Counts["read"]);
        Assert.Equal(0, live.Counts["unreadable"]);
    }

    private static FakeRecoveryContext Copy() =>
        new() { Purpose = RecoveryPurpose.Copy };

    private static string Url(string path) =>
        "http://hooks.example.com:8080/" + path;

    private static IWebhookSubscriptions Subscriptions(
        WebhookStoreFixture fixture
    ) => fixture.Services.GetRequiredService<IWebhookSubscriptions>();

    private static async Task<RecoveryStepResult> RunAsync(
        WebhookStoreFixture fixture,
        string name,
        RecoveryContext context
    )
    {
        await using AsyncServiceScope scope =
            fixture.Services.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetServices<IRecoveryStep>()
            .Single(step => step.Name == name)
            .RunAsync(context, default);
    }

    private static async Task LeaseAsync(
        WebhookStoreFixture fixture,
        TimeSpan lease
    )
    {
        long until = fixture.Clock.GetUtcNow().Add(lease).UtcTicks;
        await using WebhookStoreFixture.WebhookContext context = fixture.Open();
        await context
            .Set<WebhookDeliveryRecord>()
            .Where(row => row.Ping)
            .ExecuteUpdateAsync(update =>
                update
                    .SetProperty(row => row.State, WebhookDeliveryState.Leased)
                    .SetProperty(row => row.LeaseToken, Guid.NewGuid())
                    .SetProperty(row => row.LeaseExpiresUtcTicks, until)
            );
    }

    // The worker as a started host runs it, until past every lease.
    private static async Task DrainAsync(WebhookStoreFixture fixture)
    {
        for (int round = 0; round < 3; round++)
        {
            await fixture.PassAsync();
            await fixture.Worker().MaintainAsync(default);
            fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        }
    }

    private static Task<string> SnapshotAsync(WebhookStoreFixture fixture) =>
        fixture.ReadAsync(async context =>
        {
            var subscriptions = await context
                .Set<WebhookSubscriptionRecord>()
                .OrderBy(row => row.Id)
                .Select(row => new { row.State, row.Version })
                .ToArrayAsync();
            WebhookMessageState[] messages = await context
                .Set<WebhookMessageRecord>()
                .OrderBy(row => row.Id)
                .Select(row => row.State)
                .ToArrayAsync();
            var deliveries = await context
                .Set<WebhookDeliveryRecord>()
                .OrderBy(row => row.Id)
                .Select(row => new { row.State, row.LeaseToken })
                .ToArrayAsync();
            return string.Join(';', subscriptions.Select(row => row.ToString()))
                + string.Join(';', messages)
                + string.Join(';', deliveries.Select(row => row.ToString()));
        });
}
