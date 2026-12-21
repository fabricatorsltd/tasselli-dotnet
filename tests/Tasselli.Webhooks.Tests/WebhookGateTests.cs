using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The delivery gate of RFC 0015: the host is asked before every attempt.
public sealed class WebhookGateTests
{
    // Past the lease of a claim with the default timeout.
    private static readonly TimeSpan PastLease = TimeSpan.FromSeconds(46);

    [Fact]
    public async Task SendLetsTheAttemptLeaveAndTheCheckNamesIt()
    {
        var gate = new ScriptedGate();
        await using WebhookStoreFixture fixture = await CreateAsync(gate);
        Guid subscription = await fixture.SubscribeAsync();
        WebhookPublishResult published = await fixture.PublishAsync();
        fixture.Clock.Advance(TimeSpan.FromMinutes(3));

        await fixture.PassAsync();

        Assert.Equal(
            new WebhookDeliveryCheck(
                "tenant",
                subscription,
                published.MessageId,
                WebhookStoreFixture.Type,
                WebhookStoreFixture.Start
            ),
            Assert.Single(gate.Checks)
        );
        Assert.Single(fixture.Receiver.Requests);
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );
    }

    [Fact]
    public async Task SkipEndsTheDeliveryAndLeavesTheSubscriptionAlone()
    {
        var gate = new ScriptedGate { Decision = WebhookGateDecision.Skip };
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            gate,
            watch
        );
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();

        await fixture.PassAsync();

        Assert.Empty(fixture.Receiver.Requests);
        AssertRefused(Assert.Single(await fixture.DeliveriesAsync()));
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(WebhookSubscriptionState.Enabled, record.State);
        Assert.Null(record.PausedUntilUtcTicks);
        Assert.Null(record.FailingSinceUtcTicks);
        Assert.Equal(0, record.FailureCount);
        Assert.Empty(watch.Drafts);
        Assert.Empty(watch.Notices);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DisableEndsTheDeliveryAndDisablesTheSubscriptionWithHost(
        bool retry
    )
    {
        var gate = new ScriptedGate { Decision = WebhookGateDecision.Disable };
        using var watch = new DisableWatch();
        var commit = new FailingCommit();
        await using WebhookStoreFixture fixture = await CreateAsync(
            gate,
            watch,
            interceptors: [commit],
            retry: retry
        );
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        if (retry)
        {
            // The first commit fails, so the unit runs twice.
            commit.Arm();
        }

        await fixture.Worker().DispatchOnceAsync(default);

        Assert.False(commit.Armed);
        Assert.Empty(fixture.Receiver.Requests);
        AssertRefused(Assert.Single(await fixture.DeliveriesAsync()));
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(WebhookSubscriptionState.Disabled, record.State);
        Assert.Equal(WebhookDisableReason.Host, record.DisabledReason);
        Assert.True(record.NoticeSent);
        // As every write of the dispatcher, it does not raise the version.
        Assert.Equal(1, record.Version);
        Assert.Equal(retry ? 2 : 1, watch.Drafts.Count);
        AuditEntryDraft draft = watch.Drafts.Last();
        Assert.Equal("webhooks.subscription-auto-disabled", draft.Reason!.Code);
        Assert.Equal(subscription.ToString("D"), draft.EntityKey);
        Assert.Contains(draft.Changes, change =>
            change.Name == "disabledReason"
            && change.NewValue?.GetString() == "host"
        );
        // Not failing: the notice carries the time of the disabling.
        Assert.Equal(
            new WebhookSubscriptionNotice(
                "tenant",
                subscription,
                "http://hooks.example.com:8080",
                WebhookDisableReason.Host,
                fixture.Clock.GetUtcNow(),
                null,
                WebhookAttemptClass.Unreachable
            ),
            Assert.Single(watch.Notices)
        );
    }

    [Fact]
    public async Task DisableLocksTheSubscriptionBeforeTheDelivery()
    {
        var gate = new ScriptedGate { Decision = WebhookGateDecision.Disable };
        var writes = new WriteLog();
        await using WebhookStoreFixture fixture = await CreateAsync(
            gate,
            interceptors: [writes]
        );
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        WebhookDeliveryRecord claimed = Assert.Single(
            await fixture.Worker().ClaimAsync(default)
        );
        writes.Tables.Clear();

        await fixture.Worker().ProcessAsync(claimed);

        Assert.Equal(
            ["webhook_subscriptions", "webhook_deliveries"],
            writes.Tables
        );
    }

    [Theory]
    [InlineData("throws")]
    [InlineData("cancels")]
    [InlineData("zero")]
    [InlineData("undefined")]
    public async Task AFailedCheckSendsNothingAndIsAskedAgainAfterTheLease(
        string failure
    )
    {
        var gate = new ScriptedGate { Ask = (_, _) => Fail(failure) };
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            gate,
            watch
        );
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        long asked = fixture.Clock.GetUtcNow().UtcTicks;

        await fixture.PassAsync();

        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Leased, row.State);
        Assert.Equal(asked, row.DueUtcTicks);
        Assert.Equal(0, row.Attempts);
        Assert.Null(row.EndReason);
        // The lease spaces the checks.
        await fixture.PassAsync();
        Assert.Single(gate.Checks);
        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(WebhookSubscriptionState.Enabled, record.State);
        Assert.Null(record.PausedUntilUtcTicks);
        Assert.Equal(0, record.FailureCount);
        Assert.Empty(fixture.Receiver.Requests);
        // The log names the delivery and the type of the failure only.
        string log = string.Join('\n', watch.Lines);
        Assert.Contains(row.Id.ToString("D"), log, StringComparison.Ordinal);
        Assert.DoesNotContain("private", log, StringComparison.Ordinal);
        Assert.DoesNotContain(
            "hooks.example.com",
            log,
            StringComparison.Ordinal
        );

        gate.Ask = null;
        fixture.Clock.Advance(PastLease);
        await fixture.PassAsync();
        row = Assert.Single(await fixture.DeliveriesAsync());
        Assert.Equal(WebhookDeliveryState.Delivered, row.State);
        Assert.Equal(1, row.Attempts);
    }

    // Real time: the budget runs on the timers of the clock, which the test
    // clock does not fake.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AGateThatIgnoresItsTokenIsAbandoned(bool blocks)
    {
        using var release = new ManualResetEventSlim();
        var never = new TaskCompletionSource<WebhookGateDecision>();
        CancellationToken seen = default;
        var gate = new ScriptedGate
        {
            Ask = (_, token) =>
            {
                seen = token;
                if (blocks)
                {
                    release.Wait(
                        TimeSpan.FromSeconds(30),
                        CancellationToken.None
                    );
                }
                return new(never.Task);
            },
        };
        await using WebhookStoreFixture fixture = await CreateAsync(gate);
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        try
        {
            await fixture.PassAsync().WaitAsync(TimeSpan.FromSeconds(20));
        }
        finally
        {
            release.Set();
        }

        Assert.True(seen.IsCancellationRequested);
        Assert.Empty(fixture.Receiver.Requests);
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Leased, row.State);
        Assert.Equal(0, row.Attempts);
    }

    [Fact]
    public async Task AGateThatFailsForOneTypeLetsTheOtherTypesLeave()
    {
        var gate = new ScriptedGate
        {
            Ask = (check, _) =>
                check.Type == WebhookStoreFixture.Type
                    ? Fail("throws")
                    : new(WebhookGateDecision.Send),
        };
        await using WebhookStoreFixture fixture = await CreateAsync(gate);
        await fixture.SubscribeAsync();
        // The failing type fills the cap of the subscription, and is older.
        await fixture.PublishAsync();
        await fixture.PublishAsync();
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        WebhookPublishResult other = await fixture.PublishAsync(
            type: WebhookStoreFixture.OtherType
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await fixture.PassAsync();
        Assert.Empty(fixture.Receiver.Requests);
        Assert.Equal(2, gate.Checks.Count);

        fixture.Clock.Advance(PastLease);
        await fixture.PassAsync();

        Assert.Equal(
            other.MessageId,
            Assert.Single(fixture.Receiver.Requests).Headers["webhook-id"]
        );
    }

    [Fact]
    public async Task AFailingCheckEndsExpiredAtTheMaximumAge()
    {
        var gate = new ScriptedGate { Ask = (_, _) => Fail("throws") };
        await using WebhookStoreFixture fixture = await CreateAsync(gate);
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.PassAsync();
        fixture.Clock.Advance(TimeSpan.FromHours(72));

        await fixture.PassAsync();

        Assert.Single(gate.Checks);
        Assert.Equal(
            WebhookDeliveryEndReason.Expired,
            Assert.Single(await fixture.DeliveriesAsync()).EndReason
        );
    }

    [Theory]
    [InlineData(null, WebhookDeliveryEndReason.Attempted)]
    [InlineData(WebhookGateDecision.Skip, WebhookDeliveryEndReason.Refused)]
    [InlineData(WebhookGateDecision.Disable, WebhookDeliveryEndReason.Refused)]
    public async Task ATestIsAskedAboutAndEndsAtOnce(
        WebhookGateDecision? decision,
        WebhookDeliveryEndReason expected
    )
    {
        var gate = new ScriptedGate
        {
            Ask = (_, _) => decision is { } value ? new(value) : Fail("throws"),
        };
        await using WebhookStoreFixture fixture = await CreateAsync(gate);
        Guid subscription = await fixture.SubscribeAsync();
        await Service(fixture).SendTestAsync("tenant", subscription, default);

        await fixture.PassAsync();

        Assert.Equal("tasselli.webhook.ping", Assert.Single(gate.Checks).Type);
        Assert.Empty(fixture.Receiver.Requests);
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Failed, row.State);
        Assert.Equal(expected, row.EndReason);
        Assert.Equal(0, row.Attempts);
        Assert.Equal(
            decision == WebhookGateDecision.Disable
                ? WebhookSubscriptionState.Disabled
                : WebhookSubscriptionState.Enabled,
            (await fixture.SubscriptionAsync(subscription)).State
        );
        // It does not hold the next test.
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await Service(fixture).SendTestAsync("tenant", subscription, default);
    }

    [Fact]
    public async Task DisableOnADisabledSubscriptionOnlyRefusesTheTest()
    {
        var gate = new ScriptedGate { Decision = WebhookGateDecision.Disable };
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            gate,
            watch
        );
        Guid subscription = await fixture.SubscribeAsync();
        await Service(fixture)
            .SetEnabledAsync("tenant", subscription, false, 1, default);
        await Service(fixture).SendTestAsync("tenant", subscription, default);

        await fixture.PassAsync();

        AssertRefused(Assert.Single(await fixture.DeliveriesAsync()));
        Assert.Equal(
            WebhookDisableReason.Person,
            (await fixture.SubscriptionAsync(subscription)).DisabledReason
        );
        Assert.DoesNotContain(watch.Drafts, draft =>
            draft.Reason!.Code == "webhooks.subscription-auto-disabled"
        );
        Assert.Empty(watch.Notices);
    }

    [Fact]
    public async Task ARetryAndARedeliveryAreAskedAboutAgain()
    {
        var gate = new ScriptedGate();
        await using WebhookStoreFixture fixture = await CreateAsync(gate);
        fixture.Receiver.Answer = _ => new ReceiverAnswer(500);
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.PassAsync();
        gate.Decision = WebhookGateDecision.Skip;
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        await fixture.PassAsync();

        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryEndReason.Refused, row.EndReason);
        Assert.Equal(1, row.Attempts);
        Assert.Single(fixture.Receiver.Requests);

        gate.Decision = WebhookGateDecision.Send;
        fixture.Receiver.Answer = _ => new ReceiverAnswer(200);
        await Service(fixture).RedeliverAsync("tenant", row.Id, default);
        await fixture.PassAsync();

        Assert.Equal(3, gate.Checks.Count);
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );
    }

    [Fact]
    public async Task ADisableThatFindsAnotherVersionChangesNothingAndIsAskedAgain()
    {
        var gate = new ScriptedGate();
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            gate,
            watch
        );
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        gate.Ask = async (_, token) =>
        {
            // A person enables it while the gate decides.
            await Service(fixture)
                .SetEnabledAsync("tenant", subscription, true, 1, token);
            return WebhookGateDecision.Disable;
        };

        await fixture.PassAsync();

        WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
            subscription
        );
        Assert.Equal(WebhookSubscriptionState.Enabled, record.State);
        Assert.False(record.NoticeSent);
        WebhookDeliveryRecord row = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Leased, row.State);
        Assert.Empty(watch.Notices);

        gate.Ask = null;
        fixture.Clock.Advance(PastLease);
        await fixture.PassAsync();
        Assert.Equal(2, gate.Checks.Count);
        Assert.Single(fixture.Receiver.Requests);
    }

    [Fact]
    public async Task ADisableWhoseLeaseIsGoneLeavesTheSubscriptionEnabled()
    {
        var gate = new ScriptedGate();
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            gate,
            watch
        );
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        gate.Ask = async (_, _) =>
        {
            await TakeLeaseAsync(fixture);
            return WebhookGateDecision.Disable;
        };

        await fixture.PassAsync();

        Assert.Equal(
            WebhookSubscriptionState.Enabled,
            (await fixture.SubscriptionAsync(subscription)).State
        );
        Assert.Equal(
            WebhookDeliveryState.Leased,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );
        Assert.Empty(watch.Drafts);
        Assert.Empty(watch.Notices);
    }

    [Fact]
    public async Task HostShutdownWaitsForTheCheckAndRefusesNothing()
    {
        var gate = new ScriptedGate();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        var asked = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        gate.Ask = async (_, token) =>
        {
            asked.SetResult();
            await release.Task.WaitAsync(token);
            return WebhookGateDecision.Send;
        };
        using IHost host = fixture.BuildHost(
            store: options =>
                options.PollInterval = TimeSpan.FromMilliseconds(10),
            extra: services => services.AddSingleton<IWebhookDeliveryGate>(gate)
        );
        await host.StartAsync();
        await asked.Task.WaitAsync(TimeSpan.FromSeconds(30));

        Task stop = host.StopAsync();
        await Task.Delay(200);
        Assert.False(stop.IsCompleted);
        release.SetResult();
        await stop.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Single(fixture.Receiver.Requests);
        Assert.Equal(
            WebhookDeliveryState.Delivered,
            Assert.Single(await fixture.DeliveriesAsync()).State
        );
    }

    [Fact]
    public Task ADisableRacingAnEnableByAPersonLeavesItEnabled() =>
        RaceEnableAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerADisableRacingAnEnableByAPersonLeavesItEnabled() =>
        RaceEnableAsync(true);

    [Fact]
    public Task TwoDeliveriesThatDisableAtOnceDisableAndTellOnce() =>
        RaceDisableAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTwoDeliveriesThatDisableAtOnceDisableAndTellOnce() =>
        RaceDisableAsync(true);

    internal static IWebhookSubscriptions Service(
        WebhookStoreFixture fixture
    ) => fixture.Services.GetRequiredService<IWebhookSubscriptions>();

    // Another node takes the row over: this one's lease is gone.
    internal static Task<int> TakeLeaseAsync(WebhookStoreFixture fixture) =>
        fixture.ReadAsync(context =>
            context
                .Set<WebhookDeliveryRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.LeaseToken,
                        (Guid?)Guid.NewGuid()
                    )
                )
        );

    private static ValueTask<WebhookGateDecision> Fail(string failure) =>
        failure switch
        {
            "throws" => throw new InvalidOperationException("private detail"),
            "cancels" => ValueTask.FromException<WebhookGateDecision>(
                new OperationCanceledException("private detail")
            ),
            "zero" => default,
            _ => new((WebhookGateDecision)9),
        };

    private static void AssertRefused(WebhookDeliveryRecord row)
    {
        Assert.Equal(WebhookDeliveryState.Failed, row.State);
        Assert.Equal(WebhookDeliveryEndReason.Refused, row.EndReason);
        Assert.Equal(0, row.Attempts);
        Assert.NotNull(row.CompletedUtcTicks);
        Assert.Null(row.LeaseToken);
        Assert.Null(row.LeaseExpiresUtcTicks);
        Assert.Null(row.LastClass);
    }

    private static Task<WebhookStoreFixture> CreateAsync(
        ScriptedGate gate,
        DisableWatch? watch = null,
        bool server = false,
        IInterceptor[]? interceptors = null,
        bool retry = false
    ) =>
        WebhookStoreFixture.CreateAsync(
            server,
            extra: services =>
            {
                services.AddSingleton<IWebhookDeliveryGate>(gate);
                watch?.Register(services);
            },
            interceptors: interceptors,
            retry: retry
        );

    // Whoever commits first, the person's enable holds: either the disable
    // finds another version, or the enable follows it.
    private static async Task RaceEnableAsync(bool server)
    {
        var gate = new ScriptedGate();
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            gate,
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
            gate.Ask = (_, _) =>
            {
                enable = Task.Run(() =>
                    Service(fixture)
                        .SetEnabledAsync(scope, subscription, true, 1, default)
                );
                return new(WebhookGateDecision.Disable);
            };
            int before = watch.Notices.Count;

            await fixture.Worker().ProcessAsync(claimed);
            await enable!;

            WebhookSubscriptionRecord record = await fixture.SubscriptionAsync(
                subscription
            );
            Assert.Equal(WebhookSubscriptionState.Enabled, record.State);
            Assert.Null(record.DisabledReason);
            Assert.Equal(2, record.Version);
            WebhookDeliveryRecord row = (
                await fixture.DeliveriesAsync()
            ).Single(item => item.Id == claimed.Id);
            bool disabled = row.State == WebhookDeliveryState.Failed;
            Assert.Equal(
                disabled ? WebhookDeliveryEndReason.Refused : null,
                row.EndReason
            );
            Assert.Equal(disabled ? 1 : 0, watch.Notices.Count - before);
        }
        Assert.Empty(fixture.Receiver.Requests);
    }

    private static async Task RaceDisableAsync(bool server)
    {
        using var both = new Barrier(2);
        var gate = new ScriptedGate
        {
            Ask = (_, token) =>
            {
                both.SignalAndWait(TimeSpan.FromSeconds(4), token);
                return new(WebhookGateDecision.Disable);
            },
        };
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            gate,
            watch,
            server
        );
        Guid subscription = await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.PublishAsync();

        await fixture.PassAsync();

        Assert.Equal(
            WebhookDisableReason.Host,
            (await fixture.SubscriptionAsync(subscription)).DisabledReason
        );
        Assert.Single(watch.Drafts);
        Assert.Single(watch.Notices);
        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        Assert.Single(rows, row =>
            row.EndReason == WebhookDeliveryEndReason.Refused
        );
        Assert.Single(rows, row => row.State == WebhookDeliveryState.Leased);
        // The other one ends with its subscription, as for every disable.
        fixture.Clock.Advance(PastLease);
        await fixture.Worker().MaintainAsync(default);
        Assert.Single(await fixture.DeliveriesAsync(), row =>
            row.EndReason == WebhookDeliveryEndReason.Disabled
        );
        Assert.Empty(fixture.Receiver.Requests);
    }

    // The table each update of a context names, in order.
    private sealed class WriteLog : DbCommandInterceptor
    {
        public List<string> Tables { get; } = [];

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

// Answers Decision, or what Ask answers, and keeps every check.
internal sealed class ScriptedGate : IWebhookDeliveryGate
{
    public ConcurrentQueue<WebhookDeliveryCheck> Checks { get; } = new();

    public WebhookGateDecision Decision { get; set; } =
        WebhookGateDecision.Send;

    public Func<
        WebhookDeliveryCheck,
        CancellationToken,
        ValueTask<WebhookGateDecision>
    >? Ask { get; set; }

    public ValueTask<WebhookGateDecision> CheckAsync(
        WebhookDeliveryCheck check,
        CancellationToken cancellationToken
    )
    {
        Checks.Enqueue(check);
        return Ask is { } ask ? ask(check, cancellationToken) : new(Decision);
    }
}

// What a disable leaves outside the tables: the audit drafts, the notices of
// the observer and the log.
internal sealed class DisableWatch
    : IAuditTrail,
        IWebhookSubscriptionObserver,
        ILoggerProvider,
        ILogger
{
    public ConcurrentQueue<AuditEntryDraft> Drafts { get; } = new();

    public ConcurrentQueue<WebhookSubscriptionNotice> Notices { get; } = new();

    public ConcurrentQueue<string> Lines { get; } = new();

    public void Register(IServiceCollection services) =>
        services
            .AddSingleton<IAuditTrail>(this)
            .AddSingleton<IWebhookSubscriptionObserver>(this)
            .AddSingleton<ILoggerProvider>(this);

    public ValueTask AppendAsync(
        DbContext context,
        AuditEntryDraft draft,
        CancellationToken cancellationToken
    )
    {
        Drafts.Enqueue(draft);
        return ValueTask.CompletedTask;
    }

    public Task FailingAsync(
        WebhookSubscriptionNotice notice,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;

    public Task DisabledAsync(
        WebhookSubscriptionNotice notice,
        CancellationToken cancellationToken
    )
    {
        Notices.Enqueue(notice);
        return Task.CompletedTask;
    }

    public ILogger CreateLogger(string categoryName) => this;

    public void Dispose() { }

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter
    ) => Lines.Enqueue(formatter(state, exception) + exception);
}
