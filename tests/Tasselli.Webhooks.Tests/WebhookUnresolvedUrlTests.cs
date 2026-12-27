using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// ResolveNamesAtUrlCheck off: the URL check resolves no name and keeps every
// other rule, and a delivery refuses the address the check did not see.
public sealed class WebhookUnresolvedUrlTests
{
    [Fact]
    public async Task ANameIsNotResolvedAndEveryOtherRuleStays()
    {
        var asked = new List<string>();
        var checker = new WebhookUrlChecker(
            Options.Create(
                new WebhookOptions
                {
                    ResolveNamesAtUrlCheck = false,
                    DeniedNetworks = [IPNetwork.Parse("1.2.3.0/24")],
                    DenyAddress = address =>
                        address.Equals(IPAddress.Parse("4.4.4.4")),
                    AllowedDestinations = (destination, _) =>
                    {
                        asked.Add(destination.Url.Host);
                        return ValueTask.FromResult(
                            destination.Url.Host != "refused.example.com"
                        );
                    },
                }
            ),
            new NoDns()
        );

        Assert.True(await Check("https://hooks.example.com/a"));
        Assert.True(await Check("https://93.184.216.34/a"));
        Assert.False(await Check("https://refused.example.com/a"));
        Assert.Equal(
            ["hooks.example.com", "93.184.216.34", "refused.example.com"],
            asked
        );
        foreach (
            string url in new[]
            {
                "http://hooks.example.com/a",
                "https://hooks.example.com:9000/a",
                "https://user:pw@hooks.example.com/a",
                "https://hooks.example.com/a#frag",
                "https://intranet/a",
                "https://localhost/a",
                "https://billing.internal/a",
                "https://printer.local/a",
                "https://127.0.0.1/a",
                "https://10.1.2.3/a",
                "https://[::1]/a",
                "https://1.2.3.4/a",
                "https://4.4.4.4/a",
            }
        )
        {
            Assert.False(await Check(url), url);
        }
        Assert.Equal(3, asked.Count);

        Task<bool> Check(string url) =>
            checker.IsAcceptableAsync("tenant", null, new Uri(url), default);
    }

    [Fact]
    public async Task ByDefaultANameThatDoesNotResolveIsRefused()
    {
        var checker = new WebhookUrlChecker(
            Options.Create(new WebhookOptions()),
            new NoDns()
        );

        Assert.False(
            await checker.IsAcceptableAsync(
                "tenant",
                null,
                new Uri("https://hooks.example.com/a"),
                default
            )
        );
    }

    [Theory]
    [InlineData("10.0.0.5")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("1.2.3.4")]
    [InlineData("93.184.216.34", "10.0.0.5")]
    public async Task ARefusedAddressIsAcceptedAtCreateAndNeverReached(
        params string[] addresses
    )
    {
        var signals = new CapturedSignals();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                configure: options =>
                {
                    options.ResolveNamesAtUrlCheck = false;
                    options.DeniedNetworks = [IPNetwork.Parse("1.2.3.0/24")];
                },
                extra: services =>
                    services.AddSingleton<ISecuritySignalWriter>(signals)
            );
        fixture.Network.Names["inside.example.com"] =
        [
            .. addresses.Select(IPAddress.Parse),
        ];
        IWebhookSubscriptions service = WebhookGateTests.Service(fixture);

        (WebhookSubscription created, _) = await service.CreateAsync(
            "tenant",
            Request("inside.example.com"),
            default
        );
        // A changed URL is checked in the same way.
        (WebhookSubscription moved, _) = await service.CreateAsync(
            "tenant",
            Request("hooks.example.com"),
            default
        );
        await service.UpdateAsync(
            "tenant",
            moved.Id,
            Request("inside.example.com"),
            moved.Version,
            default
        );
        Assert.Equal(0, fixture.Network.Resolutions);

        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await fixture.PublishAsync();
        Assert.Equal((1, 2), await fixture.PassAsync());

        WebhookAttemptRecord[] attempts = await fixture.ReadAsync(context =>
            context.Set<WebhookAttemptRecord>().AsNoTracking().ToArrayAsync()
        );
        Assert.Equal(2, attempts.Length);
        Assert.All(attempts, attempt =>
            Assert.Equal(WebhookAttemptClass.Unreachable, attempt.Class)
        );
        Assert.True(fixture.Network.Resolutions > 0);
        Assert.Empty(fixture.Network.Connects);
        Assert.Empty(fixture.Receiver.Requests);
        Assert.Equal(2, signals.Written.Count);
        Assert.All(signals.Written, signal =>
            Assert.Equal("tasselli.webhook.address-refused", signal.Rule)
        );
        Assert.Contains(signals.Written, signal =>
            signal.Detail!.Contains(
                created.Id.ToString("D"),
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task TheChallengeOfAWrongNameLeavesTheSubscriptionUnverified()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(configure: options =>
            {
                options.ResolveNamesAtUrlCheck = false;
                options.VerifyEndpoints = true;
            });
        IWebhookSubscriptions service = WebhookGateTests.Service(fixture);
        (WebhookSubscription created, _) = await service.CreateAsync(
            "tenant",
            Request("missing.example.com"),
            default
        );
        await fixture
            .Services.GetRequiredService<IWebhookVerification>()
            .SendChallengeAsync("tenant", created.Id, default);
        await fixture.PassAsync();

        WebhookDeliveryRecord challenge = Assert.Single(
            await fixture.DeliveriesAsync()
        );
        Assert.Equal(WebhookDeliveryState.Failed, challenge.State);
        Assert.Equal(WebhookDeliveryEndReason.Attempted, challenge.EndReason);
        Assert.Equal(WebhookAttemptClass.Unreachable, challenge.LastClass);
        Assert.Equal(
            WebhookSubscriptionState.Unverified,
            (await fixture.SubscriptionAsync(created.Id)).State
        );

        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await fixture.PublishAsync();
        Assert.Equal((1, 0), await fixture.PassAsync());
        Assert.Single(await fixture.DeliveriesAsync());
    }

    [Fact]
    public async Task ANameWithoutAnAnswerIsRefusedAfterFiveSeconds()
    {
        var clock = new DueClock();
        var checker = new WebhookUrlChecker(
            Options.Create(new WebhookOptions()),
            new SilentDns(),
            clock
        );

        Assert.False(
            await checker
                .IsAcceptableAsync(
                    "tenant",
                    null,
                    new Uri("https://hooks.example.com/a"),
                    default
                )
                .WaitAsync(TimeSpan.FromSeconds(30))
        );

        Assert.Equal([TimeSpan.FromSeconds(5)], clock.Waits);
    }

    private static WebhookSubscriptionRequest Request(string host) =>
        new(new Uri("http://" + host + ":8080/in"), []) { AllTypes = true };

    // A process without DNS.
    private sealed class NoDns : IWebhookNameResolver
    {
        public Task<IPAddress[]> ResolveAsync(
            string host,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("No name is resolved here.");
    }

    // A resolver that never answers and does not hear a cancellation.
    private sealed class SilentDns : IWebhookNameResolver
    {
        public Task<IPAddress[]> ResolveAsync(
            string host,
            CancellationToken cancellationToken
        ) => new TaskCompletionSource<IPAddress[]>().Task;
    }

    // Every wait is over at once.
    private sealed class DueClock : TimeProvider
    {
        public List<TimeSpan> Waits { get; } = [];

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            Waits.Add(dueTime);
            return base.CreateTimer(callback, state, TimeSpan.Zero, period);
        }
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
