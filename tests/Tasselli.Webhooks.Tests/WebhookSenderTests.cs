using System.Diagnostics;
using System.Net;
using System.Text;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.Net;
using Tasselli.Kernel.Webhooks;
using Tasselli.Webhooks;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookSenderTests
{
    private static readonly byte[] Key = Convert.FromBase64String(
        StandardWebhookSigner.GenerateSecret()["whsec_".Length..]
    );

    [Fact]
    public async Task ADeliveredPostIsSignedWithTheStandardHeaders()
    {
        using var receiver = new WebhookTestReceiver(null);
        using WebhookSender sender = Sender(receiver, out _);
        byte[] body = Encoding.UTF8.GetBytes("{\"type\":\"a.b\"}");
        WebhookSendOutcome outcome = await sender.SendAsync(
            Send(body, [Key]),
            default
        );
        Assert.Equal(WebhookAttemptClass.Delivered, outcome.Class);
        Assert.Equal(200, outcome.StatusCode);
        Assert.NotNull(outcome.DurationMilliseconds);
        Assert.True(receiver.Requests.TryPeek(out ReceivedWebhook? seen));
        Assert.Equal("msg_abc", seen.Headers["webhook-id"]);
        Assert.Equal("application/json", seen.Headers["content-type"]);
        Assert.Equal("Tasselli-Webhooks", seen.Headers["user-agent"]);
        Assert.Equal(body, seen.Body);
        Assert.Equal(
            WebhookVerification.Valid,
            StandardWebhookSigner.Verify(
                [Key],
                seen.Headers["webhook-id"],
                seen.Headers["webhook-timestamp"],
                seen.Body,
                seen.Headers["webhook-signature"],
                DateTimeOffset.UtcNow,
                TimeSpan.FromMinutes(5)
            )
        );
    }

    [Fact]
    public async Task ADeliveryCarriesOnlyItsOwnHeadersWhileTracesAreRecorded()
    {
        using var listener = new ActivityListener
        {
            ShouldListenTo = _ => true,
            Sample = (ref _) => ActivitySamplingResult.AllDataAndRecorded,
        };
        ActivitySource.AddActivityListener(listener);
        using var source = new ActivitySource("Tasselli.Webhooks.Tests.Trace");
        using Activity? parent = source.StartActivity("host-request");
        Assert.NotNull(parent);
        parent.AddBaggage("tenant", "private-value");
        using var receiver = new WebhookTestReceiver(null);
        using WebhookSender sender = Sender(receiver, out _);
        await sender.SendAsync(Send([1, 2], [Key]), default);
        Assert.True(receiver.Requests.TryPeek(out ReceivedWebhook? seen));
        Assert.Equal(
            [
                "content-length",
                "content-type",
                "host",
                "user-agent",
                "webhook-id",
                "webhook-signature",
                "webhook-timestamp",
            ],
            seen.Headers.Keys.Order(StringComparer.OrdinalIgnoreCase),
            StringComparer.OrdinalIgnoreCase
        );
    }

    [Fact]
    public async Task EveryLiveSecretSigns()
    {
        using var receiver = new WebhookTestReceiver(null);
        using WebhookSender sender = Sender(receiver, out _);
        byte[] second = Convert.FromBase64String(
            StandardWebhookSigner.GenerateSecret()["whsec_".Length..]
        );
        await sender.SendAsync(Send([1, 2], [Key, second]), default);
        Assert.True(receiver.Requests.TryPeek(out ReceivedWebhook? seen));
        string[] signatures = seen.Headers["webhook-signature"].Split(' ');
        Assert.Equal(2, signatures.Length);
    }

    [Theory]
    [InlineData(204, WebhookAttemptClass.Delivered)]
    [InlineData(410, WebhookAttemptClass.Gone)]
    [InlineData(400, WebhookAttemptClass.Status)]
    [InlineData(401, WebhookAttemptClass.Status)]
    [InlineData(404, WebhookAttemptClass.Status)]
    [InlineData(500, WebhookAttemptClass.Status)]
    [InlineData(302, WebhookAttemptClass.Status)]
    public async Task EveryStatusHasOneClass(
        int status,
        WebhookAttemptClass expected
    )
    {
        using var receiver = new WebhookTestReceiver(_ => new ReceiverAnswer(
            status,
            Location: "https://other.example.com/"
        ));
        using WebhookSender sender = Sender(
            receiver,
            out WebhookTestNetwork network
        );
        WebhookSendOutcome outcome = await sender.SendAsync(
            Send([1], [Key]),
            default
        );
        Assert.Equal(expected, outcome.Class);
        Assert.Equal(status, outcome.StatusCode);
        // A redirect is never followed: one request, one resolution of the name.
        Assert.Single(receiver.Requests);
        Assert.Single(network.Connects);
    }

    [Fact]
    public async Task RetryAfterIsReadFromANonSuccessAnswer()
    {
        using var receiver = new WebhookTestReceiver(_ => new ReceiverAnswer(
            503,
            RetryAfter: "120"
        ));
        using WebhookSender sender = Sender(receiver, out _);
        WebhookSendOutcome outcome = await sender.SendAsync(
            Send([1], [Key]),
            default
        );
        Assert.Equal(TimeSpan.FromSeconds(120), outcome.RetryAfter);
    }

    [Fact]
    public async Task ASlowReceiverIsATimeoutWithADuration()
    {
        using var receiver = new WebhookTestReceiver(_ => new ReceiverAnswer(
            200,
            Delay: TimeSpan.FromSeconds(5)
        ));
        using WebhookSender sender = Sender(receiver, out _, options =>
            options.Timeout = TimeSpan.FromSeconds(1)
        );
        WebhookSendOutcome outcome = await sender.SendAsync(
            Send([1], [Key]),
            default
        );
        Assert.Equal(WebhookAttemptClass.Timeout, outcome.Class);
        Assert.NotNull(outcome.DurationMilliseconds);
    }

    [Theory]
    [InlineData("10.0.0.5")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("::1")]
    public async Task ANonPublicAddressIsUnreachableWithNoDurationAndNoConnect(
        string address
    )
    {
        using var receiver = new WebhookTestReceiver(null);
        using WebhookSender sender = Sender(
            receiver,
            out WebhookTestNetwork network
        );
        network.Names["hooks.example.com"] = [IPAddress.Parse(address)];
        WebhookSendOutcome outcome = await sender.SendAsync(
            Send([1], [Key]),
            default
        );
        Assert.Equal(WebhookAttemptClass.Unreachable, outcome.Class);
        Assert.Null(outcome.DurationMilliseconds);
        Assert.Null(outcome.StatusCode);
        Assert.Equal(GuardedRefusal.NonPublicAddress, outcome.Refusal);
        Assert.Empty(network.Connects);
        Assert.Empty(receiver.Requests);
    }

    [Theory]
    [InlineData("1.2.3.4", false)]
    [InlineData("::ffff:1.2.3.4", false)]
    [InlineData("2606:2800:220:1::1", true)]
    public async Task ADeniedAddressIsRefusedAsANonPublicOne(
        string address,
        bool byCallback
    )
    {
        using var receiver = new WebhookTestReceiver(null);
        using WebhookSender sender = Sender(
            receiver,
            out WebhookTestNetwork network,
            options =>
            {
                options.DeniedNetworks = [IPNetwork.Parse("1.2.3.0/24")];
                if (byCallback)
                {
                    options.DenyAddress = candidate =>
                        candidate.Equals(IPAddress.Parse(address));
                }
            }
        );
        network.Names["hooks.example.com"] =
        [
            WebhookTestNetwork.PublicAddress,
            IPAddress.Parse(address),
        ];
        WebhookSendOutcome outcome = await sender.SendAsync(
            Send([1], [Key]),
            default
        );
        Assert.Equal(WebhookAttemptClass.Unreachable, outcome.Class);
        Assert.Null(outcome.DurationMilliseconds);
        Assert.Null(outcome.StatusCode);
        Assert.Equal(GuardedRefusal.NonPublicAddress, outcome.Refusal);
        Assert.Empty(network.Connects);
        Assert.Empty(receiver.Requests);
    }

    [Fact]
    public async Task ANameThatDoesNotResolveIsUnreachableToo()
    {
        using var receiver = new WebhookTestReceiver(null);
        using WebhookSender sender = Sender(
            receiver,
            out WebhookTestNetwork network
        );
        network.Names.Clear();
        WebhookSendOutcome outcome = await sender.SendAsync(
            Send([1], [Key]),
            default
        );
        Assert.Equal(WebhookAttemptClass.Unreachable, outcome.Class);
        Assert.Null(outcome.DurationMilliseconds);
    }

    [Fact]
    public async Task APortOutsideTheListIsRefusedBeforeTheNetwork()
    {
        using var receiver = new WebhookTestReceiver(null);
        using WebhookSender sender = Sender(
            receiver,
            out WebhookTestNetwork network,
            options => options.AllowedPorts = [443, 8443]
        );
        WebhookSendOutcome outcome = await sender.SendAsync(
            Send([1], [Key]),
            default
        );
        Assert.Equal(WebhookAttemptClass.Unreachable, outcome.Class);
        Assert.Equal(GuardedRefusal.Url, outcome.Refusal);
        Assert.Empty(network.Connects);
    }

    [Fact]
    public async Task TheDestinationCallbackSeesTheScopeAndTheSubscription()
    {
        using var receiver = new WebhookTestReceiver(null);
        WebhookDestination? seen = null;
        using WebhookSender sender = Sender(receiver, out _, options =>
            options.AllowedDestinations = (destination, _) =>
            {
                seen = destination;
                return ValueTask.FromResult(true);
            }
        );
        WebhookSend send = Send([1], [Key]);
        await sender.SendAsync(send, default);
        Assert.Equal("tenant", seen!.Scope);
        Assert.Equal(send.SubscriptionId, seen.SubscriptionId);
        // A callback that refuses ends the request before the network.
        using WebhookSender refusing = Sender(
            receiver,
            out WebhookTestNetwork network,
            options =>
                options.AllowedDestinations = (_, _) =>
                    ValueTask.FromResult(false)
        );
        WebhookSendOutcome outcome = await refusing.SendAsync(send, default);
        Assert.Equal(WebhookAttemptClass.Unreachable, outcome.Class);
        Assert.Equal(GuardedRefusal.NotAllowed, outcome.Refusal);
        Assert.Empty(network.Connects);
    }

    [Fact]
    public async Task TheExcerptIsOffByDefaultAndBoundedWhenOn()
    {
        string body = new('x', 600);
        using var receiver = new WebhookTestReceiver(_ => new ReceiverAnswer(
            500,
            body + "\u0001"
        ));
        using WebhookSender plain = Sender(receiver, out _);
        Assert.Null((await plain.SendAsync(Send([1], [Key]), default)).Excerpt);
        using WebhookSender stored = Sender(receiver, out _, options =>
            options.StoreResponseExcerpt = true
        );
        WebhookSendOutcome outcome = await stored.SendAsync(
            Send([1], [Key]),
            default
        );
        Assert.Equal(256, outcome.Excerpt!.Length);
    }

    private static WebhookSend Send(byte[] body, byte[][] keys) =>
        new(
            "tenant",
            Guid.NewGuid(),
            new Uri("http://hooks.example.com:8080/in?token=abc"),
            "msg_abc",
            body,
            keys
        );

    private static WebhookSender Sender(
        WebhookTestReceiver receiver,
        out WebhookTestNetwork network,
        Action<WebhookOptions>? configure = null
    )
    {
        network = new WebhookTestNetwork(receiver);
        network.Names["hooks.example.com"] = [WebhookTestNetwork.PublicAddress];
        var options = new WebhookOptions
        {
            RequireHttps = false,
            AllowedPorts = [],
        };
        configure?.Invoke(options);
        return new WebhookSender(
            Options.Create(options),
            network,
            TimeProvider.System
        );
    }
}
