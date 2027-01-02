using System.Buffers.Text;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Push.Tests;

public sealed class ApplePushTests
{
    [Fact]
    public async Task Apple_gets_the_headers_the_payload_and_a_signed_token()
    {
        await using PushHost host = await PushHost.StartAsync();
        // A trace of the caller stays here.
        using var trace = new Activity("caller");
        trace.Start();

        PushResult result = await host.SendAsync(
            With(host.Apple(), collapseId: "order-1")
        );

        Assert.Equal(new PushResult(PushOutcome.Sent), result);
        Received push = Assert.Single(host.Providers.Sends);
        Assert.Equal("HTTP/2", push.Protocol);
        Assert.Equal($"/3/device/{host.AppleToken}", push.Path);
        Assert.Equal("""{"aps":{"alert":"hello"},"n":1}""", push.Body);
        Assert.Equal("alert", push.Headers["apns-push-type"]);
        Assert.Equal(PushHost.BundleId, push.Headers["apns-topic"]);
        Assert.Equal("10", push.Headers["apns-priority"]);
        Assert.Equal("order-1", push.Headers["apns-collapse-id"]);
        Assert.Equal(
            (host.Clock.Now.ToUnixTimeSeconds() + 60).ToString(
                CultureInfo.InvariantCulture
            ),
            push.Headers["apns-expiration"]
        );
        Assert.DoesNotContain("traceparent", push.Headers.Keys);

        string[] parts = push.Bearer.Split('.');
        Assert.Equal(
            $$"""{"alg":"ES256","kid":"{{PushHost.KeyId}}"}""",
            Decode(parts[0])
        );
        Assert.Equal(
            $$"""{"iss":"{{PushHost.TeamId}}","iat":{{host.Clock.Now.ToUnixTimeSeconds()}}}""",
            Decode(parts[1])
        );
        byte[] signature = Base64Url.DecodeFromChars(parts[2]);
        Assert.Equal(64, signature.Length);
        Assert.True(
            host.AppleKey.VerifyData(
                Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"),
                signature,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation
            )
        );
    }

    [Fact]
    public async Task A_call_push_goes_to_the_voip_topic_of_an_app_that_allows_it()
    {
        await using PushHost host = await PushHost.StartAsync(
            (h, options) => options.Apps["calls"] = h.App(allowCallPush: true)
        );

        await host.SendAsync(With(host.Apple(), "calls", PushKind.Call));

        Received push = Assert.Single(host.Providers.Sends);
        Assert.Equal("voip", push.Headers["apns-push-type"]);
        Assert.Equal($"{PushHost.BundleId}.voip", push.Headers["apns-topic"]);
        Assert.Equal("10", push.Headers["apns-priority"]);
    }

    [Fact]
    public async Task A_background_push_has_the_type_and_the_priority_Apple_wants()
    {
        await using PushHost host = await PushHost.StartAsync();

        await host.SendAsync(With(host.Apple(), kind: PushKind.Background));

        Received push = Assert.Single(host.Providers.Sends);
        Assert.Equal("background", push.Headers["apns-push-type"]);
        Assert.Equal(PushHost.BundleId, push.Headers["apns-topic"]);
        Assert.Equal("5", push.Headers["apns-priority"]);
        Assert.Equal("0", push.Headers["apns-expiration"]);
    }

    [Fact]
    public async Task A_call_push_is_refused_without_the_right()
    {
        await using PushHost host = await PushHost.StartAsync();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.SendAsync(With(host.Apple(), kind: PushKind.Call))
        );

        Assert.Empty(host.Providers.Sends);
    }

    [Theory]
    [InlineData(410, "Unregistered", PushOutcome.Gone)]
    [InlineData(410, "ExpiredToken", PushOutcome.Gone)]
    [InlineData(400, "BadDeviceToken", PushOutcome.Rejected)]
    [InlineData(400, "DeviceTokenNotForTopic", PushOutcome.Failed)]
    [InlineData(400, "BadTopic", PushOutcome.Failed)]
    [InlineData(403, "InvalidProviderToken", PushOutcome.Failed)]
    [InlineData(413, "PayloadTooLarge", PushOutcome.Failed)]
    [InlineData(429, "TooManyRequests", PushOutcome.Limited)]
    [InlineData(429, "TooManyProviderTokenUpdates", PushOutcome.Failed)]
    public async Task What_Apple_answers_becomes_an_outcome_without_a_retry(
        int status,
        string reason,
        PushOutcome outcome
    )
    {
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnSend = (_, _) =>
            Task.FromResult(
                Answer.Apple(status, reason) with
                {
                    RetryAfter = "9",
                }
            );

        PushResult result = await host.SendAsync(host.Apple());

        Assert.Equal(
            new PushResult(
                outcome,
                reason,
                outcome == PushOutcome.Limited ? TimeSpan.FromSeconds(9) : null
            ),
            result
        );
        Assert.Single(host.Providers.Sends);
    }

    [Fact]
    public async Task An_answer_with_broken_text_is_still_an_answer()
    {
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnSend = (number, _) =>
            Task.FromResult(
                number == 1
                    ? new Answer(502, """{"reason":"\ud800"}""")
                    : Answer.Ok
            );

        Assert.Equal(
            PushOutcome.Sent,
            (await host.SendAsync(host.Apple())).Outcome
        );
    }

    [Theory]
    [InlineData(503, 200, PushOutcome.Sent)]
    [InlineData(null, 200, PushOutcome.Sent)]
    [InlineData(500, 503, PushOutcome.Failed)]
    [InlineData(null, null, PushOutcome.Failed)]
    public async Task A_server_error_or_a_broken_connection_is_tried_once_more(
        int? first,
        int? second,
        PushOutcome outcome
    )
    {
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnSend = (number, _) =>
            Task.FromResult(new Answer(number == 1 ? first : second));

        PushResult result = await host.SendAsync(host.Apple());

        Assert.Equal(outcome, result.Outcome);
        Assert.Equal(2, host.Providers.Sends.Count);
    }

    [Fact]
    public async Task The_provider_token_is_kept_for_forty_minutes_and_shared_by_a_key()
    {
        await using PushHost host = await PushHost.StartAsync(
            (h, options) => options.Apps["other"] = h.App()
        );

        await host.SendAsync(host.Apple());
        host.Clock.Advance(TimeSpan.FromMinutes(39));
        await host.SendAsync(With(host.Apple(), "other"));
        await host.SendAsync(
            host.Apple(() =>
                PushTarget.ForApple("abcd", ApplePushEnvironment.Development)
            )
        );
        host.Clock.Advance(TimeSpan.FromMinutes(1));
        await host.SendAsync(host.Apple());

        string[] tokens = [.. host.Providers.Sends.Select(x => x.Bearer)];
        Assert.Equal(tokens[0], tokens[1]);
        Assert.Equal(tokens[0], tokens[2]);
        Assert.NotEqual(tokens[2], tokens[3]);
    }

    [Theory]
    [InlineData(19, 1)]
    [InlineData(20, 2)]
    public async Task A_refused_provider_token_is_signed_again_only_after_twenty_minutes(
        int age,
        int attempts
    )
    {
        await using PushHost host = await PushHost.StartAsync();
        await host.SendAsync(host.Apple());
        host.Clock.Advance(TimeSpan.FromMinutes(age));
        host.Providers.OnSend = (_, _) =>
            Task.FromResult(Answer.Apple(403, "ExpiredProviderToken"));

        PushResult result = await host.SendAsync(host.Apple());

        Assert.Equal(
            new PushResult(PushOutcome.Failed, "ExpiredProviderToken"),
            result
        );
        Assert.Equal(1 + attempts, host.Providers.Sends.Count);
        Assert.Equal(
            attempts,
            host.Providers.Sends.Skip(1)
                .Select(x => x.Bearer)
                .Distinct()
                .Count()
        );
    }

    [Fact]
    public async Task A_refused_token_that_was_already_replaced_is_retried_with_the_new_one()
    {
        await using PushHost host = await PushHost.StartAsync();
        await host.SendAsync(host.Apple());
        // One second before the token gets too old.
        host.Clock.Advance(TimeSpan.FromMinutes(40) - TimeSpan.FromSeconds(1));
        var late = new TaskCompletionSource<Answer>();
        host.Providers.OnSend = (number, _) =>
            number == 2 ? late.Task : Task.FromResult(Answer.Ok);

        Task<PushResult> first = host.SendAsync(host.Apple());
        await host.Providers.NextSendAsync();
        await host.Providers.NextSendAsync();
        host.Clock.Advance(TimeSpan.FromSeconds(1));
        await host.SendAsync(host.Apple());
        late.SetResult(Answer.Apple(403, "ExpiredProviderToken"));

        Assert.Equal(PushOutcome.Sent, (await first).Outcome);
        string[] tokens = [.. host.Providers.Sends.Select(x => x.Bearer)];
        Assert.Equal(4, tokens.Length);
        Assert.Equal(tokens[0], tokens[1]);
        Assert.NotEqual(tokens[1], tokens[2]);
        Assert.Equal(tokens[2], tokens[3]);
    }

    [Fact]
    public async Task An_environment_without_a_key_fails_and_calls_nobody()
    {
        await using PushHost host = await PushHost.StartAsync(
            (_, options) => options.Apps["main"].Apple!.Development = null
        );

        PushResult result = await host.SendAsync(
            host.Apple(() =>
                PushTarget.ForApple("abcd", ApplePushEnvironment.Development)
            )
        );

        Assert.Equal(
            new PushResult(PushOutcome.Failed, "environment_not_configured"),
            result
        );
        Assert.Empty(host.Providers.Sends);
    }

    [Theory]
    [InlineData(ApplePushEnvironment.Production, "api.push.apple.com")]
    [InlineData(ApplePushEnvironment.Development, "api.sandbox.push.apple.com")]
    public async Task Each_environment_has_the_host_of_Apple(
        ApplePushEnvironment environment,
        string expected
    )
    {
        List<string> reached = [];
        await using PushHost host = await PushHost.StartAsync(
            (_, options) =>
            {
                options.Apps["main"].Apple!.Production!.Address = null;
                options.Apps["main"].Apple!.Development!.Address = null;
                options.ConfigureHandler = handler =>
                    handler.ConnectCallback = (context, _) =>
                    {
                        lock (reached)
                        {
                            reached.Add(context.DnsEndPoint.Host);
                        }
                        throw new IOException("No network in this test.");
                    };
            }
        );

        PushResult result = await host.SendAsync(
            host.Apple(() => PushTarget.ForApple("abcd", environment))
        );

        Assert.Equal(new PushResult(PushOutcome.Failed, "network"), result);
        Assert.Equal([expected, expected], reached);
    }

    private static string Decode(string part) =>
        Encoding.UTF8.GetString(Base64Url.DecodeFromChars(part));

    private static PushRequest With(
        PushRequest request,
        string? app = null,
        PushKind kind = PushKind.Alert,
        string? collapseId = null
    ) =>
        new()
        {
            App = app ?? request.App,
            Platform = request.Platform,
            Kind = kind,
            Payload = request.Payload,
            ExpiresAt = request.ExpiresAt,
            CollapseId = collapseId,
            Budget = request.Budget,
            Target = request.Target,
        };
}
