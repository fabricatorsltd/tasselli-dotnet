using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Tasselli.Push.Tests;

public sealed class GooglePushTests
{
    [Fact]
    public async Task Google_gets_a_data_message_to_a_registration_token()
    {
        await using PushHost host = await PushHost.StartAsync();
        PushRequest request = host.Google();

        PushResult result = await host.SendAsync(
            new()
            {
                App = request.App,
                Platform = request.Platform,
                Kind = PushKind.Call,
                Payload = request.Payload,
                ExpiresAt = host.Clock.Now.AddSeconds(10.9),
                CollapseId = "order-1",
                Target = request.Target,
            }
        );

        Assert.Equal(new PushResult(PushOutcome.Sent), result);
        Received push = Assert.Single(host.Providers.Sends);
        Assert.Equal("HTTP/2", push.Protocol);
        Assert.Equal("/v1/projects/example-project/messages:send", push.Path);
        Assert.Equal("access-1", push.Bearer);
        Assert.Equal(
            $$$$"""{"message":{"token":"{{{{host.GoogleToken}}}}","data":{"n":"1"},"android":{"priority":"HIGH","ttl":"10s","collapse_key":"order-1"}}}""",
            push.Body
        );
        Assert.DoesNotContain("traceparent", push.Headers.Keys);
    }

    [Fact]
    public async Task An_installation_id_goes_as_fid()
    {
        await using PushHost host = await PushHost.StartAsync();

        await host.SendAsync(
            host.Google(() => PushTarget.ForFirebaseInstallation("install-1"))
        );

        Assert.Equal(
            """{"message":{"fid":"install-1","data":{"n":"1"},"android":{"priority":"HIGH","ttl":"60s"}}}""",
            Assert.Single(host.Providers.Sends).Body
        );
    }

    [Fact]
    public async Task The_access_token_is_asked_with_the_signature_of_the_service_account()
    {
        await using PushHost host = await PushHost.StartAsync();

        await host.SendAsync(host.Google());

        var form = Assert
            .Single(host.Providers.Exchanges)
            .Body.Split('&')
            .Select(pair => pair.Split('='))
            .ToDictionary(
                pair => pair[0],
                pair => WebUtility.UrlDecode(pair[1])
            );
        Assert.Equal(
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            form["grant_type"]
        );
        string[] parts = form["assertion"].Split('.');
        Assert.True(
            host.GoogleKey.VerifyData(
                Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"),
                Base64Url.DecodeFromChars(parts[2]),
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            )
        );
        Assert.Equal(
            """{"alg":"RS256","typ":"JWT","kid":"key-1"}""",
            Encoding.UTF8.GetString(Base64Url.DecodeFromChars(parts[0]))
        );
        using var claims = JsonDocument.Parse(
            Base64Url.DecodeFromChars(parts[1])
        );
        JsonElement root = claims.RootElement;
        long now = host.Clock.Now.ToUnixTimeSeconds();
        Assert.Equal(PushHost.Email, root.GetProperty("iss").GetString());
        Assert.Equal(
            "https://www.googleapis.com/auth/firebase.messaging",
            root.GetProperty("scope").GetString()
        );
        Assert.Equal(
            "https://oauth2.googleapis.com/token",
            root.GetProperty("aud").GetString()
        );
        Assert.Equal(now, root.GetProperty("iat").GetInt64());
        Assert.Equal(now + 3600, root.GetProperty("exp").GetInt64());
    }

    [Fact]
    public async Task Without_an_address_the_token_goes_to_Google_whatever_the_key_says()
    {
        List<string> reached = [];
        await using PushHost host = await PushHost.StartAsync(
            (_, options) =>
            {
                options.Apps["main"].Google!.Address = null;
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

        PushResult result = await host.SendAsync(host.Google());

        Assert.Equal(new PushResult(PushOutcome.Failed, "network"), result);
        Assert.Equal(
            ["oauth2.googleapis.com", "oauth2.googleapis.com"],
            reached
        );
    }

    public static TheoryData<string, PushOutcome, string, bool> Refusals()
    {
        const string bad =
            "The registration token is not a valid FCM registration token";
        string message =
            $$$"""{"error":{"code":400,"message":"{{{bad}}}","status":"INVALID_ARGUMENT"}}""";
        return new()
        {
            { "404 UNREGISTERED", PushOutcome.Gone, "UNREGISTERED", false },
            { "404 plain", PushOutcome.Failed, "NOT_FOUND", false },
            { "404 page", PushOutcome.Failed, "unknown", false },
            { message, PushOutcome.Rejected, "INVALID_ARGUMENT", false },
            { message, PushOutcome.Failed, "INVALID_ARGUMENT", true },
            {
                "400 message.token",
                PushOutcome.Rejected,
                "INVALID_ARGUMENT",
                false
            },
            {
                "400 message.fid",
                PushOutcome.Rejected,
                "INVALID_ARGUMENT",
                true
            },
            {
                "400 message.fid",
                PushOutcome.Failed,
                "INVALID_ARGUMENT",
                false
            },
            {
                "400 message.data[0].value",
                PushOutcome.Failed,
                "INVALID_ARGUMENT",
                false
            },
            {
                "403 SENDER_ID_MISMATCH",
                PushOutcome.Failed,
                "SENDER_ID_MISMATCH",
                false
            },
            {
                "401 THIRD_PARTY_AUTH_ERROR",
                PushOutcome.Failed,
                "THIRD_PARTY_AUTH_ERROR",
                false
            },
            {
                "429 QUOTA_EXCEEDED",
                PushOutcome.Limited,
                "QUOTA_EXCEEDED",
                false
            },
        };
    }

    [Theory]
    [MemberData(nameof(Refusals))]
    public async Task What_Google_answers_becomes_an_outcome_without_a_retry(
        string refusal,
        PushOutcome outcome,
        string reason,
        bool installation
    )
    {
        await using PushHost host = await PushHost.StartAsync();
        Answer answer = refusal switch
        {
            "404 plain" => new(
                404,
                """{"error":{"code":404,"status":"NOT_FOUND"}}"""
            ),
            "404 page" => new(404, "<html>"),
            _ when refusal.StartsWith('{') => new(400, refusal),
            _ when refusal.StartsWith("400 ", StringComparison.Ordinal) =>
                Answer.WrongField(refusal[4..]),
            _ => Answer.Google(
                int.Parse(
                    refusal[..3],
                    System.Globalization.CultureInfo.InvariantCulture
                ),
                refusal[4..]
            ),
        };
        host.Providers.OnSend = (_, _) =>
            Task.FromResult(answer with { RetryAfter = "9" });

        PushResult result = await host.SendAsync(
            host.Google(() =>
                installation
                    ? PushTarget.ForFirebaseInstallation(host.GoogleToken)
                    : PushTarget.ForFirebaseToken(host.GoogleToken)
            )
        );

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

    [Theory]
    [InlineData(503, 200, PushOutcome.Sent)]
    [InlineData(null, 200, PushOutcome.Sent)]
    [InlineData(500, 503, PushOutcome.Failed)]
    public async Task A_server_error_or_a_broken_connection_is_tried_once_more(
        int? first,
        int? second,
        PushOutcome outcome
    )
    {
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnSend = (number, _) =>
        {
            host.Clock.Advance(TimeSpan.FromSeconds(3.5));
            return Task.FromResult(new Answer(number == 1 ? first : second));
        };

        PushResult result = await host.SendAsync(host.Google());

        Assert.Equal(outcome, result.Outcome);
        Assert.Equal(
            ["60s", "56s"],
            host.Providers.Sends.Select(x =>
                JsonDocument
                    .Parse(x.Body)
                    .RootElement.GetProperty("message")
                    .GetProperty("android")
                    .GetProperty("ttl")
                    .GetString()
            )
        );
    }

    [Theory]
    [InlineData(503, "", PushOutcome.Sent, null, 2)]
    [InlineData(null, "", PushOutcome.Sent, null, 2)]
    [InlineData(
        400,
        """{"error":"invalid_grant","error_description":"Bad."}""",
        PushOutcome.Failed,
        "invalid_grant",
        1
    )]
    [InlineData(401, "{}", PushOutcome.Failed, "unknown", 1)]
    [InlineData(429, "{}", PushOutcome.Limited, "unknown", 1)]
    [InlineData(200, "{}", PushOutcome.Failed, "no_access_token", 1)]
    public async Task An_access_token_that_does_not_arrive(
        int? status,
        string body,
        PushOutcome outcome,
        string? reason,
        int exchanges
    )
    {
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnExchange = number =>
            Task.FromResult(
                number == 1
                    ? new Answer(status, body)
                    : Answer.Access("access-2")
            );

        PushResult result = await host.SendAsync(host.Google());

        Assert.Equal((outcome, reason), (result.Outcome, result.Reason));
        Assert.Equal(exchanges, host.Providers.Exchanges.Count);
    }

    [Fact]
    public async Task An_access_token_that_arrives_in_part_is_asked_again()
    {
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnExchange = number =>
            Task.FromResult(
                number == 1
                    ? new Answer(200, """{"access_token":"ha""")
                    {
                        BreaksBody = true,
                    }
                    : Answer.Access("access-2")
            );

        PushResult result = await host.SendAsync(host.Google());

        Assert.Equal(new PushResult(PushOutcome.Sent), result);
        Assert.Equal(2, host.Providers.Exchanges.Count);
    }

    [Fact]
    public async Task A_refused_access_token_is_renewed_once()
    {
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnSend = (_, _) =>
            Task.FromResult(Answer.Google(401, "UNAUTHENTICATED"));

        PushResult result = await host.SendAsync(host.Google());

        Assert.Equal(
            new PushResult(PushOutcome.Failed, "UNAUTHENTICATED"),
            result
        );
        Assert.Equal(
            ["access-1", "access-2"],
            host.Providers.Sends.Select(x => x.Bearer)
        );
    }

    [Fact]
    public async Task A_renewal_that_gives_the_refused_token_again_is_not_retried()
    {
        await using PushHost host = await PushHost.StartAsync();
        host.Providers.OnExchange = _ =>
            Task.FromResult(Answer.Access("always"));
        host.Providers.OnSend = (_, _) =>
            Task.FromResult(Answer.Google(401, "UNAUTHENTICATED"));

        PushResult result = await host.SendAsync(host.Google());

        Assert.Equal(PushOutcome.Failed, result.Outcome);
        Assert.Single(host.Providers.Sends);
        Assert.Equal(2, host.Providers.Exchanges.Count);
    }

    [Fact]
    public async Task The_old_access_token_serves_while_it_is_renewed()
    {
        await using PushHost host = await PushHost.StartAsync();
        await host.SendAsync(host.Google());
        await host.Providers.NextExchangeAsync();
        var held = new TaskCompletionSource<Answer>();
        host.Providers.OnExchange = _ => held.Task;

        host.Clock.Advance(TimeSpan.FromMinutes(54));
        await host.SendAsync(host.Google());
        Assert.Single(host.Providers.Exchanges);
        host.Clock.Advance(TimeSpan.FromMinutes(2));
        await host.SendAsync(host.Google());
        await host.Providers.NextExchangeAsync();
        Assert.Equal(
            ["access-1", "access-1", "access-1"],
            host.Providers.Sends.Select(x => x.Bearer)
        );
        held.SetResult(Answer.Access("access-2"));

        // The sends go on with the old token until the answer is read.
        for (
            int i = 0;
            i < 1000 && host.Providers.Sends[^1].Bearer == "access-1";
            i++
        )
        {
            await host.SendAsync(host.Google());
        }

        Assert.Equal("access-2", host.Providers.Sends[^1].Bearer);
        Assert.Equal(2, host.Providers.Exchanges.Count);
    }

    [Fact]
    public async Task Sends_that_wait_share_one_renewal()
    {
        await using PushHost host = await PushHost.StartAsync();
        var held = new TaskCompletionSource<Answer>();
        host.Providers.OnExchange = _ => held.Task;

        // Each one waits for the token by the time SendAsync returns.
        Task<PushResult>[] sends =
        [
            .. Enumerable
                .Range(0, 4)
                .Select(_ => host.SendAsync(host.Google())),
        ];
        held.SetResult(Answer.Access("shared"));

        Assert.All(await Task.WhenAll(sends), result =>
            Assert.Equal(PushOutcome.Sent, result.Outcome)
        );
        Assert.Single(host.Providers.Exchanges);
        Assert.All(host.Providers.Sends, x => Assert.Equal("shared", x.Bearer));
    }

    [Fact]
    public async Task A_send_that_is_cancelled_leaves_the_renewal_to_the_others()
    {
        await using PushHost host = await PushHost.StartAsync();
        var held = new TaskCompletionSource<Answer>();
        host.Providers.OnExchange = _ => held.Task;
        using var first = new CancellationTokenSource();

        Task<PushResult> cancelled = host.Sender.SendAsync(
            host.Google(),
            first.Token
        );
        Task<PushResult> other = host.SendAsync(host.Google());
        await first.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            cancelled
        );
        held.SetResult(Answer.Access("shared"));

        Assert.Equal(PushOutcome.Sent, (await other).Outcome);
        Assert.Single(host.Providers.Exchanges);
    }

    [Fact]
    public async Task A_late_refusal_does_not_forget_the_token_that_replaced_it()
    {
        await using PushHost host = await PushHost.StartAsync();
        var late = new TaskCompletionSource<Answer>();
        var refusal = Answer.Google(401, "UNAUTHENTICATED");
        host.Providers.OnSend = (number, _) =>
            number switch
            {
                1 => late.Task,
                2 => Task.FromResult(refusal),
                _ => Task.FromResult(Answer.Ok),
            };

        Task<PushResult> first = host.SendAsync(host.Google());
        await host.Providers.NextSendAsync();
        await host.SendAsync(host.Google());
        late.SetResult(refusal);
        Assert.Equal(PushOutcome.Sent, (await first).Outcome);

        Assert.Equal(2, host.Providers.Exchanges.Count);
        Assert.Equal(
            ["access-1", "access-1", "access-2", "access-2"],
            host.Providers.Sends.Select(x => x.Bearer)
        );
    }
}
