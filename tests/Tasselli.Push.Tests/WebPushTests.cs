using System.Buffers.Text;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Tasselli.Push.Tests;

public sealed class WebPushTests
{
    // Real time: the first addresses never answer, as with IPv6 that is dropped.
    [Fact]
    public async Task An_address_that_does_not_answer_leaves_time_for_the_next()
    {
        IPAddress answers = new([93, 184, 215, 17]);
        using var browser = new Browser();
        await using PushHost host = await WebApp.StartAsync(
            [
                new([93, 184, 215, 14]),
                new([93, 184, 215, 15]),
                new([93, 184, 215, 16]),
                answers,
            ],
            options =>
            {
                Func<Socket, IPEndPoint, CancellationToken, ValueTask> connect =
                    options.Connect!;
                options.Connect = (socket, address, token) =>
                    address.Address.Equals(answers)
                        ? connect(socket, address, token)
                        : new(Task.Delay(Timeout.Infinite, token));
            }
        );

        PushResult result = await host.Sender.SendAsync(
            WebApp.Request(host, browser.Target)
        );

        Assert.Equal(new PushResult(PushOutcome.Sent), result);
    }

    [Fact]
    public void The_example_of_the_standard_is_encrypted_to_the_same_bytes()
    {
        // RFC 8291, section 5 and appendix A.
        byte[] point = Bytes(
            "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
        );
        using var sender = ECDiffieHellman.Create(
            new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                D = Bytes("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"),
                Q = new() { X = point[1..33], Y = point[33..] },
            }
        );

        byte[] body = WebPushEncryption.Encrypt(
            "When I grow up, I want to be a watermelon"u8,
            Bytes(
                "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
            ),
            Bytes("BTBZMqHH6r4Tts7J_aSIgg"),
            sender,
            Bytes("DGv6ra1nlYgDCS1FRnbzlw"),
            padding: 0
        );

        Assert.Equal(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml"
                + "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT"
                + "pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
            Base64Url.EncodeToString(body)
        );
    }

    [Fact]
    public async Task A_browser_gets_what_only_it_can_read_from_a_known_sender()
    {
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();
        // A trace of the caller stays here.
        using var trace = new Activity("caller");
        trace.Start();

        PushResult result = await host.SendAsync(
            WebApp.Request(host, browser.Target, collapseId: "order-1")
        );

        Assert.Equal(new PushResult(PushOutcome.Sent), result);
        Received push = Assert.Single(host.Providers.Sends);
        Assert.Equal("HTTP/2", push.Protocol);
        Assert.Equal(new Uri(browser.Endpoint).AbsolutePath, push.Path);
        Assert.Equal(
            """{"title":"hello","n":1}""",
            browser.Decrypt(push.Bytes)
        );
        Assert.Equal("aes128gcm", push.Headers["content-encoding"]);
        Assert.Equal("60", push.Headers["ttl"]);
        Assert.Equal("high", push.Headers["urgency"]);
        Assert.Equal("order-1", push.Headers["topic"]);
        Assert.DoesNotContain("traceparent", push.Headers.Keys);

        (string token, string key) = Credentials(push);
        Assert.Equal(WebApp.Keys.PublicKey, key);
        Assert.True(IsSigned(token, key));
        string[] parts = token.Split('.');
        Assert.Equal(
            """{"typ":"JWT","alg":"ES256"}""",
            Encoding.UTF8.GetString(Bytes(parts[0]))
        );
        using var claims = JsonDocument.Parse(Bytes(parts[1]));
        Assert.Equal(
            "https://push.example.com",
            claims.RootElement.GetProperty("aud").GetString()
        );
        Assert.Equal(
            WebApp.Subject,
            claims.RootElement.GetProperty("sub").GetString()
        );
        Assert.Equal(
            host.Clock.Now.AddHours(2).ToUnixTimeSeconds(),
            claims.RootElement.GetProperty("exp").GetInt64()
        );
    }

    [Theory]
    [InlineData("abcdefghijklmnopqrstuvwxyz-_0189", true)]
    [InlineData("abcdefghijklmnopqrstuvwxyz-_01890", false)]
    [InlineData("order/1", false)]
    public async Task A_collapse_id_that_is_no_topic_is_hashed(
        string collapseId,
        bool fits
    )
    {
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();

        await host.SendAsync(
            WebApp.Request(host, browser.Target, collapseId: collapseId)
        );

        string expected = fits
            ? collapseId
            : Base64Url.EncodeToString(
                SHA256.HashData(Encoding.ASCII.GetBytes(collapseId))
            )[..32];
        Assert.Equal(
            expected,
            Assert.Single(host.Providers.Sends).Headers["topic"]
        );
    }

    [Fact]
    public async Task The_service_keeps_a_push_for_twenty_eight_days_at_most()
    {
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();

        await host.SendAsync(
            WebApp.Request(host, browser.Target, life: TimeSpan.FromDays(40))
        );

        Assert.Equal(
            TimeSpan
                .FromDays(28)
                .TotalSeconds.ToString(CultureInfo.InvariantCulture),
            Assert.Single(host.Providers.Sends).Headers["ttl"]
        );
    }

    [Theory]
    [InlineData(200)]
    [InlineData(201)]
    [InlineData(202)]
    [InlineData(204)]
    public async Task Every_success_is_sent(int status)
    {
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();
        host.Providers.OnSend = (_, _) => Task.FromResult(new Answer(status));

        PushResult result = await host.SendAsync(
            WebApp.Request(host, browser.Target)
        );

        Assert.Equal(new PushResult(PushOutcome.Sent), result);
    }

    [Theory]
    [InlineData(200)]
    [InlineData(201)]
    public async Task A_push_that_was_taken_is_not_sent_again_when_the_body_breaks(
        int status
    )
    {
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();
        host.Providers.OnSend = (_, _) =>
            Task.FromResult(new Answer(status, "begin") { BreaksBody = true });

        PushResult result = await host.SendAsync(
            WebApp.Request(host, browser.Target)
        );

        Assert.Equal(new PushResult(PushOutcome.Sent), result);
        Assert.Single(host.Providers.Sends);
    }

    [Theory]
    [InlineData(404, PushOutcome.Gone, "not_subscribed", LogLevel.None)]
    [InlineData(410, PushOutcome.Gone, "not_subscribed", LogLevel.None)]
    [InlineData(
        429,
        PushOutcome.Limited,
        "too_many_requests",
        LogLevel.Warning
    )]
    [InlineData(400, PushOutcome.Failed, "bad_request", LogLevel.Error)]
    [InlineData(401, PushOutcome.Failed, "vapid_refused", LogLevel.Error)]
    [InlineData(403, PushOutcome.Failed, "vapid_refused", LogLevel.Error)]
    [InlineData(413, PushOutcome.Failed, "payload_too_large", LogLevel.Error)]
    // A redirect is not followed.
    [InlineData(307, PushOutcome.Failed, "unexpected_status", LogLevel.Error)]
    public async Task What_the_service_answers_becomes_an_outcome_without_a_retry(
        int status,
        PushOutcome outcome,
        string reason,
        LogLevel level
    )
    {
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();
        host.Providers.OnSend = (_, _) =>
            Task.FromResult(
                new Answer(status, """{"reason":"WordOfTheService"}""")
                {
                    RetryAfter = "9",
                }
            );

        PushResult result = await host.SendAsync(
            WebApp.Request(host, browser.Target)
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
        Assert.Equal(
            level == LogLevel.None ? [] : [level],
            host.Logs.Entries.Select(entry => entry.Level)
        );
        Assert.DoesNotContain(
            "WordOfTheService",
            host.Logs.Text,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(503, 201, PushOutcome.Sent, null)]
    [InlineData(null, 201, PushOutcome.Sent, null)]
    [InlineData(500, 503, PushOutcome.Failed, "server_error")]
    [InlineData(null, null, PushOutcome.Failed, "network")]
    public async Task The_second_attempt_is_encrypted_again(
        int? first,
        int? second,
        PushOutcome outcome,
        string? reason
    )
    {
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();
        host.Providers.OnSend = (number, _) =>
            Task.FromResult(new Answer(number == 1 ? first : second));

        PushResult result = await host.SendAsync(
            WebApp.Request(host, browser.Target)
        );

        Assert.Equal(new PushResult(outcome, reason), result);
        Assert.Equal(2, host.Providers.Sends.Count);
        byte[] one = host.Providers.Sends[0].Bytes;
        byte[] two = host.Providers.Sends[1].Bytes;
        Assert.Equal(browser.Decrypt(one), browser.Decrypt(two));
        // The salt, and the key of the sender.
        Assert.NotEqual(one[..16], two[..16]);
        Assert.NotEqual(one[21..86], two[21..86]);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.0.0.5")]
    [InlineData("169.254.169.254")]
    [InlineData("::1")]
    [InlineData("fd00::1")]
    public async Task A_name_with_a_private_address_is_not_called(
        string address
    )
    {
        // One private address among public ones is enough.
        await using PushHost host = await WebApp.StartAsync([
            new([93, 184, 215, 14]),
            IPAddress.Parse(address),
        ]);
        using var browser = new Browser();
        int asked = 0;

        PushResult result = await host.SendAsync(
            Counting(WebApp.Request(host, browser.Target), () => asked++)
        );

        Assert.Equal(
            new PushResult(PushOutcome.Rejected, "endpoint_refused"),
            result
        );
        Assert.Empty(host.Providers.Sends);
        Assert.Equal(1, asked);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("[::1]")]
    [InlineData("localhost")]
    [InlineData("intranet")]
    [InlineData("push.example.com:22")]
    public async Task The_client_of_a_real_host_is_guarded(string address)
    {
        // Without the test client, as a host gets it.
        await using PushHost host = await PushHost.StartAsync(
            (_, options) =>
                options.Apps["main"].Web = new()
                {
                    PrivateKey = WebApp.Keys.PrivateKey,
                    Subject = WebApp.Subject,
                }
        );
        using var browser = new Browser(address);

        PushResult result = await host.SendAsync(
            WebApp.Request(host, browser.Target)
        );

        Assert.Equal(
            new PushResult(PushOutcome.Rejected, "endpoint_refused"),
            result
        );
    }

    [Fact]
    public async Task A_name_that_does_not_resolve_is_tried_once_more()
    {
        await using PushHost host = await WebApp.StartAsync([]);
        using var browser = new Browser();
        int asked = 0;

        PushResult result = await host.SendAsync(
            Counting(WebApp.Request(host, browser.Target), () => asked++)
        );

        Assert.Equal(new PushResult(PushOutcome.Failed, "network"), result);
        Assert.Equal(2, asked);
    }

    [Theory]
    [InlineData("push.example.com", true)]
    [InlineData("PUSH.example.com", true)]
    [InlineData("*.example.com", true)]
    [InlineData("*.push.example.com", false)]
    [InlineData("example.com", false)]
    [InlineData("*.ample.com", false)]
    [InlineData("other.example.com", false)]
    public async Task The_hosts_of_a_list_are_the_only_ones(
        string allowed,
        bool passes
    )
    {
        await using PushHost host = await WebApp.StartAsync(change: options =>
            options.Apps["main"].Web!.AllowedHosts.Add(allowed)
        );
        using var browser = new Browser();

        PushResult result = await host.SendAsync(
            WebApp.Request(host, browser.Target)
        );

        Assert.Equal(
            passes
                ? new PushResult(PushOutcome.Sent)
                : new PushResult(PushOutcome.Rejected, "endpoint_refused"),
            result
        );
        Assert.Equal(passes ? 1 : 0, host.Providers.Sends.Count);
    }

    [Theory]
    [InlineData("")]
    [InlineData("/send/secret")]
    [InlineData("http://push.example.com/secret")]
    [InlineData("https://user@push.example.com/secret")]
    [InlineData("https://push.example.com/secret#part")]
    [InlineData("https://push.example.com/secret\n")]
    [InlineData("https://push.example.com/a secret")]
    public void An_endpoint_that_is_not_one_is_refused_without_quoting_it(
        string endpoint
    )
    {
        using var browser = new Browser();

        ArgumentException error = Assert.Throws<ArgumentException>(
            nameof(endpoint),
            () => PushTarget.ForWeb(endpoint, browser.P256dh, browser.Auth)
        );

        Assert.DoesNotContain(
            "secret",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void An_endpoint_has_2048_characters_at_most()
    {
        using var longest = new Browser(length: 2048);
        using var longer = new Browser(length: 2049);

        Assert.Equal(longest.Endpoint, longest.Target.Value);
        Assert.Throws<ArgumentException>(() => longer.Target);
    }

    [Theory]
    [InlineData("off the curve")]
    [InlineData("compressed")]
    [InlineData("hybrid")]
    [InlineData("zero")]
    [InlineData("short")]
    [InlineData("long")]
    [InlineData("text")]
    public void A_key_that_is_no_point_is_refused(string mistake)
    {
        using var browser = new Browser();
        byte[] point = Bytes(browser.P256dh);
        switch (mistake)
        {
            case "off the curve":
                point[64] ^= 1;
                break;
            case "compressed":
                point = [2, .. point[1..33]];
                break;
            case "hybrid":
                point[0] = 6;
                break;
            case "zero":
                point = [4, .. new byte[64]];
                break;
            case "short":
                point = point[..64];
                break;
            case "long":
                point = [.. point, 0];
                break;
        }
        string key =
            mistake == "text" ? "not base64!" : Base64Url.EncodeToString(point);

        Assert.Throws<ArgumentException>("p256dh", () =>
            PushTarget.ForWeb(browser.Endpoint, key, browser.Auth)
        );
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(17)]
    public void A_secret_of_another_length_is_refused(int length)
    {
        using var browser = new Browser();

        Assert.Throws<ArgumentException>("auth", () =>
            PushTarget.ForWeb(
                browser.Endpoint,
                browser.P256dh,
                Base64Url.EncodeToString(new byte[length])
            )
        );
    }

    [Theory]
    [InlineData(PushKind.Call)]
    [InlineData(PushKind.Background)]
    public async Task The_web_has_alerts_only(PushKind kind)
    {
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.SendAsync(WebApp.Request(host, browser.Target, kind: kind))
        );

        Assert.Empty(host.Providers.Sends);
    }

    [Fact]
    public async Task A_target_goes_only_to_its_platform()
    {
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.SendAsync(host.Google(() => browser.Target))
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.SendAsync(
                WebApp.Request(host, PushTarget.ForFirebaseToken("aaaa"))
            )
        );

        Assert.Empty(host.Providers.Sends);
    }

    [Fact]
    public async Task The_longest_payload_fills_the_body_and_a_longer_one_throws()
    {
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();
        // Two bytes for each letter.
        string longest = $$"""{"t":"{{new string('\u00e8', 1992)}}a"}""";
        Assert.Equal(3993, Encoding.UTF8.GetByteCount(longest));

        await host.SendAsync(WebApp.Request(host, browser.Target, longest));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            host.SendAsync(WebApp.Request(host, browser.Target, longest + " "))
        );

        Received push = Assert.Single(host.Providers.Sends);
        Assert.Equal(4096, push.Bytes.Length);
        Assert.Equal(longest, browser.Decrypt(push.Bytes));
    }

    [Theory]
    [InlineData(1, 358)]
    [InlineData(247, 358)]
    [InlineData(248, 614)]
    public async Task The_length_of_a_body_tells_only_its_step(
        int letters,
        int expected
    )
    {
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();
        // With the delimiter, nine bytes more than the letters.
        string payload = $$"""{"t":"{{new string('a', letters)}}"}""";

        await host.SendAsync(WebApp.Request(host, browser.Target, payload));

        Received push = Assert.Single(host.Providers.Sends);
        Assert.Equal(expected, push.Bytes.Length);
        Assert.Equal(payload, browser.Decrypt(push.Bytes));
    }

    [Fact]
    public async Task A_token_is_kept_for_an_hour_and_for_its_service_only()
    {
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();
        using var neighbour = new Browser();
        using var other = new Browser(WebApp.OtherHost + ":8443");

        await host.SendAsync(WebApp.Request(host, browser.Target));
        host.Clock.Advance(TimeSpan.FromMinutes(59));
        await host.SendAsync(WebApp.Request(host, neighbour.Target));
        await host.SendAsync(WebApp.Request(host, other.Target));
        host.Clock.Advance(TimeSpan.FromMinutes(1));
        await host.SendAsync(WebApp.Request(host, browser.Target));

        string[] tokens =
        [
            .. host.Providers.Sends.Select(push => Credentials(push).Token),
        ];
        Assert.Equal(tokens[0], tokens[1]);
        Assert.Equal(3, tokens.Distinct().Count());
        using var claims = JsonDocument.Parse(Bytes(tokens[2].Split('.')[1]));
        Assert.Equal(
            "https://eu.push.example.net:8443",
            claims.RootElement.GetProperty("aud").GetString()
        );
    }

    [Fact]
    public void The_tokens_of_many_services_stay_within_a_bound()
    {
        var clock = new PushClock();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var tokens = new WebPushTokens(key, WebApp.Subject, clock);
        string first = tokens.Credentials(new("https://a0.example.com/x"));
        for (int index = 1; index <= WebPushTokens.MaximumOrigins; index++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            tokens.Credentials(new($"https://a{index}.example.com/x"));
        }
        string second = tokens.Credentials(new("https://a2.example.com/x"));

        Assert.Equal(WebPushTokens.MaximumOrigins, tokens.Count);
        Assert.Equal(
            second,
            tokens.Credentials(new("https://a2.example.com/y"))
        );
        // The oldest one left.
        Assert.NotEqual(
            first,
            tokens.Credentials(new("https://a0.example.com/x"))
        );
    }

    [Fact]
    public void A_new_key_pair_is_one_pair()
    {
        VapidKeyPair pair = VapidKeys.Generate();

        Assert.Equal(pair.PublicKey, VapidKeys.PublicKeyOf(pair.PrivateKey));
        Assert.Equal(65, Bytes(pair.PublicKey).Length);
        Assert.Equal(32, Bytes(pair.PrivateKey).Length);
        Assert.NotEqual(pair, VapidKeys.Generate());
        Assert.Equal("[VAPID key pair]", pair.ToString());
    }

    [Fact]
    public async Task An_app_with_only_a_web_part_passes_the_check_at_start()
    {
        await using PushHost host = await PushHost.StartAsync();
        await using ServiceProvider services = host.Build(
            (h, options) =>
            {
                options.Apps["main"] = new();
                WebApp.Add(h.Providers, options);
                options.Apps["main"].Web!.Subject = "https://example.com/push";
                options.Apps["main"].Web!.AllowedHosts.Add("*.example.com");
            }
        );

        services.GetRequiredService<IStartupValidator>().Validate();
    }

    [Theory]
    [InlineData("key", "")]
    [InlineData("key", "secret")]
    [InlineData("key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("key", "__________________________________________8")]
    [InlineData("subject", "")]
    [InlineData("subject", "secret")]
    [InlineData("subject", "mailto:secret")]
    [InlineData("subject", "http://example.com/secret")]
    [InlineData("host", "")]
    [InlineData("host", "secret")]
    [InlineData("host", "*")]
    [InlineData("host", "*.secret")]
    [InlineData("host", "https://secret.example.com")]
    [InlineData("host", "secret.example.com:443")]
    public async Task Wrong_web_options_are_refused_at_start_without_quoting_them(
        string field,
        string value
    )
    {
        await using PushHost host = await PushHost.StartAsync();
        await using ServiceProvider services = host.Build(
            (h, options) =>
            {
                WebApp.Add(h.Providers, options);
                WebPushOptions web = options.Apps["main"].Web!;
                switch (field)
                {
                    case "key":
                        web.PrivateKey = value;
                        break;
                    case "subject":
                        web.Subject = value;
                        break;
                    default:
                        web.AllowedHosts.Add(value);
                        break;
                }
            }
        );

        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                services.GetRequiredService<IStartupValidator>().Validate()
            );

        Assert.Single(error.Failures);
        Assert.DoesNotContain(
            "secret",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task No_part_of_a_subscription_reaches_a_log_a_text_or_a_measure()
    {
        List<string> seen = [];
        using var activities = new ActivityListener
        {
            // The activities of the fake servers are not ours. The experimental
            // ones of .NET name every host it connects to, as the guide says.
            ShouldListenTo = source =>
                !source.Name.StartsWith(
                    "Microsoft.AspNetCore",
                    StringComparison.Ordinal
                )
                && !source.Name.StartsWith(
                    "Experimental.System.Net",
                    StringComparison.Ordinal
                ),
            Sample = (ref _) => ActivitySamplingResult.AllData,
            ActivityStopped = activity =>
            {
                lock (seen)
                {
                    seen.Add(
                        $"{activity.DisplayName} {string.Join(' ', activity.TagObjects)}"
                    );
                }
            },
        };
        ActivitySource.AddActivityListener(activities);
        using var measures = new MeterListener
        {
            InstrumentPublished = (instrument, meter) =>
            {
                if (instrument.Meter.Name == "Tasselli.Push")
                {
                    meter.EnableMeasurementEvents(instrument);
                }
            },
        };
        measures.SetMeasurementEventCallback<long>(
            (instrument, _, tags, _) =>
            {
                lock (seen)
                {
                    seen.Add(
                        $"{instrument.Name} {string.Join(' ', tags.ToArray())}"
                    );
                }
            }
        );
        measures.Start();
        await using PushHost host = await WebApp.StartAsync();
        using var browser = new Browser();
        using var refused = new Browser("localhost");
        host.Providers.OnSend = (number, _) =>
            Task.FromResult(new Answer(number < 3 ? null : 403));
        PushRequest request = WebApp.Request(
            host,
            browser.Target,
            """{"t":"private words"}"""
        );

        List<object> texts =
        [
            await host.SendAsync(request),
            await host.SendAsync(request),
            await host.SendAsync(WebApp.Request(host, refused.Target)),
            request,
            browser.Target,
            new WebPushOptions { PrivateKey = WebApp.Keys.PrivateKey },
        ];

        string all;
        lock (seen)
        {
            Assert.Contains(
                "tasselli.push.sends [platform, web] [outcome, rejected]",
                seen
            );
            all = string.Join(
                '\n',
                [host.Logs.Text, .. texts.Select(x => x.ToString()), .. seen]
            );
        }
        Assert.Equal(3, host.Logs.Entries.Count);
        string[] secrets =
        [
            browser.Secret,
            refused.Secret,
            WebApp.Host,
            "localhost",
            browser.P256dh,
            browser.Auth,
            "private words",
            WebApp.Keys.PrivateKey,
            .. host.Providers.Sends.Select(push => Credentials(push).Token),
        ];
        Assert.All(secrets, secret =>
            Assert.DoesNotContain(
                secret,
                all,
                StringComparison.OrdinalIgnoreCase
            )
        );
    }

    private static byte[] Bytes(string text) => Base64Url.DecodeFromChars(text);

    private static (string Token, string Key) Credentials(Received push)
    {
        string[] parts = push.Headers["authorization"].Split(' ');
        Assert.Equal("vapid", parts[0]);
        Assert.StartsWith("t=", parts[1], StringComparison.Ordinal);
        Assert.StartsWith("k=", parts[2], StringComparison.Ordinal);
        return (parts[1][2..].TrimEnd(','), parts[2][2..]);
    }

    // As the service does, with the key of the request.
    private static bool IsSigned(string token, string key)
    {
        byte[] point = Bytes(key);
        using var verifier = ECDsa.Create(
            new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new() { X = point[1..33], Y = point[33..] },
            }
        );
        int end = token.LastIndexOf('.');
        return verifier.VerifyData(
            Encoding.ASCII.GetBytes(token[..end]),
            Bytes(token[(end + 1)..]),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation
        );
    }

    private static PushRequest Counting(PushRequest request, Action asked) =>
        new()
        {
            App = request.App,
            Platform = request.Platform,
            Payload = request.Payload,
            ExpiresAt = request.ExpiresAt,
            Target = token =>
            {
                asked();
                return request.Target(token);
            },
        };
}
