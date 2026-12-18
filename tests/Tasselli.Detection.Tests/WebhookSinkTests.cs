using System.Collections.Immutable;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection;
using Tasselli.Detection.AspNetCore;
using Tasselli.Kernel.Webhooks;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookSinkTests
{
    // The published Standard Webhooks test vector.
    private const string VectorSecret =
        "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    private const string VectorId = "msg_p5jXN8AQM9LWM0D4loKWxJek";
    private const long VectorTimestamp = 1614265330;
    private const string VectorBody = "{\"test\": 2432232314}";
    private const string VectorSignature =
        "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";

    // HMAC-SHA256 computed outside .NET for the published vector under the
    // vector key, Secret(1) and Secret(2), in that order.
    private const string GoldenHeader =
        "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE= "
        + "v1,frM35V2Z51bxs4v81I6TpLnscXkhXtKLP/7WPYVyj3A= "
        + "v1,kGpG/yuwCeZYF+Ppcyms3mkVMojn+L+mC4p/VTLOQiA=";

    private static readonly Guid AlertId = Guid.Parse(
        "6f1c1f0e-5b1c-4a52-9a3f-0d3c2a9b7e11"
    );

    [Fact]
    public void PublishedVectorMatches()
    {
        byte[] key = Key(VectorSecret);
        byte[] body = Encoding.UTF8.GetBytes(VectorBody);
        Assert.Equal(
            VectorSignature,
            StandardWebhookSigner.Sign(key, VectorId, VectorTimestamp, body)
        );
        Assert.True(
            WebhookVerifier.Verify(
                [key],
                VectorId,
                VectorTimestamp.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                ),
                body,
                VectorSignature,
                DateTimeOffset.FromUnixTimeSeconds(VectorTimestamp + 60),
                TimeSpan.FromMinutes(5)
            )
        );
    }

    [Fact]
    public void TheTimestampIsBoundIntoTheSignature()
    {
        byte[] key = Key(Secret(9));
        byte[] body = Encoding.UTF8.GetBytes(VectorBody);
        string header = StandardWebhookSigner.Sign(
            key,
            VectorId,
            VectorTimestamp,
            body
        );
        var now = DateTimeOffset.FromUnixTimeSeconds(VectorTimestamp);
        Assert.True(Verify(key, VectorId, VectorTimestamp, body, header, now));
        // The same signature with another timestamp, id or body is refused.
        Assert.False(
            Verify(key, VectorId, VectorTimestamp + 1, body, header, now)
        );
        Assert.False(
            Verify(key, "msg_other", VectorTimestamp, body, header, now)
        );
        Assert.False(
            Verify(
                key,
                VectorId,
                VectorTimestamp,
                Encoding.UTF8.GetBytes("{}"),
                header,
                now
            )
        );
        // Outside the five minute window.
        Assert.False(
            Verify(
                key,
                VectorId,
                VectorTimestamp,
                body,
                header,
                now.AddMinutes(6)
            )
        );
        Assert.False(
            Verify(
                key,
                VectorId,
                VectorTimestamp,
                body,
                header,
                now.AddMinutes(-6)
            )
        );
        Assert.True(
            Verify(
                key,
                VectorId,
                VectorTimestamp,
                body,
                header,
                now.AddMinutes(4)
            )
        );
    }

    [Fact]
    public void VerifyIgnoresMalformedAndForeignSignatures()
    {
        byte[] key = Key(Secret(3));
        byte[] body = Encoding.UTF8.GetBytes(VectorBody);
        string good = StandardWebhookSigner.Sign(
            key,
            VectorId,
            VectorTimestamp,
            body
        );
        var now = DateTimeOffset.FromUnixTimeSeconds(VectorTimestamp);
        string mixed = "v2,AAAA v1,not-base64!! v1,AAAA " + good;
        Assert.True(Verify(key, VectorId, VectorTimestamp, body, mixed, now));
        Assert.False(
            Verify(key, VectorId, VectorTimestamp, body, "v1,AAAA", now)
        );
        Assert.False(Verify(key, VectorId, VectorTimestamp, body, "", now));
        Assert.False(
            WebhookVerifier.Verify(
                [key],
                VectorId,
                "not-a-number",
                body,
                good,
                now,
                TimeSpan.FromMinutes(5)
            )
        );
    }

    [Fact]
    public void TheSignatureHeaderKeepsItsWireBytes() =>
        Assert.Equal(
            GoldenHeader,
            StandardWebhookSigner.SignatureHeader(
                [Key(VectorSecret), Key(Secret(1)), Key(Secret(2))],
                VectorId,
                VectorTimestamp,
                Encoding.UTF8.GetBytes(VectorBody)
            )
        );

    [Fact]
    public async Task TheSinkSignsTheBytesItSends()
    {
        using Harness sink = Build(options =>
            options.Secrets = [Secret(1), Secret(2)]
        );
        await sink.Sink.DeliverAsync(Alert(), default);

        Captured request = Assert.Single(sink.Handler.Requests);
        byte[] content =
        [
            .. Encoding.UTF8.GetBytes(
                request.Headers["webhook-id"]
                    + "."
                    + request.Headers["webhook-timestamp"]
                    + "."
            ),
            .. request.Body,
        ];
        Assert.Equal(
            string.Join(
                ' ',
                new[] { Secret(1), Secret(2) }.Select(secret =>
                    "v1,"
                    + Convert.ToBase64String(
                        HMACSHA256.HashData(Key(secret), content)
                    )
                )
            ),
            request.Headers["webhook-signature"]
        );
    }

    [Fact]
    public async Task ADeliveryIsSignedAndPostedAsDesigned()
    {
        using Harness sink = Build(options => options.Secrets = [Secret(1)]);
        await sink.Sink.DeliverAsync(Alert(), default);

        Captured request = Assert.Single(sink.Handler.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("https://alerts.example.test/hook", request.Uri);
        Assert.Equal("application/json", request.ContentType);
        Assert.Equal(
            "msg_" + AlertId.ToString("N"),
            request.Headers["webhook-id"]
        );
        long timestamp = long.Parse(
            request.Headers["webhook-timestamp"],
            System.Globalization.CultureInfo.InvariantCulture
        );
        Assert.Equal(DetectionTestTime.Start.ToUnixTimeSeconds(), timestamp);
        Assert.True(
            Verify(
                Key(Secret(1)),
                request.Headers["webhook-id"],
                timestamp,
                request.Body,
                request.Headers["webhook-signature"],
                DetectionTestTime.Start
            )
        );
        Assert.Single(request.Headers["webhook-signature"].Split(' '));

        using var json = JsonDocument.Parse(request.Body);
        JsonElement root = json.RootElement;
        Assert.Equal(
            request.Headers["webhook-id"],
            root.GetProperty("id").GetString()
        );
        Assert.Equal(
            AlertId.ToString("D"),
            root.GetProperty("alertId").GetString()
        );
        Assert.False(root.GetProperty("update").GetBoolean());
        Assert.Equal(
            "tasselli.security.alert",
            root.GetProperty("type").GetString()
        );
        Assert.Equal(
            "decoy.login.attempt",
            root.GetProperty("rule").GetString()
        );
        Assert.Equal("High", root.GetProperty("severity").GetString());
        Assert.Equal(
            "2026-11-24T10:00:00Z",
            root.GetProperty("firstSeenAt").GetString()
        );
        Assert.Equal(
            "2026-11-24T10:05:00Z",
            root.GetProperty("lastSeenAt").GetString()
        );
        Assert.Equal(3, root.GetProperty("count").GetInt32());
        Assert.Equal("admin-panel", root.GetProperty("placement").GetString());
        Assert.Equal("203.0.113.7", root.GetProperty("source").GetString());
        Assert.Equal("wrong password", root.GetProperty("detail").GetString());
        Assert.False(root.GetProperty("drill").GetBoolean());
        Assert.False(root.TryGetProperty("drillRunId", out _));
        Assert.False(
            string.IsNullOrEmpty(
                root.GetProperty("tasselliVersion").GetString()
            )
        );
    }

    [Fact]
    public async Task IncludeSourceAddressIsHonoured()
    {
        using Harness hidden = Build(options =>
            options.IncludeSourceAddress = false
        );
        await hidden.Sink.DeliverAsync(Alert(), default);
        using var without = JsonDocument.Parse(hidden.Handler.Requests[0].Body);
        Assert.False(without.RootElement.TryGetProperty("source", out _));
        Assert.DoesNotContain(
            "203.0.113.7",
            Encoding.UTF8.GetString(hidden.Handler.Requests[0].Body)
        );

        using Harness shown = Build();
        await shown.Sink.DeliverAsync(Alert(), default);
        using var with = JsonDocument.Parse(shown.Handler.Requests[0].Body);
        Assert.Equal(
            "203.0.113.7",
            with.RootElement.GetProperty("source").GetString()
        );

        // No source on the alert, none in the payload.
        using Harness none = Build();
        await none.Sink.DeliverAsync(
            Alert() with
            {
                SourceAddress = null,
                Detail = null,
            },
            default
        );
        using var bare = JsonDocument.Parse(none.Handler.Requests[0].Body);
        Assert.False(bare.RootElement.TryGetProperty("source", out _));
        Assert.False(bare.RootElement.TryGetProperty("detail", out _));
    }

    [Fact]
    public async Task DrillFieldsAndUpdateIdsAreDistinct()
    {
        var run = Guid.Parse("0a1b2c3d-0000-4000-8000-000000000001");
        using Harness sink = Build();
        await sink.Sink.DeliverAsync(
            Alert() with
            {
                Drill = true,
                DrillRunId = run,
            },
            default
        );
        using var drill = JsonDocument.Parse(sink.Handler.Requests[0].Body);
        Assert.True(drill.RootElement.GetProperty("drill").GetBoolean());
        Assert.Equal(
            run.ToString("D"),
            drill.RootElement.GetProperty("drillRunId").GetString()
        );

        SecurityAlert first = Alert();
        SecurityAlert update = first with
        {
            Update = true,
            Count = 9,
            LastSeenAt = first.LastSeenAt.AddHours(1),
        };
        SecurityAlert later = update with { Count = 12 };
        string firstId = WebhookAlertSink.MessageId(first);
        string updateId = WebhookAlertSink.MessageId(update);
        Assert.NotEqual(firstId, updateId);
        Assert.NotEqual(updateId, WebhookAlertSink.MessageId(later));
        Assert.Equal(updateId, WebhookAlertSink.MessageId(update with { }));
        Assert.Matches("^msg_[0-9a-f]+$", updateId);
    }

    [Fact]
    public async Task ARetryKeepsTheIdAndTakesANewTimestampAndSignature()
    {
        using Harness sink = Build(respond: _ =>
            Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
            )
        );
        await Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
            sink.Sink.DeliverAsync(Alert(), default)
        );
        sink.Clock.Advance(TimeSpan.FromSeconds(30));
        await Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
            sink.Sink.DeliverAsync(Alert(), default)
        );
        (Captured? a, Captured? b) = (
            sink.Handler.Requests[0],
            sink.Handler.Requests[1]
        );
        Assert.Equal(a.Headers["webhook-id"], b.Headers["webhook-id"]);
        Assert.NotEqual(
            a.Headers["webhook-timestamp"],
            b.Headers["webhook-timestamp"]
        );
        Assert.NotEqual(
            a.Headers["webhook-signature"],
            b.Headers["webhook-signature"]
        );
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    public async Task EverySecretSignsAndAnySecretVerifies(int count)
    {
        string[] secrets =
        [
            .. Enumerable
                .Range(0, count)
                .Select(i => Secret((byte)(10 * (i + 1)))),
        ];
        using Harness sink = Build(options => options.Secrets = [.. secrets]);
        await sink.Sink.DeliverAsync(Alert(), default);
        Captured request = sink.Handler.Requests[0];
        string[] signatures = request.Headers["webhook-signature"].Split(' ');
        Assert.Equal(count, signatures.Length);
        Assert.All(signatures, signature =>
            Assert.StartsWith("v1,", signature, StringComparison.Ordinal)
        );
        Assert.Equal(count, signatures.Distinct().Count());
        long timestamp = long.Parse(
            request.Headers["webhook-timestamp"],
            System.Globalization.CultureInfo.InvariantCulture
        );
        // A receiver that updated to only one of the secrets still verifies.
        foreach (string secret in secrets)
        {
            Assert.True(
                Verify(
                    Key(secret),
                    request.Headers["webhook-id"],
                    timestamp,
                    request.Body,
                    request.Headers["webhook-signature"],
                    DetectionTestTime.Start
                )
            );
        }
        // A receiver with an unrelated secret does not.
        Assert.False(
            Verify(
                Key(Secret(200)),
                request.Headers["webhook-id"],
                timestamp,
                request.Body,
                request.Headers["webhook-signature"],
                DetectionTestTime.Start
            )
        );
    }

    [Fact]
    public void OnlyHttpsEndpointsAndValidSecretsAreAccepted()
    {
        void Reject(Action<WebhookSinkOptions> configure)
        {
            var services = new ServiceCollection();
            Assert.Throws<ArgumentException>(() =>
                new SecurityAlertsBuilder(services).AddWebhookSink(
                    "bad",
                    options =>
                    {
                        options.Endpoint = new Uri(
                            "https://alerts.example.test/hook"
                        );
                        options.Secrets = [Secret(1)];
                        configure(options);
                    }
                )
            );
        }

        Reject(o => o.Endpoint = new Uri("http://alerts.example.test/hook"));
        Reject(o => o.Endpoint = new Uri("ftp://alerts.example.test/hook"));
        Reject(o => o.Endpoint = new Uri("/relative", UriKind.Relative));
        Reject(o => o.Endpoint = null);
        Reject(o =>
            o.Endpoint = new Uri("https://user:pass@alerts.example.test/hook")
        );
        Reject(o =>
            o.Endpoint = new Uri("https://alerts.example.test/hook#frag")
        );
        Reject(o => o.Secrets = []);
        Reject(o => o.Secrets = [Secret(1), Secret(2), Secret(3), Secret(4)]);
        Reject(o =>
            o.Secrets = ["whsec_" + Convert.ToBase64String(new byte[31])]
        );
        Reject(o =>
            o.Secrets = ["whsec_" + Convert.ToBase64String(new byte[65])]
        );
        WebhookSinkSettings.From(
            Options(o =>
                o.Secrets = ["whsec_" + Convert.ToBase64String(new byte[64])]
            )
        );
        Reject(o => o.Secrets = [Convert.ToBase64String(new byte[32])]);
        Reject(o => o.Secrets = ["whsec_!!not base64!!"]);
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new SecurityAlertsBuilder(new ServiceCollection()).AddWebhookSink(
                "t",
                options =>
                {
                    options.Endpoint = new Uri(
                        "https://alerts.example.test/hook"
                    );
                    options.Secrets = [Secret(1)];
                    options.Timeout = TimeSpan.Zero;
                }
            )
        );
    }

    [Fact]
    public void ARejectedSecretIsNotEchoed()
    {
        string secret = "whsec_" + Convert.ToBase64String(new byte[31]);
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            new SecurityAlertsBuilder(new ServiceCollection()).AddWebhookSink(
                "leak",
                options =>
                {
                    options.Endpoint = new Uri(
                        "https://alerts.example.test/hook"
                    );
                    options.Secrets = [secret];
                }
            )
        );
        Assert.DoesNotContain(secret, error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(
            "alerts.example.test",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void ThePrimaryHandlerNeverFollowsRedirects()
    {
        using HttpMessageHandler created =
            WebhookSinkHook.CreatePrimaryHandler();
        SocketsHttpHandler handler = Assert.IsType<SocketsHttpHandler>(created);
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
    }

    [Fact]
    public async Task FactoryDefaultHandlersAreNotInThePath()
    {
        using var defaults = new CountingHandler();
        var services = new ServiceCollection();
        services.ConfigureHttpClientDefaults(builder =>
            builder.AddHttpMessageHandler(() => defaults)
        );
        new SecurityAlertsBuilder(services).AddWebhookSink("ops", options =>
        {
            // Nothing listens here: the request fails to connect.
            options.Endpoint = new Uri("https://127.0.0.1:1/hook");
            options.Secrets = [Secret(1)];
        });
        using ServiceProvider provider = services.BuildServiceProvider();
        ISecurityAlertSink sink = provider
            .GetServices<ISecurityAlertSink>()
            .Single();
        AlertDeliveryRetryException error =
            await Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
                sink.DeliverAsync(Alert(), default)
            );
        // A connection failure, not the 500 the default handler would answer.
        Assert.Null(error.StatusCode);
        Assert.Equal(0, defaults.Calls);
        ((IDisposable)sink).Dispose();
    }

    [Fact]
    public void SettingsDoNotPrintTheEndpointOrSecrets()
    {
        var settings = WebhookSinkSettings.From(
            new WebhookSinkOptions
            {
                Endpoint = new Uri(
                    "https://alerts.example.test/hook?token=abc"
                ),
                Secrets = [Secret(1)],
            }
        );
        string text = settings.ToString();
        Assert.DoesNotContain("example.test", text, StringComparison.Ordinal);
        Assert.DoesNotContain("abc", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(200, false)]
    [InlineData(201, false)]
    [InlineData(204, false)]
    [InlineData(408, true)]
    [InlineData(429, true)]
    [InlineData(500, true)]
    [InlineData(502, true)]
    [InlineData(503, true)]
    [InlineData(504, true)]
    public async Task StatusesAreClassified(int status, bool retried)
    {
        using Harness sink = Build(respond: _ =>
            Task.FromResult(new HttpResponseMessage((HttpStatusCode)status))
        );
        if (!retried)
        {
            await sink.Sink.DeliverAsync(Alert(), default);
            return;
        }
        AlertDeliveryRetryException error =
            await Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
                sink.Sink.DeliverAsync(Alert(), default)
            );
        Assert.Equal(status, error.StatusCode);
        Assert.Null(error.RetryAfter);
    }

    [Theory]
    [InlineData(300)]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(307)]
    [InlineData(308)]
    [InlineData(399)]
    [InlineData(400)]
    [InlineData(401)]
    [InlineData(403)]
    [InlineData(404)]
    [InlineData(410)]
    [InlineData(422)]
    public async Task OtherStatusesAreFinalAndARedirectIsRefused(int status)
    {
        using Harness sink = Build(respond: _ =>
            Task.FromResult(
                new HttpResponseMessage((HttpStatusCode)status)
                {
                    Headers =
                    {
                        Location = status is >= 300 and < 400
                            ? new Uri("https://elsewhere.example.test/hook")
                            : null,
                    },
                }
            )
        );
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                sink.Sink.DeliverAsync(Alert(), default)
            );
        Assert.IsNotType<AlertDeliveryRetryException>(error);
        // The redirect target was never contacted.
        Assert.Single(sink.Handler.Requests);
        Assert.DoesNotContain(
            "elsewhere",
            error.Message,
            StringComparison.Ordinal
        );
        Assert.Equal(
            status is >= 300 and < 400
                ? "The webhook endpoint answered a redirect, which is not followed."
                : "The webhook endpoint refused the alert with status "
                    + status
                    + ".",
            error.Message
        );
    }

    [Fact]
    public async Task RetryAfterIsHonouredAndBounded()
    {
        async Task<TimeSpan?> Wait(RetryConditionHeaderValue? retryAfter)
        {
            using Harness sink = Build(respond: _ =>
                Task.FromResult(
                    new HttpResponseMessage((HttpStatusCode)429)
                    {
                        Headers = { RetryAfter = retryAfter },
                    }
                )
            );
            AlertDeliveryRetryException error =
                await Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
                    sink.Sink.DeliverAsync(Alert(), default)
                );
            return error.RetryAfter;
        }

        Assert.Equal(
            TimeSpan.FromSeconds(120),
            await Wait(new RetryConditionHeaderValue(TimeSpan.FromSeconds(120)))
        );
        Assert.Equal(
            TimeSpan.FromSeconds(90),
            await Wait(
                new RetryConditionHeaderValue(
                    DetectionTestTime.Start.AddSeconds(90)
                )
            )
        );
        Assert.Equal(
            TimeSpan.Zero,
            await Wait(
                new RetryConditionHeaderValue(
                    DetectionTestTime.Start.AddSeconds(-90)
                )
            )
        );
        Assert.Equal(
            TimeSpan.FromHours(1),
            await Wait(new RetryConditionHeaderValue(TimeSpan.FromDays(3)))
        );
        Assert.Null(await Wait(null));
    }

    [Fact]
    public async Task ConnectionFailuresAndTimeoutsAreRetried()
    {
        using Harness broken = Build(respond: _ =>
            throw new HttpRequestException("down")
        );
        await Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
            broken.Sink.DeliverAsync(Alert(), default)
        );

        using Harness slow = Build(
            options => options.Timeout = TimeSpan.FromMilliseconds(50),
            wait: token => Task.Delay(Timeout.Infinite, token)
        );
        await Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
            slow.Sink.DeliverAsync(Alert(), default)
        );
    }

    [Fact]
    public async Task ACallerCancellationIsNotARetry()
    {
        using Harness sink = Build();
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            sink.Sink.DeliverAsync(Alert(), cancelled.Token)
        );
    }

    [Fact]
    public void TheSinkIsOneSingletonWithItsName()
    {
        var services = new ServiceCollection();
        new SecurityAlertsBuilder(services).AddWebhookSink("ops", options =>
        {
            options.Endpoint = new Uri("https://alerts.example.test/hook");
            options.Secrets = [Secret(1)];
        });
        using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );
        ISecurityAlertSink sink = provider
            .GetServices<ISecurityAlertSink>()
            .Single();
        Assert.Equal("ops", sink.Name);
        Assert.Same(sink, provider.GetServices<ISecurityAlertSink>().Single());
        Assert.Equal(
            "[webhook sink options]",
            new WebhookSinkOptions().ToString()
        );
    }

    [Fact]
    public void TheTimeoutStaysBelowTheDispatcherCancellation()
    {
        static void Configure(WebhookSinkOptions options)
        {
            options.Endpoint = new Uri("https://alerts.example.test/hook");
            options.Secrets = [Secret(1)];
        }

        var fifty = WebhookSinkSettings.From(
            Options(o => o.Timeout = TimeSpan.FromSeconds(50))
        );
        Assert.Equal(TimeSpan.FromSeconds(50), fifty.Timeout);
        ArgumentOutOfRangeException error =
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                new SecurityAlertsBuilder(
                    new ServiceCollection()
                ).AddWebhookSink("t", options =>
                {
                    Configure(options);
                    options.Timeout = TimeSpan.FromSeconds(51);
                })
            );
        Assert.Contains("50 seconds", error.Message, StringComparison.Ordinal);
        Assert.Contains("60 seconds", error.Message, StringComparison.Ordinal);
    }

    private static string Secret(byte seed) =>
        "whsec_"
        + Convert.ToBase64String(
            Enumerable.Range(0, 32).Select(i => (byte)(seed + i)).ToArray()
        );

    private static byte[] Key(string secret) =>
        Convert.FromBase64String(secret["whsec_".Length..]);

    private static SecurityAlert Alert() =>
        new(
            AlertId,
            "decoy.login.attempt",
            SecuritySeverity.High,
            DetectionTestTime.Start,
            DetectionTestTime.Start.AddMinutes(5),
            3
        )
        {
            PlacementKey = "admin-panel",
            SourceAddress = "203.0.113.7",
            Detail = "wrong password",
        };

    private static WebhookSinkOptions Options(
        Action<WebhookSinkOptions>? configure = null
    )
    {
        var options = new WebhookSinkOptions
        {
            Endpoint = new Uri("https://alerts.example.test/hook"),
            Secrets = [Secret(1)],
        };
        configure?.Invoke(options);
        return options;
    }

    private static Harness Build(
        Action<WebhookSinkOptions>? configure = null,
        Func<HttpRequestMessage, Task<HttpResponseMessage>>? respond = null,
        Func<CancellationToken, Task>? wait = null
    ) =>
        new(
            WebhookSinkSettings.From(Options(configure)),
            DetectionTestTime.Clock(),
            respond ?? (_ => Task.FromResult(new HttpResponseMessage())),
            wait
        );

    private static bool Verify(
        byte[] key,
        string id,
        long timestamp,
        byte[] body,
        string header,
        DateTimeOffset now
    ) =>
        WebhookVerifier.Verify(
            [key],
            id,
            timestamp.ToString(
                System.Globalization.CultureInfo.InvariantCulture
            ),
            body,
            header,
            now,
            TimeSpan.FromMinutes(5)
        );

    private sealed class Harness : IDisposable
    {
        public WebhookAlertSink Sink { get; }

        public FakeHandler Handler { get; }

        public TestClock Clock { get; }

#pragma warning disable CA2000 // the sink owns and disposes the client
        public Harness(
            WebhookSinkSettings settings,
            TestClock clock,
            Func<HttpRequestMessage, Task<HttpResponseMessage>> respond,
            Func<CancellationToken, Task>? wait
        )
        {
            Clock = clock;
            Handler = new FakeHandler(respond) { Wait = wait };
            Sink = new WebhookAlertSink(
                "ops",
                settings,
                new HttpClient(Handler, disposeHandler: false)
                {
                    Timeout = settings.Timeout,
                },
                clock
            );
        }
#pragma warning restore CA2000

        public void Dispose()
        {
            Sink.Dispose();
            Handler.Dispose();
        }
    }

    private sealed class CountingHandler : DelegatingHandler
    {
        public int Calls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            return Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.InternalServerError)
            );
        }
    }

    private sealed record Captured(
        HttpMethod Method,
        string Uri,
        string? ContentType,
        ImmutableDictionary<string, string> Headers,
        byte[] Body
    );

    private sealed class FakeHandler(
        Func<HttpRequestMessage, Task<HttpResponseMessage>> respond
    ) : HttpMessageHandler
    {
        public List<Captured> Requests { get; } = [];

        public Func<CancellationToken, Task>? Wait { get; init; }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            cancellationToken.ThrowIfCancellationRequested();
            byte[] body = await request.Content!.ReadAsByteArrayAsync(
                cancellationToken
            );
            Requests.Add(
                new Captured(
                    request.Method,
                    request.RequestUri!.ToString(),
                    request.Content.Headers.ContentType?.MediaType,
                    request.Headers.ToImmutableDictionary(
                        header => header.Key,
                        header => string.Join(',', header.Value)
                    ),
                    body
                )
            );
            if (Wait is not null)
            {
                await Wait(cancellationToken);
            }
            return await respond(request);
        }
    }
}

// The receiver side of the signature, kept in the tests: the sink only signs.
// Every candidate is compared in constant time and none is skipped after a
// match.
internal static class WebhookVerifier
{
    public static bool Verify(
        IEnumerable<byte[]> keys,
        string id,
        string timestampHeader,
        ReadOnlySpan<byte> body,
        string signatureHeader,
        DateTimeOffset now,
        TimeSpan tolerance
    )
    {
        if (
            !long.TryParse(
                timestampHeader,
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out long timestamp
            )
            || Math.Abs(now.ToUnixTimeSeconds() - timestamp)
                > tolerance.TotalSeconds
        )
        {
            return false;
        }
        List<byte[]> candidates = [];
        foreach (
            string token in signatureHeader.Split(
                ' ',
                StringSplitOptions.RemoveEmptyEntries
            )
        )
        {
            if (!token.StartsWith("v1,", StringComparison.Ordinal))
            {
                continue;
            }
            byte[] decoded = new byte[token.Length];
            if (
                Convert.TryFromBase64Chars(
                    token.AsSpan(3),
                    decoded,
                    out int written
                )
                && written == SHA256.HashSizeInBytes
            )
            {
                candidates.Add(decoded[..written]);
            }
        }
        bool match = false;
        foreach (byte[] key in keys)
        {
            byte[] mac = Convert.FromBase64String(
                StandardWebhookSigner.Sign(key, id, timestamp, body)[
                    "v1,".Length..
                ]
            );
            foreach (byte[] candidate in candidates)
            {
                match |= CryptographicOperations.FixedTimeEquals(
                    mac,
                    candidate
                );
            }
        }
        return match;
    }
}
