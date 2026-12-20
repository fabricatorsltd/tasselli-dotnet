using System.Diagnostics.Metrics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Kernel.Webhooks;
using Tasselli.Webhooks;
using Tasselli.Webhooks.AspNetCore;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookReceiverTests
{
    private const string Body = "{\"type\":\"invoice.paid\",\"amount\":42}";
    private const string HmacSecret = "a provider secret of some length";

    [Fact]
    public async Task AValidMessageRunsTheHandlerOnceAndADuplicateAnswers200()
    {
        await using ReceiverFixture fixture =
            await ReceiverFixture.CreateAsync();
        using HttpResponseMessage first = await fixture.SendStandardAsync(
            "/hooks/billing",
            "msg_1"
        );
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal("handled", await first.Content.ReadAsStringAsync());
        Assert.Equal(1, fixture.Runs);
        IWebhookReceiptFeature feature = fixture.Features.Single();
        Assert.Equal("billing", feature.Receiver);
        Assert.Equal("", feature.Partition);
        Assert.Equal("msg_1", feature.Id);
        Assert.Equal(fixture.Clock.GetUtcNow(), feature.Timestamp);
        Assert.Equal(Body, fixture.Bodies.Single());
        WebhookReceiptRecord row = await fixture.Receipts.RowAsync();
        Assert.Equal(WebhookReceiptState.Processed, row.State);
        Assert.Equal(
            fixture.Clock.GetUtcNow().AddHours(24).UtcTicks,
            row.ExpiresUtcTicks
        );

        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        using HttpResponseMessage duplicate = await fixture.SendStandardAsync(
            "/hooks/billing",
            "msg_1"
        );
        Assert.Equal(HttpStatusCode.OK, duplicate.StatusCode);
        Assert.Equal("", await duplicate.Content.ReadAsStringAsync());
        Assert.Equal(1, fixture.Runs);
    }

    [Fact]
    public async Task AHandlerExceptionAndA500DeleteTheReceiptAndTheRetryRuns()
    {
        await using ReceiverFixture fixture =
            await ReceiverFixture.CreateAsync();
        fixture.Answer = _ => throw new InvalidOperationException("boom");
        using (
            HttpResponseMessage failed = await fixture.SendStandardAsync(
                "/hooks/billing",
                "msg_1"
            )
        )
        {
            Assert.Equal(HttpStatusCode.InternalServerError, failed.StatusCode);
        }
        Assert.Equal(0, await fixture.Receipts.CountAsync());
        fixture.Answer = _ => Results.StatusCode(500);
        using (
            HttpResponseMessage status = await fixture.SendStandardAsync(
                "/hooks/billing",
                "msg_1"
            )
        )
        {
            Assert.Equal(HttpStatusCode.InternalServerError, status.StatusCode);
        }
        Assert.Equal(0, await fixture.Receipts.CountAsync());
        fixture.Answer = null;
        using HttpResponseMessage retry = await fixture.SendStandardAsync(
            "/hooks/billing",
            "msg_1"
        );
        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
        Assert.Equal(3, fixture.Runs);
        Assert.Equal(
            WebhookReceiptState.Processed,
            (await fixture.Receipts.RowAsync()).State
        );
    }

    [Fact]
    public async Task AConcurrentDuplicateAnswers409WithRetryAfter()
    {
        await using ReceiverFixture fixture =
            await ReceiverFixture.CreateAsync();
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var release = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        fixture.Wait = async () =>
        {
            entered.TrySetResult();
            await release.Task;
        };
        Task<HttpResponseMessage> first = fixture.SendStandardAsync(
            "/hooks/billing",
            "msg_1"
        );
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        fixture.Wait = null;
        using (
            HttpResponseMessage second = await fixture.SendStandardAsync(
                "/hooks/billing",
                "msg_1"
            )
        )
        {
            Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
            Assert.Equal("5", second.Headers.GetValues("Retry-After").Single());
            Assert.Equal(
                "Webhooks.InProgress",
                Code(await second.Content.ReadAsStringAsync())
            );
        }
        release.SetResult();
        using HttpResponseMessage done = await first;
        Assert.Equal(HttpStatusCode.OK, done.StatusCode);
        Assert.Equal(1, fixture.Runs);
    }

    [Fact]
    public async Task AReclaimedLeaseRunsTheRetryAndTheLateFailureChangesNothing()
    {
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            receiver => receiver.ProcessingLease = TimeSpan.FromSeconds(30)
        );
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var release = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        fixture.Wait = async () =>
        {
            entered.TrySetResult();
            await release.Task;
        };
        fixture.Answer = _ => Results.StatusCode(500);
        Task<HttpResponseMessage> first = fixture.SendStandardAsync(
            "/hooks/billing",
            "msg_1"
        );
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        fixture.Wait = null;
        fixture.Answer = null;
        fixture.Clock.Advance(TimeSpan.FromSeconds(31));
        using (
            HttpResponseMessage retry = await fixture.SendStandardAsync(
                "/hooks/billing",
                "msg_1"
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
        }
        release.SetResult();
        using HttpResponseMessage late = await first;
        Assert.Equal(HttpStatusCode.InternalServerError, late.StatusCode);
        Assert.Equal(2, fixture.Runs);
        Assert.Equal(
            WebhookReceiptState.Processed,
            (await fixture.Receipts.RowAsync()).State
        );
    }

    [Fact]
    public async Task TwoPartitionsWithTheSameIdBothRun()
    {
        byte[] keyA = StandardKey();
        byte[] keyB = StandardKey();
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            name: "tenants",
            configure: receiver =>
            {
                receiver.Secrets = [];
                receiver.SecretsAsync = (http, _) =>
                    ValueTask.FromResult(
                        (string?)http.Request.RouteValues["tenant"] switch
                        {
                            "a" => new WebhookReceiverKeys("tenant-a", [keyA]),
                            "b" => new WebhookReceiverKeys("tenant-b", [keyB]),
                            _ => null,
                        }
                    );
            },
            route: "/hooks/{tenant}"
        );
        using (
            HttpResponseMessage a = await fixture.SendStandardAsync(
                "/hooks/a",
                "msg_1",
                key: keyA
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, a.StatusCode);
        }
        using (
            HttpResponseMessage b = await fixture.SendStandardAsync(
                "/hooks/b",
                "msg_1",
                key: keyB
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, b.StatusCode);
        }
        Assert.Equal(2, fixture.Runs);
        Assert.Equal(
            ["tenant-a", "tenant-b"],
            fixture.Features.Select(feature => feature.Partition).Order()
        );
        // Tenant a's key does not open tenant b's endpoint, and an unknown
        // tenant is refused like a wrong signature.
        using (
            HttpResponseMessage crossed = await fixture.SendStandardAsync(
                "/hooks/b",
                "msg_2",
                key: keyA
            )
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, crossed.StatusCode);
        }
        using HttpResponseMessage unknown = await fixture.SendStandardAsync(
            "/hooks/c",
            "msg_3",
            key: keyA
        );
        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
        Assert.Equal(
            "Webhooks.InvalidSignature",
            Code(await unknown.Content.ReadAsStringAsync())
        );
        Assert.Equal(2, fixture.Runs);
    }

    [Fact]
    public async Task ABodyOnlySchemeDeduplicatesOnTheBodyAndRunsAgainAfterTheWindow()
    {
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            receiver =>
            {
                receiver.Scheme = WebhookScheme.Hmac(hmac =>
                {
                    hmac.SignatureHeader = "X-Signature-256";
                    hmac.SignaturePrefix = "sha256=";
                });
                receiver.Secrets = [HmacSecret];
                receiver.Tolerance = TimeSpan.FromSeconds(30);
                receiver.ReplayWindow = TimeSpan.FromMinutes(10);
            }
        );
        Task<HttpResponseMessage> Send(string body) =>
            fixture.SendAsync(
                "/hooks/billing",
                body,
                new()
                {
                    ["X-Signature-256"] =
                        "sha256="
                        + Convert.ToHexStringLower(
                            HMACSHA256.HashData(
                                Encoding.UTF8.GetBytes(HmacSecret),
                                Encoding.UTF8.GetBytes(body)
                            )
                        ),
                }
            );
        (await Send(Body)).Dispose();
        (await Send(Body)).Dispose();
        (await Send(Body + " ")).Dispose();
        Assert.Equal(2, fixture.Runs);
        Assert.Equal(
            Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(Body))
            ),
            fixture.Features[0].Id
        );
        Assert.Null(fixture.Features[0].Timestamp);
        fixture.Clock.Advance(TimeSpan.FromMinutes(10));
        using HttpResponseMessage replay = await Send(Body);
        Assert.Equal(HttpStatusCode.OK, replay.StatusCode);
        Assert.Equal(3, fixture.Runs);
    }

    [Fact]
    public async Task AStoreThatThrowsAnswers503WithoutTheHandler()
    {
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            store: new ThrowingStore()
        );
        using HttpResponseMessage response = await fixture.SendStandardAsync(
            "/hooks/billing",
            "msg_1"
        );
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(0, fixture.Runs);
    }

    [Fact]
    public async Task EveryRefusalAnswersTheSame401AndSignalsByKind()
    {
        var signals = new ReceiverSignals();
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            signals: signals
        );
        long now = fixture.Clock.GetUtcNow().ToUnixTimeSeconds();
        string timestamp = now.ToString(CultureInfo.InvariantCulture);
        string stale = (now - 301).ToString(CultureInfo.InvariantCulture);
        static Dictionary<string, string> Signed(
            string id,
            string time,
            byte[] key,
            long? signedTime = null
        ) =>
            new()
            {
                ["webhook-id"] = id,
                ["webhook-timestamp"] = time,
                ["webhook-signature"] = StandardWebhookSigner.SignatureHeader(
                    [key],
                    id,
                    signedTime
                        ?? long.Parse(time, CultureInfo.InvariantCulture),
                    Encoding.UTF8.GetBytes(Body)
                ),
            };
        var cases = new List<Dictionary<string, string>>
        {
            new(),
            new() { ["webhook-id"] = "m", ["webhook-timestamp"] = timestamp },
            Signed("m1", "+" + timestamp, fixture.Key, now),
            Signed("m2", timestamp + "e0", fixture.Key, now),
            Signed("m3", "1e3", fixture.Key, 1000),
            new()
            {
                ["webhook-id"] = "m4",
                ["webhook-timestamp"] = "",
                ["webhook-signature"] = "v1,AAAA",
            },
            new()
            {
                ["webhook-id"] = "m5",
                ["webhook-timestamp"] = timestamp,
                ["webhook-signature"] =
                    "v1," + Convert.ToBase64String(new byte[32]),
            },
            Signed("m6", timestamp, StandardKey()),
        };
        string? refused = null;
        foreach (Dictionary<string, string> headers in cases)
        {
            using HttpResponseMessage response = await fixture.SendAsync(
                "/hooks/billing",
                Body,
                headers
            );
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            string text = Strip(await response.Content.ReadAsStringAsync());
            refused ??= text;
            Assert.Equal(refused, text);
        }
        Assert.Equal(
            "Webhooks.InvalidSignature|The webhook signature is not valid.",
            refused
        );
        Assert.Equal(
            [WebhookReceiverSignals.SignatureInvalidRule],
            signals.Rules()
        );

        // A stale timestamp with a valid signature is an authenticated
        // replay; with a wrong one it is a bad signature.
        using (
            HttpResponseMessage replayed = await fixture.SendAsync(
                "/hooks/billing",
                Body,
                Signed("m7", stale, fixture.Key)
            )
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, replayed.StatusCode);
            Assert.Equal(
                refused,
                Strip(await replayed.Content.ReadAsStringAsync())
            );
        }
        Assert.Equal(
            [
                WebhookReceiverSignals.SignatureInvalidRule,
                WebhookReceiverSignals.StaleRule,
            ],
            signals.Rules()
        );
        // Both rules are limited to one signal per hour.
        using (
            HttpResponseMessage throttled = await fixture.SendAsync(
                "/hooks/billing",
                Body,
                Signed("m8", stale, fixture.Key)
            )
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, throttled.StatusCode);
        }
        Assert.Equal(2, signals.Written.Count);
        // An hour later both limits have ended: a stale timestamp with a
        // wrong signature raises signature-invalid, not stale.
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        string later = (
            fixture.Clock.GetUtcNow().ToUnixTimeSeconds() - 301
        ).ToString(CultureInfo.InvariantCulture);
        using (
            HttpResponseMessage wrong = await fixture.SendAsync(
                "/hooks/billing",
                Body,
                Signed("m9", later, StandardKey())
            )
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        }
        Assert.Equal(
            [
                WebhookReceiverSignals.SignatureInvalidRule,
                WebhookReceiverSignals.StaleRule,
                WebhookReceiverSignals.SignatureInvalidRule,
            ],
            signals.Rules()
        );
        Assert.All(signals.Written, signal =>
            Assert.Equal(SecuritySeverity.Low, signal.Severity)
        );
        Assert.Equal(0, fixture.Runs);
        Assert.Equal(0, await fixture.Receipts.CountAsync());
    }

    [Fact]
    public async Task ARepeatedSignatureHeaderIsRefused()
    {
        await using ReceiverFixture fixture =
            await ReceiverFixture.CreateAsync();
        long now = fixture.Clock.GetUtcNow().ToUnixTimeSeconds();
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "/hooks/billing"
        )
        {
            Content = new StringContent(
                Body,
                Encoding.UTF8,
                "application/json"
            ),
        };
        string signature = StandardWebhookSigner.SignatureHeader(
            [fixture.Key],
            "msg_1",
            now,
            Encoding.UTF8.GetBytes(Body)
        );
        request.Headers.TryAddWithoutValidation("webhook-id", "msg_1");
        request.Headers.TryAddWithoutValidation(
            "webhook-timestamp",
            now.ToString(CultureInfo.InvariantCulture)
        );
        request.Headers.TryAddWithoutValidation(
            "webhook-signature",
            [signature, signature]
        );
        using HttpResponseMessage response = await fixture.Client.SendAsync(
            request
        );
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(0, fixture.Runs);
    }

    [Fact]
    public async Task SecretsAsyncReturningNullAnswers401()
    {
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            receiver =>
            {
                receiver.Secrets = [];
                receiver.SecretsAsync = (_, _) =>
                    ValueTask.FromResult<WebhookReceiverKeys?>(null);
            }
        );
        using HttpResponseMessage response = await fixture.SendStandardAsync(
            "/hooks/billing",
            "msg_1"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(0, fixture.Runs);
    }

    [Fact]
    public async Task ADeclaredLengthOverTheLimitIsRefusedBeforeReadingOrLookingUpKeys()
    {
        int lookups = 0;
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            receiver =>
            {
                receiver.MaximumBodyBytes = 1024;
                receiver.Secrets = [];
                receiver.SecretsAsync = (_, _) =>
                {
                    Interlocked.Increment(ref lookups);
                    return ValueTask.FromResult<WebhookReceiverKeys?>(null);
                };
            }
        );
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "/hooks/billing"
        )
        {
            Content = new ByteArrayContent(new byte[2048]),
        };
        using HttpResponseMessage response = await fixture.Client.SendAsync(
            request
        );
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Equal(0, fixture.LastBody!.Consumed);
        Assert.Equal(0, lookups);
        Assert.Equal(0, fixture.Runs);
    }

    [Fact]
    public async Task AChunkedBodyIsStoppedAtTheLimitPlusOne()
    {
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            receiver => receiver.MaximumBodyBytes = 1024
        );
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "/hooks/billing"
        )
        {
            Content = new StreamContent(
                new CountingStream(new MemoryStream(new byte[64 * 1024]))
            ),
        };
        request.Headers.TransferEncodingChunked = true;
        using HttpResponseMessage response = await fixture.Client.SendAsync(
            request
        );
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Null(request.Content.Headers.ContentLength);
        Assert.Equal(1025, fixture.LastBody!.Consumed);
        Assert.Equal(0, fixture.Runs);

        // A body of exactly the limit is read and verified.
        string exact = "{\"pad\":\"" + new string('x', 1024 - 10) + "\"}";
        Assert.Equal(1024, Encoding.UTF8.GetByteCount(exact));
        using HttpResponseMessage accepted = await fixture.SendStandardAsync(
            "/hooks/billing",
            "msg_exact",
            body: exact
        );
        Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);
    }

    [Fact]
    public async Task ModelBindingReadsTheVerifiedBytesAndAnUnsignedBodyIsNeverBound()
    {
        await using ReceiverFixture fixture =
            await ReceiverFixture.CreateAsync();
        using (
            HttpResponseMessage bound = await fixture.SendStandardAsync(
                "/hooks/bound",
                "msg_1"
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, bound.StatusCode);
            Assert.Equal(
                "invoice.paid:42",
                await bound.Content.ReadAsStringAsync()
            );
        }
        using HttpResponseMessage malformed = await fixture.SendAsync(
            "/hooks/bound",
            "{not json",
            []
        );
        Assert.Equal(HttpStatusCode.Unauthorized, malformed.StatusCode);
        Assert.Equal(1, fixture.Runs);
    }

    [Fact]
    public async Task TheCounterCarriesTheOutcomeOnly()
    {
        var seen = new List<string>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Name == "tasselli.webhooks.receiver.requests")
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, _, tags, _) =>
            {
                lock (seen)
                {
                    seen.Add(
                        string.Join(
                            ",",
                            tags.ToArray()
                                .Select(tag => tag.Key + "=" + tag.Value)
                        )
                    );
                }
            }
        );
        listener.Start();
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            receiver => receiver.MaximumBodyBytes = 1024
        );
        (await fixture.SendStandardAsync("/hooks/billing", "msg_1")).Dispose();
        (await fixture.SendStandardAsync("/hooks/billing", "msg_1")).Dispose();
        (await fixture.SendAsync("/hooks/billing", Body, [])).Dispose();
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        (
            await fixture.SendStandardAsync(
                "/hooks/billing",
                "msg_2",
                timestamp: fixture.Clock.GetUtcNow().AddMinutes(-10)
            )
        ).Dispose();
        (
            await fixture.SendStandardAsync(
                "/hooks/billing",
                "msg_3",
                body: new string('x', 2000)
            )
        ).Dispose();
        lock (seen)
        {
            Assert.Equal(
                [
                    "outcome=processed",
                    "outcome=duplicate",
                    "outcome=invalid",
                    "outcome=stale",
                    "outcome=too-large",
                ],
                seen
            );
        }
    }

    [Fact]
    public void AHostWithoutAReceiverHasNoReceiverService()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddTasselliWebhooks(webhooks =>
            webhooks.Type("a.b", type => type.Describe("A."))
        );
        using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Null(provider.GetService<IWebhookReceiptStore>());
        Assert.Null(provider.GetService<WebhookReceiverNames>());
        Assert.Null(provider.GetService<WebhookReceiverSignals>());
        Assert.Empty(
            provider.GetServices<IValidateOptions<WebhookReceiverOptions>>()
        );
        Assert.Empty(provider.GetServices<IHostedService>());
    }

    [Fact]
    public void AReceiverAloneAddsNoHostedServiceAndNoStore()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddTasselliWebhookReceiver("billing", receiver =>
            receiver.Secrets = [StandardWebhookSigner.GenerateSecret()]
        );
        using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Null(provider.GetService<IWebhookReceiptStore>());
        Assert.Empty(provider.GetServices<IHostedService>());
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliWebhookReceiver("billing", _ => { })
        );
        Assert.Throws<ArgumentException>(() =>
            services.AddTasselliWebhookReceiver("Billing", _ => { })
        );
    }

    [Fact]
    public async Task AnUndeclaredReceiverOrAMissingStoreFailsTheEndpoint()
    {
        foreach (bool declare in new[] { false, true })
        {
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            if (declare)
            {
                builder.Services.AddTasselliWebhookReceiver(
                    "billing",
                    receiver =>
                        receiver.Secrets = [
                            StandardWebhookSigner.GenerateSecret(),
                        ]
                );
            }
            await using WebApplication app = builder.Build();
            app.MapPost("/hooks", () => Results.Ok())
                .RequireWebhookSignature("billing");
            Assert.Throws<InvalidOperationException>(() =>
                ((IEndpointRouteBuilder)app)
                    .DataSources.SelectMany(source => source.Endpoints)
                    .ToList()
            );
        }
    }

    [Fact]
    public async Task TheMemoryStoreIsRefusedOutsideDevelopment()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions { EnvironmentName = "Production" }
        );
        builder.WebHost.UseTestServer();
        builder.Services.AddTasselliWebhookReceiver("billing", receiver =>
            receiver.Secrets = [StandardWebhookSigner.GenerateSecret()]
        );
        builder.Services.AddTasselliWebhookMemoryReceipts();
        await using WebApplication app = builder.Build();
        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            app.StartAsync()
        );
    }

    [Fact]
    public async Task InvalidReceiverOptionsFailStart()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions { EnvironmentName = "Development" }
        );
        builder.WebHost.UseTestServer();
        builder.Services.AddTasselliWebhookReceiver("billing", receiver =>
        {
            receiver.Scheme = WebhookScheme.Hmac(hmac =>
            {
                hmac.SignatureHeader = "Provider-Signature";
                hmac.SignedContent = HmacSignedContent.TimestampDotBody;
            });
            receiver.Secrets = [HmacSecret];
        });
        builder.Services.AddTasselliWebhookMemoryReceipts();
        await using WebApplication app = builder.Build();
        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            app.StartAsync()
        );
    }

    [Fact]
    public async Task TheMemoryStoreRunsInDevelopment()
    {
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            memory: true
        );
        (await fixture.SendStandardAsync("/hooks/billing", "msg_1")).Dispose();
        (await fixture.SendStandardAsync("/hooks/billing", "msg_1")).Dispose();
        Assert.Equal(1, fixture.Runs);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerAMessageRunsOnceAndAConcurrentDuplicateAnswers409()
    {
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            server: true
        );
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var release = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        fixture.Wait = async () =>
        {
            entered.TrySetResult();
            await release.Task;
        };
        Task<HttpResponseMessage> first = fixture.SendStandardAsync(
            "/hooks/billing",
            "msg_1"
        );
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        fixture.Wait = null;
        using (
            HttpResponseMessage second = await fixture.SendStandardAsync(
                "/hooks/billing",
                "msg_1"
            )
        )
        {
            Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
        }
        release.SetResult();
        (await first).Dispose();
        using HttpResponseMessage duplicate = await fixture.SendStandardAsync(
            "/hooks/billing",
            "msg_1"
        );
        Assert.Equal(HttpStatusCode.OK, duplicate.StatusCode);
        Assert.Equal(1, fixture.Runs);
        Assert.Equal(
            WebhookReceiptState.Processed,
            (await fixture.Receipts.RowAsync()).State
        );
    }

    [Fact]
    public async Task AGroupLevelSignatureProtectsEveryEndpointOfTheGroup()
    {
        await using ReceiverFixture fixture =
            await ReceiverFixture.CreateAsync();
        using (
            HttpResponseMessage signed = await fixture.SendStandardAsync(
                "/group/hooks",
                "msg_1"
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, signed.StatusCode);
        }
        using HttpResponseMessage unsigned = await fixture.SendAsync(
            "/group/hooks",
            Body,
            []
        );
        Assert.Equal(HttpStatusCode.Unauthorized, unsigned.StatusCode);
        Assert.Equal(1, fixture.Runs);
        Assert.Equal("billing", fixture.Features.Single().Receiver);
    }

    [Fact]
    public async Task TwoSignatureRequirementsOnOneEndpointFailTheEndpoint()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddTasselliWebhookReceiver("billing", receiver =>
            receiver.Secrets = [StandardWebhookSigner.GenerateSecret()]
        );
        builder.Services.AddTasselliWebhookReceiver("other", receiver =>
            receiver.Secrets = [StandardWebhookSigner.GenerateSecret()]
        );
        builder.Services.AddTasselliWebhookMemoryReceipts();
        await using WebApplication app = builder.Build();
        app.MapGroup("/group")
            .RequireWebhookSignature("other")
            .MapPost("/hooks", () => Results.Ok())
            .RequireWebhookSignature("billing");
        Assert.Throws<InvalidOperationException>(() =>
            ((IEndpointRouteBuilder)app)
                .DataSources.SelectMany(source => source.Endpoints)
                .ToList()
        );
    }

    [Fact]
    public async Task APartitionOutsideItsGrammarIsAnsweredAsUnknownKeysWithoutLogging()
    {
        // A lookup that matches the route value loosely, as a case- and
        // trailing-space-insensitive collation does, but returns the raw
        // value: a caller reaches a partition outside the grammar.
        byte[] key = StandardKey();
        using var logs = new WarningLogs();
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            name: "tenants",
            configure: receiver =>
            {
                receiver.Secrets = [];
                receiver.SecretsAsync = (http, _) =>
                {
                    string tenant = (string)http.Request.RouteValues["tenant"]!;
                    return ValueTask.FromResult(
                        tenant.TrimEnd() == "acme"
                            ? new WebhookReceiverKeys(tenant, [key])
                            : null
                    );
                };
            },
            route: "/hooks/{tenant}",
            logs: logs
        );
        string unknownText = "";
        string spacedText = "";
        HttpStatusCode spacedStatus = 0;
        List<string> outcomes = await OutcomesAsync(async () =>
        {
            using HttpResponseMessage unknown = await fixture.SendStandardAsync(
                "/hooks/other",
                "msg_1",
                key: key
            );
            unknownText = await unknown.Content.ReadAsStringAsync();
            using HttpResponseMessage spaced = await fixture.SendStandardAsync(
                "/hooks/acme%20",
                "msg_1",
                key: key
            );
            spacedStatus = spaced.StatusCode;
            spacedText = await spaced.Content.ReadAsStringAsync();
        });
        Assert.Equal(HttpStatusCode.Unauthorized, spacedStatus);
        Assert.Equal(Strip(unknownText), Strip(spacedText));
        Assert.Equal(
            ["outcome=unknown-keys", "outcome=unknown-keys"],
            outcomes
        );
        Assert.Empty(logs.Lines);
        Assert.Equal(0, fixture.Runs);
        Assert.Equal(0, await fixture.Receipts.CountAsync());
    }

    [Fact]
    public async Task ACanonicalPartitionRunsCaseVariantsOfTheRouteOnce()
    {
        // The documented lookup: the route value finds the tenant in any
        // case, and the partition is the tenant's canonical id.
        byte[] key = StandardKey();
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            name: "tenants",
            configure: receiver =>
            {
                receiver.Secrets = [];
                receiver.SecretsAsync = (http, _) =>
                    ValueTask.FromResult(
                        string.Equals(
                            (string?)http.Request.RouteValues["tenant"],
                            "acme",
                            StringComparison.OrdinalIgnoreCase
                        )
                            ? new WebhookReceiverKeys("tenant-17", [key])
                            : null
                    );
            },
            route: "/hooks/{tenant}"
        );
        foreach (string path in new[] { "/hooks/acme", "/hooks/ACME" })
        {
            using HttpResponseMessage response =
                await fixture.SendStandardAsync(path, "msg_1", key: key);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
        Assert.Equal(1, fixture.Runs);
        Assert.Equal("tenant-17", fixture.Features.Single().Partition);
    }

    [Fact]
    public async Task AnOversizedBodyAnswersTheSameForAKnownAndAnUnknownPartition()
    {
        byte[] key = StandardKey();
        int lookups = 0;
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            name: "tenants",
            configure: receiver =>
            {
                receiver.MaximumBodyBytes = 1024;
                receiver.Secrets = [];
                receiver.SecretsAsync = (http, _) =>
                {
                    Interlocked.Increment(ref lookups);
                    return ValueTask.FromResult(
                        (string?)http.Request.RouteValues["tenant"] == "a"
                            ? new WebhookReceiverKeys("tenant-a", [key])
                            : null
                    );
                };
            },
            route: "/hooks/{tenant}"
        );
        var statuses = new List<HttpStatusCode>();
        foreach (string path in new[] { "/hooks/a", "/hooks/unknown" })
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path)
            {
                Content = new StreamContent(
                    new MemoryStream(new byte[64 * 1024])
                ),
            };
            request.Headers.TransferEncodingChunked = true;
            using HttpResponseMessage response = await fixture.Client.SendAsync(
                request
            );
            statuses.Add(response.StatusCode);
        }
        Assert.Equal(
            [
                HttpStatusCode.RequestEntityTooLarge,
                HttpStatusCode.RequestEntityTooLarge,
            ],
            statuses
        );
        Assert.Equal(0, lookups);
        Assert.Equal(0, fixture.Runs);
    }

    [Fact]
    public async Task ACompleteThatFailsKeepsTheAnswerAndLeavesTheReceiptProcessing()
    {
        var store = new FailingStore();
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            store: store
        );
        store.Inner = fixture.Receipts.Store;
        store.FailComplete = true;
        HttpStatusCode status = 0;
        string text = "";
        List<string> outcomes = await OutcomesAsync(async () =>
        {
            using HttpResponseMessage response =
                await fixture.SendStandardAsync("/hooks/billing", "msg_1");
            status = response.StatusCode;
            text = await response.Content.ReadAsStringAsync();
        });
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("handled", text);
        Assert.Equal(["outcome=store-failed"], outcomes);
        Assert.Equal(1, fixture.Runs);
        Assert.Equal(
            WebhookReceiptState.Processing,
            (await fixture.Receipts.RowAsync()).State
        );
    }

    [Fact]
    public async Task AReleaseThatFailsIsCountedAndLeavesTheReceiptProcessing()
    {
        var store = new FailingStore();
        await using ReceiverFixture fixture = await ReceiverFixture.CreateAsync(
            store: store
        );
        store.Inner = fixture.Receipts.Store;
        store.FailRelease = true;
        fixture.Answer = _ => Results.StatusCode(500);
        HttpStatusCode status = 0;
        List<string> outcomes = await OutcomesAsync(async () =>
        {
            using HttpResponseMessage response =
                await fixture.SendStandardAsync("/hooks/billing", "msg_1");
            status = response.StatusCode;
        });
        Assert.Equal(HttpStatusCode.InternalServerError, status);
        Assert.Equal(["outcome=store-failed"], outcomes);
        Assert.Equal(
            WebhookReceiptState.Processing,
            (await fixture.Receipts.RowAsync()).State
        );
    }

    [Fact]
    public void SignalsAreLimitedWithoutResettingAnyLimitWhenManySourcesAppear()
    {
        var writer = new ReceiverSignals();
        var clock = new TestClock(WebhookStoreFixture.Start);
        ServiceProvider provider = new ServiceCollection()
            .AddSingleton<ISecuritySignalWriter>(writer)
            .BuildServiceProvider();
        var signals = new WebhookReceiverSignals(provider, clock);
        signals.Stale("billing");
        for (int index = 0; index < WebhookReceiverSignals.MaximumKeys; index++)
        {
            signals.SignatureInvalid("billing", "ip:10.0." + index);
        }
        Assert.Equal(
            WebhookReceiverSignals.MaximumKeys + 1,
            writer.Written.Count
        );
        // The map is full: a new source is not tracked and raises nothing,
        // and the tracked keys keep their limits.
        signals.SignatureInvalid("billing", "ip:192.0.2.1");
        signals.Stale("billing");
        signals.SignatureInvalid("billing", "ip:10.0.1");
        Assert.Equal(
            WebhookReceiverSignals.MaximumKeys + 1,
            writer.Written.Count
        );
        // An hour later the old keys go and new ones are tracked again.
        clock.Advance(TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1));
        signals.SignatureInvalid("billing", "ip:192.0.2.1");
        signals.Stale("billing");
        Assert.Equal(
            WebhookReceiverSignals.MaximumKeys + 3,
            writer.Written.Count
        );
    }

    [Fact]
    public void SourcesThatFillTheMapDoNotSilenceTheStaleRule()
    {
        var writer = new ReceiverSignals();
        var clock = new TestClock(WebhookStoreFixture.Start);
        ServiceProvider provider = new ServiceCollection()
            .AddSingleton<ISecuritySignalWriter>(writer)
            .BuildServiceProvider();
        var signals = new WebhookReceiverSignals(provider, clock);
        for (int index = 0; index < WebhookReceiverSignals.MaximumKeys; index++)
        {
            signals.SignatureInvalid("billing", "ip:10.0." + index);
        }
        signals.SignatureInvalid("billing", "ip:192.0.2.1");
        Assert.Equal(WebhookReceiverSignals.MaximumKeys, writer.Written.Count);
        signals.Stale("billing");
        signals.Stale("billing");
        Assert.Equal(
            [WebhookReceiverSignals.StaleRule],
            writer.Rules().Skip(WebhookReceiverSignals.MaximumKeys)
        );
    }

    private static async Task<List<string>> OutcomesAsync(Func<Task> action)
    {
        var seen = new List<string>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Name == "tasselli.webhooks.receiver.requests")
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, _, tags, _) =>
            {
                lock (seen)
                {
                    seen.Add(
                        string.Join(
                            ",",
                            tags.ToArray()
                                .Select(tag => tag.Key + "=" + tag.Value)
                        )
                    );
                }
            }
        );
        listener.Start();
        await action();
        lock (seen)
        {
            return [.. seen];
        }
    }

    private static byte[] StandardKey()
    {
        Assert.True(
            StandardWebhookSigner.TryParseSecret(
                StandardWebhookSigner.GenerateSecret(),
                out byte[] key
            )
        );
        return key;
    }

    private static string Code(string text)
    {
        using var document = JsonDocument.Parse(text);
        return document
            .RootElement.GetProperty("error")
            .GetProperty("code")
            .GetString()!;
    }

    // The envelope without the trace id, so two answers compare equal.
    private static string Strip(string text)
    {
        using var document = JsonDocument.Parse(text);
        JsonElement error = document.RootElement.GetProperty("error");
        return error.GetProperty("code").GetString()
            + "|"
            + error.GetProperty("description").GetString();
    }

    private sealed class ThrowingStore : IWebhookReceiptStore
    {
        public Task<WebhookReceiptClaim> ClaimAsync(
            WebhookReceiptKey key,
            TimeSpan lease,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("The store is down.");

        public Task CompleteAsync(
            WebhookReceiptKey key,
            Guid leaseToken,
            DateTimeOffset expires,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("The store is down.");

        public Task ReleaseAsync(
            WebhookReceiptKey key,
            Guid leaseToken,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("The store is down.");
    }

    // The EF store, with a complete or a release that can fail.
    private sealed class FailingStore : IWebhookReceiptStore
    {
        public EfWebhookReceiptStore<WebhookReceiptFixture.ReceiptContext> Inner { get; set; } =
            null!;

        public bool FailComplete { get; set; }

        public bool FailRelease { get; set; }

        public Task<WebhookReceiptClaim> ClaimAsync(
            WebhookReceiptKey key,
            TimeSpan lease,
            CancellationToken cancellationToken
        ) => Inner.ClaimAsync(key, lease, cancellationToken);

        public Task CompleteAsync(
            WebhookReceiptKey key,
            Guid leaseToken,
            DateTimeOffset expires,
            CancellationToken cancellationToken
        ) =>
            FailComplete
                ? throw new InvalidOperationException("The store is down.")
                : Inner.CompleteAsync(
                    key,
                    leaseToken,
                    expires,
                    cancellationToken
                );

        public Task ReleaseAsync(
            WebhookReceiptKey key,
            Guid leaseToken,
            CancellationToken cancellationToken
        ) =>
            FailRelease
                ? throw new InvalidOperationException("The store is down.")
                : Inner.ReleaseAsync(key, leaseToken, cancellationToken);
    }

    // A request body that counts the bytes the server side read from it.
    private sealed class CountingStream(Stream inner) : Stream
    {
        private long _consumed;

        public long Consumed => Interlocked.Read(ref _consumed);

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = inner.Read(buffer, offset, count);
            Interlocked.Add(ref _consumed, read);
            return read;
        }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default
        )
        {
            int read = await inner.ReadAsync(buffer, cancellationToken);
            Interlocked.Add(ref _consumed, read);
            return read;
        }

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken
        ) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken)
                .AsTask();

        public override void Flush() { }

        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) =>
            throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();
    }

    // The warnings, errors and exceptions any component logs.
    private sealed class WarningLogs : ILoggerProvider
    {
        public List<string> Lines { get; } = [];

        public ILogger CreateLogger(string categoryName) =>
            new Capture(this, categoryName);

        public void Dispose() { }

        private sealed class Capture(WarningLogs owner, string category)
            : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter
            )
            {
                if (logLevel < LogLevel.Warning && exception is null)
                {
                    return;
                }
                lock (owner.Lines)
                {
                    owner.Lines.Add(
                        category + ": " + formatter(state, exception)
                    );
                }
            }
        }
    }

    private sealed class ReceiverSignals : ISecuritySignalWriter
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

        public string[] Rules()
        {
            lock (Written)
            {
                return [.. Written.Select(signal => signal.Rule)];
            }
        }
    }

    // A web host with one receiver on the EF receipt store over SQLite or the
    // test server, or the memory store, and handlers that record what they
    // saw.
    private sealed class ReceiverFixture : IAsyncDisposable
    {
        private WebApplication _app = null!;
        private int _runs;

        public WebhookReceiptFixture Receipts { get; private set; } = null!;

        public TestClock Clock => Receipts.Clock;

        public HttpClient Client { get; private set; } = null!;

        public byte[] Key { get; } = StandardKey();

        public int Runs => _runs;

        public List<IWebhookReceiptFeature> Features { get; } = [];

        public List<string> Bodies { get; } = [];

        public Func<HttpContext, IResult>? Answer { get; set; }

        public Func<Task>? Wait { get; set; }

        public CountingStream? LastBody { get; private set; }

        public static async Task<ReceiverFixture> CreateAsync(
            Action<WebhookReceiverOptions>? configure = null,
            string name = "billing",
            string route = "/hooks/billing",
            IWebhookReceiptStore? store = null,
            ISecuritySignalWriter? signals = null,
            bool memory = false,
            bool server = false,
            ILoggerProvider? logs = null
        )
        {
            var fixture = new ReceiverFixture
            {
                Receipts = await WebhookReceiptFixture.CreateAsync(server),
            };
            string secret =
                StandardWebhookSigner.SecretPrefix
                + Convert.ToBase64String(fixture.Key);
            WebApplicationBuilder builder = WebApplication.CreateBuilder(
                new WebApplicationOptions { EnvironmentName = "Development" }
            );
            builder.WebHost.UseTestServer();
            builder.Logging.ClearProviders();
            if (logs is not null)
            {
                builder.Logging.AddProvider(logs);
            }
            IServiceCollection services = builder.Services;
            services.AddSingleton<TimeProvider>(fixture.Clock);
            if (signals is not null)
            {
                services.AddSingleton(signals);
            }
            services.AddSingleton<
                IDbContextFactory<WebhookReceiptFixture.ReceiptContext>
            >(fixture.Receipts);
            if (store is not null)
            {
                services.AddSingleton(store);
            }
            else if (memory)
            {
                services.AddTasselliWebhookMemoryReceipts();
            }
            else
            {
                services.AddTasselliWebhookReceipts<WebhookReceiptFixture.ReceiptContext>();
                services.RemoveAll<IHostedService>();
            }
            services.AddTasselliWebhookReceiver(name, receiver =>
            {
                receiver.Secrets = [secret];
                configure?.Invoke(receiver);
            });
            fixture._app = builder.Build();
            fixture._app.Use(
                (http, next) =>
                {
                    var counting = new CountingStream(http.Request.Body);
                    fixture.LastBody = counting;
                    http.Request.Body = counting;
                    return next(http);
                }
            );
            fixture
                ._app.MapPost(route, async (HttpContext http) =>
                {
                    Func<HttpContext, IResult>? answer = fixture.Answer;
                    Interlocked.Increment(ref fixture._runs);
                    lock (fixture.Features)
                    {
                        fixture.Features.Add(
                            http.Features.Get<IWebhookReceiptFeature>()!
                        );
                    }
                    using var reader = new StreamReader(http.Request.Body);
                    string body = await reader.ReadToEndAsync();
                    lock (fixture.Bodies)
                    {
                        fixture.Bodies.Add(body);
                    }
                    if (fixture.Wait is { } wait)
                    {
                        await wait();
                    }
                    return answer is null
                        ? Results.Text("handled")
                        : answer(http);
                })
                .RequireWebhookSignature(name);
            fixture
                ._app.MapPost("/hooks/bound", ([FromBody] Payload payload) =>
                {
                    Interlocked.Increment(ref fixture._runs);
                    return Results.Text(payload.Type + ":" + payload.Amount);
                })
                .RequireWebhookSignature(name);
            fixture
                ._app.MapGroup("/group")
                .RequireWebhookSignature(name)
                .MapPost("/hooks", (HttpContext http) =>
                {
                    Interlocked.Increment(ref fixture._runs);
                    lock (fixture.Features)
                    {
                        fixture.Features.Add(
                            http.Features.Get<IWebhookReceiptFeature>()!
                        );
                    }
                    return Results.Text("handled");
                });
            await fixture._app.StartAsync();
            fixture.Client = fixture._app.GetTestClient();
            return fixture;
        }

        public Task<HttpResponseMessage> SendStandardAsync(
            string path,
            string id,
            byte[]? key = null,
            string body = Body,
            DateTimeOffset? timestamp = null
        )
        {
            long seconds = (timestamp ?? Clock.GetUtcNow()).ToUnixTimeSeconds();
            return SendAsync(
                path,
                body,
                new()
                {
                    ["webhook-id"] = id,
                    ["webhook-timestamp"] = seconds.ToString(
                        CultureInfo.InvariantCulture
                    ),
                    ["webhook-signature"] =
                        StandardWebhookSigner.SignatureHeader(
                            [key ?? Key],
                            id,
                            seconds,
                            Encoding.UTF8.GetBytes(body)
                        ),
                }
            );
        }

        public async Task<HttpResponseMessage> SendAsync(
            string path,
            string body,
            Dictionary<string, string> headers
        )
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path)
            {
                Content = new StringContent(body, Encoding.UTF8),
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue(
                "application/json"
            );
            foreach ((string header, string value) in headers)
            {
                request.Headers.TryAddWithoutValidation(header, value);
            }
            return await Client.SendAsync(request);
        }

        public async ValueTask DisposeAsync()
        {
            Client?.Dispose();
            if (_app is not null)
            {
                await _app.DisposeAsync();
            }
            await Receipts.DisposeAsync();
        }
    }

    private sealed record Payload(string Type, int Amount);
}
