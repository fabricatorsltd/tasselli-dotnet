using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;
using Tasselli.Webhooks;
using Tasselli.Webhooks.AspNetCore;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookRouteTests
{
    private const string Url = "http://hooks.example.com:8080/in?token=abc";

    [Fact]
    public async Task AnUnauthenticatedCallerReachesNothing()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync();
        using HttpResponseMessage response = await fixture.SendAsync(
            HttpMethod.Get,
            "/webhooks/subscriptions?scope=tenant",
            user: null
        );
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(0, fixture.Access.Calls);
    }

    [Fact]
    public async Task EveryRouteAnswersTheSameNotFoundWhenAccessIsRefusedOrTheIdIsUnknown()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync();
        JsonElement created = await fixture.CreateAsync();
        string id = created
            .GetProperty("subscription")
            .GetProperty("id")
            .GetString()!;
        string secretId = created
            .GetProperty("secret")
            .GetProperty("id")
            .GetString()!;
        string unknown = Guid.NewGuid().ToString("D");
        (HttpMethod Method, string Path, string? Body)[] routes =
        [
            (HttpMethod.Get, "/webhooks/types", null),
            (HttpMethod.Get, "/webhooks/subscriptions", null),
            (
                HttpMethod.Post,
                "/webhooks/subscriptions",
                "{\"url\":\"" + Url + "\",\"allTypes\":true}"
            ),
            (HttpMethod.Get, $"/webhooks/subscriptions/{id}", null),
            (
                HttpMethod.Patch,
                $"/webhooks/subscriptions/{id}",
                "{\"url\":\"" + Url + "\",\"allTypes\":true,\"version\":1}"
            ),
            (
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/enable",
                "{\"version\":1}"
            ),
            (
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/disable",
                "{\"version\":1}"
            ),
            (HttpMethod.Delete, $"/webhooks/subscriptions/{id}", null),
            (HttpMethod.Post, $"/webhooks/subscriptions/{id}/secrets", "{}"),
            (
                HttpMethod.Delete,
                $"/webhooks/subscriptions/{id}/secrets/{secretId}",
                null
            ),
            (HttpMethod.Post, $"/webhooks/subscriptions/{id}/test", "{}"),
            (
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/recover",
                "{\"since\":\"2026-01-01T00:00:00Z\"}"
            ),
            (
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/recover-across-url-change",
                "{\"since\":\"2026-01-01T00:00:00Z\"}"
            ),
            (HttpMethod.Get, $"/webhooks/subscriptions/{id}/deliveries", null),
            (HttpMethod.Get, $"/webhooks/deliveries/{unknown}", null),
            (
                HttpMethod.Post,
                $"/webhooks/deliveries/{unknown}/redeliver",
                "{}"
            ),
        ];
        fixture.Access.Allow = _ => false;
        string? refused = null;
        foreach ((HttpMethod method, string path, string? body) in routes)
        {
            using HttpResponseMessage response = await fixture.SendAsync(
                method,
                path + Scope(path, "tenant"),
                body
            );
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            string text = Strip(await response.Content.ReadAsStringAsync());
            refused ??= text;
            Assert.Equal(refused, text);
            Assert.Contains(
                "Webhooks.NotFound",
                text,
                StringComparison.Ordinal
            );
        }
        // With access, an unknown id, another scope's id and a malformed id
        // are the same answer.
        fixture.Access.Allow = _ => true;
        foreach (
            string path in new[]
            {
                $"/webhooks/subscriptions/{unknown}?scope=tenant",
                $"/webhooks/subscriptions/{id}?scope=other",
                "/webhooks/subscriptions/not-a-guid?scope=tenant",
                $"/webhooks/subscriptions/{id}",
                $"/webhooks/subscriptions/{id}?scope=tenant&scope=tenant",
                $"/webhooks/subscriptions/{id}?scope=tasselli:account",
            }
        )
        {
            using HttpResponseMessage response = await fixture.SendAsync(
                HttpMethod.Get,
                path
            );
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal(
                refused,
                Strip(await response.Content.ReadAsStringAsync())
            );
        }
    }

    [Fact]
    public async Task ASecretAppearsOnceInTheCreateAndRotateAnswersWithNoStore()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync();
        using HttpResponseMessage response = await fixture.SendAsync(
            HttpMethod.Post,
            "/webhooks/subscriptions?scope=tenant",
            "{\"url\":\""
                + Url
                + "\",\"types\":[\"invoice.paid\"],\"description\":\"Billing\"}"
        );
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        string text = await response.Content.ReadAsStringAsync();
        using var document = JsonDocument.Parse(text);
        JsonElement value = document.RootElement.GetProperty("value");
        string secret = value
            .GetProperty("secret")
            .GetProperty("value")
            .GetString()!;
        Assert.StartsWith("whsec_", secret, StringComparison.Ordinal);
        string id = value
            .GetProperty("subscription")
            .GetProperty("id")
            .GetString()!;
        Assert.Equal(
            1,
            value.GetProperty("subscription").GetProperty("version").GetInt64()
        );
        Assert.Equal(
            "enabled",
            value.GetProperty("subscription").GetProperty("state").GetString()
        );
        using HttpResponseMessage read = await fixture.SendAsync(
            HttpMethod.Get,
            $"/webhooks/subscriptions/{id}?scope=tenant"
        );
        string readText = await read.Content.ReadAsStringAsync();
        Assert.DoesNotContain(secret, readText, StringComparison.Ordinal);
        Assert.DoesNotContain("whsec_", readText, StringComparison.Ordinal);
        Assert.Equal("no-store", read.Headers.CacheControl?.ToString());
        using HttpResponseMessage list = await fixture.SendAsync(
            HttpMethod.Get,
            "/webhooks/subscriptions?scope=tenant"
        );
        Assert.DoesNotContain(
            "whsec_",
            await list.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
        using HttpResponseMessage rotated = await fixture.SendAsync(
            HttpMethod.Post,
            $"/webhooks/subscriptions/{id}/secrets?scope=tenant",
            "{}"
        );
        Assert.Equal(HttpStatusCode.Created, rotated.StatusCode);
        Assert.Equal("no-store", rotated.Headers.CacheControl?.ToString());
        Assert.Contains(
            "whsec_",
            await rotated.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
        // Nothing the application logged holds the secret.
        Assert.DoesNotContain(
            secret,
            fixture.LogText,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task EveryUrlRefusalIsOneBodyAndOneStatus()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync(configure: options =>
            {
                options.RequireHttps = true;
                options.AllowedPorts = [443];
            });
        fixture.Store.Network.Names["private.example.com"] =
        [
            IPAddress.Parse("10.2.2.2"),
        ];
        string[] urls =
        [
            "https://127.0.0.1/a",
            "https://10.0.0.1/a",
            "https://intranet/a",
            "https://billing.internal/a",
            "https://nope.example.com/a",
            "https://private.example.com/a",
            "http://hooks.example.com/a",
        ];
        string? first = null;
        foreach (string url in urls)
        {
            using HttpResponseMessage response = await fixture.SendAsync(
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=tenant",
                "{\"url\":\"" + url + "\",\"allTypes\":true}"
            );
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            string text = Strip(await response.Content.ReadAsStringAsync());
            first ??= text;
            Assert.Equal(first, text);
        }
        Assert.Contains("Webhooks.InvalidUrl", first, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AUrlThatDoesNotParseIsRefusedWithTheSignal()
    {
        var signals = new RouteSignals();
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync(extra: services =>
                services.AddSingleton<ISecuritySignalWriter>(signals)
            );
        using HttpResponseMessage response = await fixture.SendAsync(
            HttpMethod.Post,
            "/webhooks/subscriptions?scope=tenant",
            "{\"url\":\"http://[nope\",\"allTypes\":true}"
        );
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains(
            "Webhooks.InvalidUrl",
            await response.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
        SecuritySignal signal = Assert.Single(signals.Written);
        Assert.Equal("tasselli.webhook.url-refused", signal.Rule);
        Assert.DoesNotContain("nope", signal.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ALoneSurrogateInAnyStringFieldIsABadRequest()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync();
        JsonElement created = await fixture.CreateAsync();
        string id = created
            .GetProperty("subscription")
            .GetProperty("id")
            .GetString()!;
        const string Lone = "\\ud800";
        (HttpMethod Method, string Path, string Body)[] cases =
        [
            (
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=tenant",
                "{\"url\":\"http://hooks.example.com/"
                    + Lone
                    + "\",\"allTypes\":true}"
            ),
            (
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=tenant",
                "{\"url\":\"" + Url + "\",\"types\":[\"" + Lone + "\"]}"
            ),
            (
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=tenant",
                "{\"url\":\""
                    + Url
                    + "\",\"allTypes\":true,\"description\":\""
                    + Lone
                    + "\"}"
            ),
            (
                HttpMethod.Patch,
                $"/webhooks/subscriptions/{id}?scope=tenant",
                "{\"url\":\""
                    + Url
                    + "\",\"allTypes\":true,\"description\":\""
                    + Lone
                    + "\",\"version\":1}"
            ),
            (
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/recover?scope=tenant",
                "{\"since\":\"" + Lone + "\"}"
            ),
            (
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=tenant",
                "{\"url\":\"" + Url + "\",\"allTypes\":true,\"" + Lone + "\":1}"
            ),
        ];
        foreach ((HttpMethod method, string path, string body) in cases)
        {
            using HttpResponseMessage response = await fixture.SendAsync(
                method,
                path,
                body
            );
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Contains(
                "\"Webhooks.Invalid\"",
                await response.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task ABodyThatIsNotUtf8IsABadRequest()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync();
        byte[] body = Encoding.UTF8.GetBytes(
            "{\"url\":\"" + Url + "\",\"allTypes\":true,\"description\":\"?\"}"
        );
        body[Array.LastIndexOf(body, (byte)'?')] = 0xFF;

        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "/webhooks/subscriptions?scope=tenant"
        );
        request.Headers.Add("X-Test-User", "u1");
        request.Content = new ByteArrayContent(body);
        request.Content.Headers.ContentType = new("application/json");
        using HttpResponseMessage response = await fixture.Client.SendAsync(
            request
        );

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains(
            "\"Webhooks.Invalid\"",
            await response.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ErrorsMapToTheirStatuses()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync(configure: options =>
                options.MaximumSubscriptionsPerScope = 1
            );
        JsonElement created = await fixture.CreateAsync();
        string id = created
            .GetProperty("subscription")
            .GetProperty("id")
            .GetString()!;
        Assert.Equal(
            HttpStatusCode.Conflict,
            await Code(
                fixture,
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=tenant",
                "{\"url\":\"" + Url + "\",\"allTypes\":true}"
            )
        );
        Assert.Equal(
            HttpStatusCode.BadRequest,
            await Code(
                fixture,
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=other",
                "{\"url\":\"" + Url + "\",\"types\":[\"nope.type\"]}"
            )
        );
        Assert.Equal(
            HttpStatusCode.BadRequest,
            await Code(
                fixture,
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=other",
                "{\"url\":\"" + Url + "\"}"
            )
        );
        Assert.Equal(
            HttpStatusCode.BadRequest,
            await Code(
                fixture,
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=other",
                "{\"allTypes\":true}"
            )
        );
        Assert.Equal(
            HttpStatusCode.BadRequest,
            await Code(
                fixture,
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=other",
                "{\"url\":" + "\"" + Url + "\",\"types\":\"x\"}"
            )
        );
        Assert.Equal(
            HttpStatusCode.Conflict,
            await Code(
                fixture,
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/enable?scope=tenant",
                "{\"version\":7}"
            )
        );
        Assert.Equal(
            HttpStatusCode.Conflict,
            await Code(
                fixture,
                HttpMethod.Patch,
                $"/webhooks/subscriptions/{id}?scope=tenant",
                "{\"url\":\"" + Url + "\",\"allTypes\":true,\"version\":7}"
            )
        );
        Assert.Equal(
            HttpStatusCode.BadRequest,
            await Code(
                fixture,
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/enable?scope=tenant",
                "{}"
            )
        );
        Assert.Equal(
            HttpStatusCode.Accepted,
            await Code(
                fixture,
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/test?scope=tenant",
                "{}"
            )
        );
        Assert.Equal(
            HttpStatusCode.Conflict,
            await Code(
                fixture,
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/test?scope=tenant",
                "{}"
            )
        );
        string secretId = created
            .GetProperty("secret")
            .GetProperty("id")
            .GetString()!;
        Assert.Equal(
            HttpStatusCode.Conflict,
            await Code(
                fixture,
                HttpMethod.Delete,
                $"/webhooks/subscriptions/{id}/secrets/{secretId}?scope=tenant",
                null
            )
        );
        Assert.Equal(
            HttpStatusCode.BadRequest,
            await Code(
                fixture,
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/recover?scope=tenant",
                "{\"since\":\"yesterday\"}"
            )
        );
        Assert.Equal(
            HttpStatusCode.OK,
            await Code(
                fixture,
                HttpMethod.Post,
                $"/webhooks/subscriptions/{id}/recover?scope=tenant",
                "{\"since\":\"2026-01-01T00:00:00Z\"}"
            )
        );
        Assert.Equal(
            HttpStatusCode.NoContent,
            await Code(
                fixture,
                HttpMethod.Delete,
                $"/webhooks/subscriptions/{id}?scope=tenant",
                null
            )
        );
    }

    [Fact]
    public async Task ARepeatedPropertyIsInvalidInput()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync();
        JsonElement created = await fixture.CreateAsync();
        string id = created
            .GetProperty("subscription")
            .GetProperty("id")
            .GetString()!;
        // A confirmation that shows the first url must never apply the last.
        (HttpMethod Method, string Path, string Body)[] cases =
        [
            (
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=tenant",
                "{\"url\":\"http://hooks.example.com:8080/a\","
                    + "\"url\":\"http://hooks.example.com:8080/b\","
                    + "\"allTypes\":true}"
            ),
            (
                HttpMethod.Patch,
                $"/webhooks/subscriptions/{id}?scope=tenant",
                "{\"url\":\""
                    + Url
                    + "\",\"allTypes\":true,\"version\":1,\"version\":1}"
            ),
        ];
        foreach ((HttpMethod method, string path, string body) in cases)
        {
            using HttpResponseMessage response = await fixture.SendAsync(
                method,
                path,
                body
            );
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Contains(
                "\"Webhooks.Invalid\"",
                await response.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task BodiesMustBeSmallJsonObjects()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync();
        using var form = new HttpRequestMessage(
            HttpMethod.Post,
            "/webhooks/subscriptions?scope=tenant"
        )
        {
            Content = new StringContent(
                "url=x",
                Encoding.UTF8,
                "application/x-www-form-urlencoded"
            ),
        };
        form.Headers.Add("X-Test-User", "u1");
        using HttpResponseMessage rejected = await fixture.Client.SendAsync(
            form
        );
        Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);
        string padding = new('x', 9000);
        Assert.Equal(
            HttpStatusCode.BadRequest,
            await Code(
                fixture,
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=tenant",
                "{\"url\":\"" + Url + "\",\"description\":\"" + padding + "\"}"
            )
        );
        Assert.Equal(
            HttpStatusCode.BadRequest,
            await Code(
                fixture,
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=tenant",
                "[1]"
            )
        );
        Assert.Equal(
            HttpStatusCode.BadRequest,
            await Code(
                fixture,
                HttpMethod.Post,
                "/webhooks/subscriptions?scope=tenant",
                "{broken"
            )
        );
    }

    [Fact]
    public async Task TheChangesGroupHoldsTheRoutesThatCanSendDataToANewPlace()
    {
        var hits = new List<string>();
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync(routes =>
                routes.Changes.AddEndpointFilter(
                    async (context, next) =>
                    {
                        lock (hits)
                        {
                            hits.Add(
                                context.HttpContext.Request.Method
                                    + " "
                                    + context
                                        .HttpContext.GetEndpoint()
                                        ?.DisplayName
                            );
                        }
                        return await next(context);
                    }
                )
            );
        JsonElement created = await fixture.CreateAsync();
        string id = created
            .GetProperty("subscription")
            .GetProperty("id")
            .GetString()!;
        string[] all =
        [
            $"GET /webhooks/types",
            $"GET /webhooks/subscriptions/{id}",
            $"POST /webhooks/subscriptions/{id}/disable",
            $"POST /webhooks/subscriptions/{id}/enable",
            $"POST /webhooks/subscriptions/{id}/test",
            $"POST /webhooks/subscriptions/{id}/recover",
        ];
        foreach (string call in all)
        {
            string[] parts = call.Split(' ');
            string body =
                parts[1].EndsWith("able", StringComparison.Ordinal)
                    ? "{\"version\":"
                        + (
                            parts[1]
                                .EndsWith("disable", StringComparison.Ordinal)
                                ? "1"
                                : "2"
                        )
                        + "}"
                : parts[1].EndsWith("recover", StringComparison.Ordinal)
                    ? "{\"since\":\"2026-01-01T00:00:00Z\"}"
                : "{}";
            using HttpResponseMessage response = await fixture.SendAsync(
                new HttpMethod(parts[0]),
                parts[1] + "?scope=tenant",
                parts[0] == "POST" ? body : null
            );
            Assert.True(
                response.IsSuccessStatusCode,
                call + " " + response.StatusCode
            );
        }
        Assert.Single(hits);
        await fixture.SendAsync(
            HttpMethod.Post,
            $"/webhooks/subscriptions/{id}/recover-across-url-change?scope=tenant",
            "{\"since\":\"2026-01-01T00:00:00Z\"}"
        );
        await fixture.SendAsync(
            HttpMethod.Post,
            $"/webhooks/subscriptions/{id}/secrets?scope=tenant",
            "{}"
        );
        await fixture.SendAsync(
            HttpMethod.Patch,
            $"/webhooks/subscriptions/{id}?scope=tenant",
            "{\"url\":\"" + Url + "\",\"allTypes\":true,\"version\":3}"
        );
        Assert.Equal(4, hits.Count);
    }

    [Fact]
    public async Task TheLogAndTheTestAndRedeliveryRoutesWork()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync();
        JsonElement created = await fixture.CreateAsync();
        string id = created
            .GetProperty("subscription")
            .GetProperty("id")
            .GetString()!;
        using HttpResponseMessage test = await fixture.SendAsync(
            HttpMethod.Post,
            $"/webhooks/subscriptions/{id}/test?scope=tenant",
            "{}"
        );
        Assert.Equal(HttpStatusCode.Accepted, test.StatusCode);
        string delivery;
        using (
            var document = JsonDocument.Parse(
                await test.Content.ReadAsStringAsync()
            )
        )
        {
            delivery = document
                .RootElement.GetProperty("value")
                .GetProperty("deliveryId")
                .GetString()!;
        }
        await fixture.Store.Worker().FanOutAsync(default);
        await fixture.Store.Worker().DispatchOnceAsync(default);
        using HttpResponseMessage log = await fixture.SendAsync(
            HttpMethod.Get,
            $"/webhooks/subscriptions/{id}/deliveries?scope=tenant&state=delivered&limit=5"
        );
        Assert.Equal(HttpStatusCode.OK, log.StatusCode);
        using (
            var document = JsonDocument.Parse(
                await log.Content.ReadAsStringAsync()
            )
        )
        {
            JsonElement item = Assert.Single(
                document
                    .RootElement.GetProperty("value")
                    .GetProperty("items")
                    .EnumerateArray()
            );
            Assert.Equal(
                "tasselli.webhook.ping",
                item.GetProperty("type").GetString()
            );
            Assert.Equal(
                "delivered",
                item.GetProperty("lastClass").GetString()
            );
        }
        using HttpResponseMessage detail = await fixture.SendAsync(
            HttpMethod.Get,
            $"/webhooks/deliveries/{delivery}?scope=tenant"
        );
        Assert.Equal(HttpStatusCode.OK, detail.StatusCode);
        Assert.Contains(
            "\"attempts\"",
            await detail.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
        Assert.Equal(
            HttpStatusCode.BadRequest,
            await Code(
                fixture,
                HttpMethod.Get,
                $"/webhooks/subscriptions/{id}/deliveries?scope=tenant&state=nonsense",
                null
            )
        );
        // A ping is never redelivered.
        Assert.Equal(
            HttpStatusCode.Conflict,
            await Code(
                fixture,
                HttpMethod.Post,
                $"/webhooks/deliveries/{delivery}/redeliver?scope=tenant",
                "{}"
            )
        );
        using HttpResponseMessage types = await fixture.SendAsync(
            HttpMethod.Get,
            "/webhooks/types?scope=tenant"
        );
        string typesText = await types.Content.ReadAsStringAsync();
        Assert.Contains("invoice.paid", typesText, StringComparison.Ordinal);
        Assert.DoesNotContain(
            "tasselli.webhook.ping",
            typesText,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AHostThatDoesNotMapTheRoutesHasNone()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync(map: false);
        using HttpResponseMessage response = await fixture.SendAsync(
            HttpMethod.Get,
            "/webhooks/types?scope=tenant"
        );
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task MappingNeedsTheStoreAndAnAccessPolicy()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        await using WebApplication app = builder.Build();
        Assert.Throws<InvalidOperationException>(() =>
            app.MapTasselliWebhooks("/webhooks", "tenant-admin", "webhooks")
        );
        Assert.Throws<ArgumentException>(() =>
            app.MapTasselliWebhooks("/webhooks", " ", "webhooks")
        );
    }

    [Fact]
    public async Task TheReasonsOfDeliveryControlHaveTheirWireNames()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync();
        foreach (
            (
                WebhookDisableReason reason,
                string name,
                WebhookDeliveryState state,
                WebhookDeliveryEndReason ended,
                string endName
            ) in new[]
            {
                (
                    WebhookDisableReason.Host,
                    "host",
                    WebhookDeliveryState.Failed,
                    WebhookDeliveryEndReason.Refused,
                    "refused"
                ),
                (
                    WebhookDisableReason.Rejected,
                    "rejected",
                    WebhookDeliveryState.Delivered,
                    WebhookDeliveryEndReason.Collapsed,
                    "collapsed"
                ),
            }
        )
        {
            Guid id = await fixture.Store.SubscribeAsync(name);
            await fixture.Store.PublishAsync(name);
            await fixture.Store.Worker().FanOutAsync(default);
            await fixture.Store.ReadAsync(context =>
                context
                    .Set<WebhookSubscriptionRecord>()
                    .Where(row => row.Id == id)
                    .ExecuteUpdateAsync(update =>
                        update
                            .SetProperty(
                                row => row.State,
                                WebhookSubscriptionState.Disabled
                            )
                            .SetProperty(
                                row => row.DisabledReason,
                                (WebhookDisableReason?)reason
                            )
                    )
            );
            await fixture.Store.ReadAsync(context =>
                context
                    .Set<WebhookDeliveryRecord>()
                    .ExecuteUpdateAsync(update =>
                        update
                            .SetProperty(row => row.State, state)
                            .SetProperty(
                                row => row.EndReason,
                                (WebhookDeliveryEndReason?)ended
                            )
                    )
            );
            using HttpResponseMessage subscription = await fixture.SendAsync(
                HttpMethod.Get,
                $"/webhooks/subscriptions/{id}?scope={name}"
            );
            Assert.Contains(
                "\"disabledReason\":\"" + name + "\"",
                await subscription.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
            using HttpResponseMessage deliveries = await fixture.SendAsync(
                HttpMethod.Get,
                $"/webhooks/subscriptions/{id}/deliveries?scope={name}"
            );
            Assert.Contains(
                "\"endReason\":\"" + endName + "\"",
                await deliveries.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
        }
    }

    // The body of a host without the option, to the byte, and no route.
    [Fact]
    public async Task WithoutVerificationThereIsNoRouteAndNoNewMember()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync();
        Guid id = await fixture.Store.SubscribeAsync();
        using HttpResponseMessage response = await fixture.SendAsync(
            HttpMethod.Get,
            $"/webhooks/subscriptions/{id}?scope=tenant"
        );
        string secret = (
            await fixture.Store.ReadAsync(context =>
                context.Set<WebhookSecretRecord>().AsNoTracking().SingleAsync()
            )
        ).Id.ToString("D");
        Assert.Equal(
            "{\"isSuccess\":true,\"value\":{\"id\":\""
                + id
                + "\",\"url\":\"http://hooks.example.com:8080/in?token=abc\",\"types\":[],\"allTypes\":true,\"description\":null,\"state\":\"enabled\",\"disabledReason\":null,\"createdAt\":\"2026-12-19T12:00:00+00:00\",\"urlChangedAt\":\"2026-12-19T12:00:00+00:00\",\"failingSince\":null,\"pausedUntil\":null,\"secrets\":[{\"id\":\""
                + secret
                + "\",\"createdAt\":\"2026-12-19T12:00:00+00:00\",\"expiresAt\":null}],\"version\":1},\"error\":null}",
            await response.Content.ReadAsStringAsync()
        );
        using HttpResponseMessage verify = await fixture.SendAsync(
            HttpMethod.Post,
            $"/webhooks/subscriptions/{id}/verify?scope=tenant",
            "{}"
        );
        Assert.Equal(HttpStatusCode.NotFound, verify.StatusCode);
        Assert.Empty(await verify.Content.ReadAsStringAsync());
        Assert.Empty(await fixture.Store.DeliveriesAsync());
    }

    // The two shapes are written apart: a member added to one is in the other.
    [Fact]
    public async Task VerificationAddsOnlyVerifiedAtToASubscription()
    {
        string[] off = await NamesAsync(false);
        Assert.Contains("secrets.id", off);
        string[] on = await NamesAsync(true);
        Assert.Equal([.. off, "verifiedAt"], on);

        static async Task<string[]> NamesAsync(bool verify)
        {
            await using WebhookHttpFixture fixture =
                await WebhookHttpFixture.CreateAsync(configure: options =>
                    options.VerifyEndpoints = verify
                );
            Guid id = await fixture.Store.SubscribeAsync();
            using HttpResponseMessage response = await fixture.SendAsync(
                HttpMethod.Get,
                $"/webhooks/subscriptions/{id}?scope=tenant"
            );
            using var body = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            JsonElement value = body.RootElement.GetProperty("value");
            return
            [
                .. value
                    .GetProperty("secrets")[0]
                    .EnumerateObject()
                    .Select(member => "secrets." + member.Name),
                .. value.EnumerateObject().Select(member => member.Name),
            ];
        }
    }

    [Fact]
    public async Task TheVerifyRouteQueuesAChallengeAndTheSubscriptionShowsItsProof()
    {
        int changes = 0;
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync(
                routes =>
                    routes.Changes.AddEndpointFilter(
                        async (context, next) =>
                        {
                            Interlocked.Increment(ref changes);
                            return await next(context);
                        }
                    ),
                options => options.VerifyEndpoints = true
            );
        fixture.Store.Receiver.Answer = WebhookVerificationTests.Echo;
        JsonElement created = (await fixture.CreateAsync()).GetProperty(
            "subscription"
        );
        string id = created.GetProperty("id").GetString()!;
        Assert.Equal("unverified", created.GetProperty("state").GetString());
        Assert.Equal(
            JsonValueKind.Null,
            created.GetProperty("verifiedAt").ValueKind
        );
        string path = $"/webhooks/subscriptions/{id}/verify?scope=tenant";
        using HttpResponseMessage test = await fixture.SendAsync(
            HttpMethod.Post,
            $"/webhooks/subscriptions/{id}/test?scope=tenant",
            "{}"
        );
        Assert.Equal(HttpStatusCode.Conflict, test.StatusCode);
        Assert.Contains(
            "\"Webhooks.NotVerified\"",
            await test.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );

        using HttpResponseMessage sent = await fixture.SendAsync(
            HttpMethod.Post,
            path,
            "{}"
        );
        Assert.Equal(HttpStatusCode.Accepted, sent.StatusCode);
        Assert.Equal("no-store", sent.Headers.CacheControl?.ToString());
        // Only the create passed through the routes that change the URL.
        Assert.Equal(1, changes);
        string text = await sent.Content.ReadAsStringAsync();
        string delivery = Assert
            .Single(await fixture.Store.DeliveriesAsync())
            .Id.ToString("D");
        Assert.Contains(
            "\"value\":{\"deliveryId\":\"" + delivery + "\"}",
            text,
            StringComparison.Ordinal
        );
        using HttpResponseMessage again = await fixture.SendAsync(
            HttpMethod.Post,
            path,
            "{}"
        );
        Assert.Contains(
            "\"Webhooks.TestPending\"",
            await again.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );

        await fixture.Store.PassAsync();
        fixture.Store.Clock.Advance(TimeSpan.FromMinutes(2));

        foreach (
            string read in new[]
            {
                $"/webhooks/subscriptions/{id}?scope=tenant",
                "/webhooks/subscriptions?scope=tenant",
            }
        )
        {
            using HttpResponseMessage response = await fixture.SendAsync(
                HttpMethod.Get,
                read
            );
            string body = await response.Content.ReadAsStringAsync();
            Assert.Contains(
                "\"state\":\"enabled\"",
                body,
                StringComparison.Ordinal
            );
            Assert.Contains(
                "\"version\":1,\"verifiedAt\":\"2026-12-19T12:00:00+00:00\"}",
                body,
                StringComparison.Ordinal
            );
        }
        using HttpResponseMessage verified = await fixture.SendAsync(
            HttpMethod.Post,
            path,
            "{}"
        );
        Assert.Equal(HttpStatusCode.Conflict, verified.StatusCode);
        Assert.Contains(
            "\"Webhooks.Conflict\"",
            await verified.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
        // The value the endpoint echoed is in no answer and no log.
        string nonce = fixture.Store.Receiver.Requests.Single().Text.Split('"')[
            ^2
        ];
        using HttpResponseMessage detail = await fixture.SendAsync(
            HttpMethod.Get,
            $"/webhooks/deliveries/{delivery}?scope=tenant"
        );
        Assert.Equal(43, nonce.Length);
        Assert.DoesNotContain(
            nonce,
            text + await detail.Content.ReadAsStringAsync() + fixture.LogText,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task TheVerifyRouteIsGuardedAsItsNeighboursAndTellsNothingAboutOtherTenants()
    {
        await using WebhookHttpFixture fixture =
            await WebhookHttpFixture.CreateAsync(configure: options =>
                options.VerifyEndpoints = true
            );
        Guid id = await fixture.Store.SubscribeAsync(
            state: WebhookSubscriptionState.Unverified
        );
        string path = $"/webhooks/subscriptions/{id}/verify";
        using HttpResponseMessage anonymous = await fixture.SendAsync(
            HttpMethod.Post,
            path + "?scope=tenant",
            "{}",
            user: null
        );
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        Assert.Equal(0, fixture.Access.Calls);

        fixture.Access.Allow = scope => scope != "tenant";
        string? first = null;
        foreach (
            string target in new[]
            {
                path + "?scope=tenant",
                path + "?scope=other",
                $"/webhooks/subscriptions/{Guid.NewGuid()}/verify?scope=other",
                "/webhooks/subscriptions/not-a-guid/verify?scope=other",
                path,
            }
        )
        {
            using HttpResponseMessage response = await fixture.SendAsync(
                HttpMethod.Post,
                target,
                "{}"
            );
            Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            string text = Strip(await response.Content.ReadAsStringAsync());
            first ??= text;
            Assert.Equal(first, text);
        }
        fixture.Access.Allow = _ => true;
        Assert.Equal(
            HttpStatusCode.BadRequest,
            await Code(fixture, HttpMethod.Post, path + "?scope=tenant", null)
        );
        Assert.Empty(await fixture.Store.DeliveriesAsync());

        Endpoint endpoint = Assert.Single(fixture.Endpoints, item =>
            item.DisplayName?.EndsWith("/verify", StringComparison.Ordinal)
            == true
        );
        Endpoint neighbour = Assert.Single(fixture.Endpoints, item =>
            item.DisplayName?.EndsWith("/test", StringComparison.Ordinal)
            == true
        );
        Assert.Equal(
            "webhooks",
            endpoint
                .Metadata.GetMetadata<EnableRateLimitingAttribute>()
                ?.PolicyName
        );
        Assert.Equal(
            neighbour
                .Metadata.GetOrderedMetadata<IAuthorizeData>()
                .Select(item => item.Policy),
            endpoint
                .Metadata.GetOrderedMetadata<IAuthorizeData>()
                .Select(item => item.Policy)
        );
    }

    private static string Scope(string path, string scope) =>
        (path.Contains('?', StringComparison.Ordinal) ? "&" : "?")
        + "scope="
        + scope;

    // The envelope without the trace id, so two answers compare equal.
    private static string Strip(string text)
    {
        using var document = JsonDocument.Parse(text);
        JsonElement error = document.RootElement.GetProperty("error");
        return error.GetProperty("code").GetString()
            + "|"
            + error.GetProperty("description").GetString();
    }

    private static async Task<HttpStatusCode> Code(
        WebhookHttpFixture fixture,
        HttpMethod method,
        string path,
        string? body
    )
    {
        using HttpResponseMessage response = await fixture.SendAsync(
            method,
            path,
            body
        );
        return response.StatusCode;
    }
}

// A web host over the webhook store fixture: a test authentication scheme, a
// policy and a rate limiter, and the routes. The dispatcher is not started, so
// the tests drive the deliveries.
internal sealed class WebhookHttpFixture : IAsyncDisposable
{
    private WebApplication _app = null!;

    public WebhookStoreFixture Store { get; private set; } = null!;

    public FakeAccess Access { get; } = new();

    public HttpClient Client { get; private set; } = null!;

    public IReadOnlyList<Endpoint> Endpoints =>
        _app.Services.GetRequiredService<EndpointDataSource>().Endpoints;

    public string LogText => string.Join('\n', Logs.Lines);

    private CapturingLogs Logs { get; } = new();

    public static async Task<WebhookHttpFixture> CreateAsync(
        Action<WebhookRoutes>? routes = null,
        Action<WebhookOptions>? configure = null,
        bool map = true,
        Action<IServiceCollection>? extra = null
    )
    {
        var fixture = new WebhookHttpFixture
        {
            Store = await WebhookStoreFixture.CreateAsync(configure: configure),
        };
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        IServiceCollection services = builder.Services;
        builder.Logging.ClearProviders();
        builder.Logging.AddProvider(fixture.Logs);
        services.AddSingleton<ITenantDatabaseRouter>(fixture.Store.Router);
        services.AddSingleton<TimeProvider>(fixture.Store.Clock);
        services.AddSingleton<ISecretProtector>(fixture.Store.Runtime.Secrets);
        services.AddSingleton(fixture.Store.Runtime.Payloads);
        services.AddSingleton<IWebhookHttpClientSource>(fixture.Store.Network);
        services.AddSingleton<IWebhookNameResolver>(fixture.Store.Network);
        services.AddSingleton<IWebhookAccess>(fixture.Access);
        services.AddTasselliWebhooks(
            webhooks =>
                webhooks
                    .Type("invoice.paid", type =>
                        type.Describe("An invoice was paid.")
                    )
                    .Type("invoice.voided", type =>
                        type.Describe("An invoice was voided.")
                    ),
            options =>
            {
                options.RequireHttps = false;
                options.AllowedPorts = [];
                configure?.Invoke(options);
            }
        );
        services.AddTasselliWebhookStore<WebhookStoreFixture.WebhookContext>();
        services.RemoveAll<IHostedService>();
        extra?.Invoke(services);
        services
            .AddAuthentication("test")
            .AddScheme<AuthenticationSchemeOptions, TestAuthentication>(
                "test",
                null
            );
        services
            .AddAuthorizationBuilder()
            .AddPolicy("tenant-admin", policy =>
                policy.RequireAuthenticatedUser()
            );
        services.AddRateLimiter(options =>
            options.AddFixedWindowLimiter("webhooks", limiter =>
            {
                limiter.PermitLimit = 1000;
                limiter.Window = TimeSpan.FromMinutes(1);
            })
        );
        fixture._app = builder.Build();
        fixture._app.UseAuthentication();
        fixture._app.UseAuthorization();
        fixture._app.UseRateLimiter();
        if (map)
        {
            WebhookRoutes mapped = fixture._app.MapTasselliWebhooks(
                "/webhooks",
                "tenant-admin",
                "webhooks"
            );
            routes?.Invoke(mapped);
        }
        await fixture._app.StartAsync();
        fixture.Client = fixture._app.GetTestClient();
        return fixture;
    }

    public async Task<JsonElement> CreateAsync(string scope = "tenant")
    {
        using HttpResponseMessage response = await SendAsync(
            HttpMethod.Post,
            "/webhooks/subscriptions?scope=" + scope,
            "{\"url\":\"http://hooks.example.com:8080/in?token=abc\",\"allTypes\":true}"
        );
        response.EnsureSuccessStatusCode();
        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return document.RootElement.GetProperty("value").Clone();
    }

    public async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string path,
        string? body = null,
        string? user = "u1"
    )
    {
        using var request = new HttpRequestMessage(method, path);
        if (user is not null)
        {
            request.Headers.Add("X-Test-User", user);
        }
        if (body is not null)
        {
            request.Content = new StringContent(
                body,
                Encoding.UTF8,
                "application/json"
            );
        }
        return await Client.SendAsync(request);
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await _app.DisposeAsync();
        await Store.DisposeAsync();
    }

    internal sealed class FakeAccess : IWebhookAccess
    {
        private int _calls;

        public Func<string, bool> Allow { get; set; } = _ => true;

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<bool> CanManageAsync(
            ClaimsPrincipal caller,
            string scope,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _calls);
            return ValueTask.FromResult(Allow(scope));
        }
    }

    private sealed class TestAuthentication(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder
    )
        : AuthenticationHandler<AuthenticationSchemeOptions>(
            options,
            logger,
            encoder
        )
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync() =>
            Task.FromResult(
                Request.Headers.TryGetValue(
                    "X-Test-User",
                    out Microsoft.Extensions.Primitives.StringValues user
                )
                    ? AuthenticateResult.Success(
                        new AuthenticationTicket(
                            new ClaimsPrincipal(
                                new ClaimsIdentity(
                                    [
                                        new Claim(
                                            ClaimTypes.Name,
                                            user.ToString()
                                        ),
                                    ],
                                    "test"
                                )
                            ),
                            "test"
                        )
                    )
                    : AuthenticateResult.NoResult()
            );
    }

    private sealed class CapturingLogs : ILoggerProvider
    {
        public List<string> Lines { get; } = [];

        public ILogger CreateLogger(string categoryName) => new Capture(this);

        public void Dispose() { }

        private sealed class Capture(CapturingLogs owner) : ILogger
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
                lock (owner.Lines)
                {
                    owner.Lines.Add(formatter(state, exception));
                }
            }
        }
    }
}

internal sealed class RouteSignals : ISecuritySignalWriter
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
