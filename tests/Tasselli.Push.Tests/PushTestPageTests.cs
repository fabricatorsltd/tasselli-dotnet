using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Tasselli.Push.AspNetCore;

namespace Tasselli.Push.Tests;

public sealed class PushTestPageTests
{
    [Fact]
    public async Task The_page_names_the_apps_and_no_key()
    {
        await using Site site = await Site.StartAsync();

        using HttpResponseMessage answer = await site.Client.GetAsync(
            "/push-test"
        );
        string page = await answer.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        Assert.Contains(
            """[{"name":"main","apple":true,"google":true,"web":true}]""",
            page,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("__", page, StringComparison.Ordinal);
        Assert.DoesNotContain(PushHost.KeyId, page, StringComparison.Ordinal);
        Assert.DoesNotContain("PRIVATE", page, StringComparison.Ordinal);
        Assert.Contains(
            "default-src 'none'",
            answer.Headers.GetValues("Content-Security-Policy").Single(),
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData("apple-development", true)]
    [InlineData("firebase-token", false)]
    public async Task A_push_goes_to_a_target_with_the_words_of_the_page(
        string kind,
        bool apple
    )
    {
        await using Site site = await Site.StartAsync();

        JsonObject answer = await site.SendAsync(
            kind,
            apple ? " abcdef " : "token-1",
            data: """{"link":"/orders/1"}"""
        );

        Assert.Equal("Sent", (string?)answer["outcome"]);
        Assert.Single(site.Providers.Sends);
        var payload = (JsonObject)JsonNode.Parse((string)answer["payload"]!)!;
        Assert.Equal("/orders/1", (string?)payload["link"]);
        Assert.Equal(
            ("Hi", "There"),
            apple
                ? (
                    (string?)payload["aps"]!["alert"]!["title"],
                    (string?)payload["aps"]!["alert"]!["body"]
                )
                : ((string?)payload["title"], (string?)payload["body"])
        );
    }

    [Fact]
    public async Task A_push_goes_to_a_handle_and_says_when_nobody_has_it()
    {
        await using Site site = await Site.StartAsync();
        (_, string handle, _) = await site.Phones.PhoneAsync(
            PhoneHost.Apple("aaaa")
        );

        Assert.Equal(
            "Sent",
            (string?)(await site.SendAsync("handle", handle))["outcome"]
        );
        Assert.Equal(
            "UnknownHandle",
            (string?)(await site.SendAsync("handle", "nobody"))["outcome"]
        );
        Assert.Single(site.Providers.Sends);
    }

    [Fact]
    public async Task A_push_goes_to_the_subscription_of_a_browser()
    {
        await using Site site = await Site.StartAsync();
        using var browser = new Browser();
        string subscription = JsonSerializer.Serialize(
            new
            {
                endpoint = browser.Endpoint,
                expirationTime = (long?)null,
                keys = new { p256dh = browser.P256dh, auth = browser.Auth },
            }
        );

        JsonObject answer = await site.SendAsync("web", subscription);

        Assert.Equal("Sent", (string?)answer["outcome"]);
        Assert.Equal(
            """{"title":"Hi","body":"There"}""",
            browser.Decrypt(Assert.Single(site.Providers.Sends).Bytes)
        );
    }

    [Fact]
    public async Task The_word_of_Apple_reaches_the_page()
    {
        await using Site site = await Site.StartAsync();
        site.Providers.OnSend = (_, _) =>
            Task.FromResult(Answer.Apple(400, "BadDeviceToken"));

        JsonObject answer = await site.SendAsync("apple-production", "abcd");

        Assert.Equal("Rejected", (string?)answer["outcome"]);
        Assert.Equal("BadDeviceToken", (string?)answer["reason"]);
    }

    [Theory]
    [InlineData("apple-production", "not hexadecimal", null)]
    [InlineData("apple-production", " ", null)]
    [InlineData("other", "abcd", null)]
    [InlineData("web", "https://push.example.com/a", null)]
    [InlineData("web", "[]", null)]
    [InlineData("web", """{"endpoint":"https://push.example.com/a"}""", null)]
    [InlineData("firebase-token", "abcd", """{"n":1}""")]
    [InlineData("firebase-token", "abcd", """{"n":"1","n":"2"}""")]
    [InlineData("firebase-token", "abcd", "[]")]
    [InlineData("firebase-token", "abcd", "{")]
    public async Task What_cannot_be_sent_is_explained(
        string kind,
        string recipient,
        string? data
    )
    {
        await using Site site = await Site.StartAsync();

        JsonObject answer = await site.SendAsync(
            kind,
            recipient,
            data,
            HttpStatusCode.BadRequest
        );

        Assert.EndsWith(
            ".",
            (string)answer["error"]!,
            StringComparison.Ordinal
        );
        Assert.Empty(site.Providers.Sends);
    }

    [Theory]
    [InlineData("push.example.com", "http://push.example.com")]
    [InlineData(null, "https://elsewhere.example")]
    [InlineData(null, null)]
    public async Task Another_name_or_another_site_is_refused(
        string? host,
        string? origin
    )
    {
        await using Site site = await Site.StartAsync();

        using HttpResponseMessage answer = await site.PostAsync(
            "firebase-token",
            "abcd",
            null,
            host,
            origin
        );

        Assert.Equal(HttpStatusCode.NotFound, answer.StatusCode);
        Assert.Empty(site.Providers.Sends);
        if (host is not null)
        {
            using var show = new HttpRequestMessage(
                HttpMethod.Get,
                "/push-test"
            );
            show.Headers.Host = host;
            using HttpResponseMessage page = await site.Client.SendAsync(show);
            Assert.Equal(HttpStatusCode.NotFound, page.StatusCode);
        }
    }

    [Theory]
    [InlineData("Forwarded", "for=192.0.2.1")]
    [InlineData("X-Forwarded-For", "127.0.0.1")]
    [InlineData("X-Forwarded-Host", "localhost")]
    [InlineData("X-Original-For", "192.0.2.1")]
    public async Task A_request_that_a_proxy_passed_on_is_refused(
        string header,
        string value
    )
    {
        await using Site site = await Site.StartAsync();
        site.Client.DefaultRequestHeaders.Add(header, value);

        using HttpResponseMessage page = await site.Client.GetAsync(
            "/push-test"
        );
        using HttpResponseMessage answer = await site.PostAsync(
            "firebase-token",
            "abcd",
            null,
            null,
            site.Origin
        );

        Assert.Equal(HttpStatusCode.NotFound, page.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, answer.StatusCode);
        Assert.Empty(site.Providers.Sends);
    }

    [Fact]
    public async Task A_mistake_in_the_setup_is_not_called_bad_JSON()
    {
        await using Site site = await Site.StartAsync(change: services =>
            services.RemoveAll<IPushSender>()
        );

        using HttpResponseMessage answer = await site.PostAsync(
            "firebase-token",
            "abcd",
            null,
            null,
            site.Origin
        );

        Assert.Equal(HttpStatusCode.InternalServerError, answer.StatusCode);
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    public async Task Outside_development_there_is_no_page(string environment)
    {
        await using Site site = await Site.StartAsync(environment);

        using HttpResponseMessage page = await site.Client.GetAsync(
            "/push-test"
        );
        using HttpResponseMessage answer = await site.PostAsync(
            "firebase-token",
            "abcd",
            null,
            null,
            site.Origin
        );

        Assert.Equal(HttpStatusCode.NotFound, page.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, answer.StatusCode);
    }

    private sealed class Site : IAsyncDisposable
    {
        private WebApplication _app = null!;

        public PhoneHost Phones { get; private set; } = null!;

        public FakeProviders Providers => Phones.Providers;

        public HttpClient Client { get; } = new();

        public string Origin { get; private set; } = "";

        public static async Task<Site> StartAsync(
            string environment = "Development",
            Action<IServiceCollection>? change = null
        )
        {
            var site = new Site { Phones = await PhoneHost.StartAsync() };
            WebApplicationBuilder builder = WebApplication.CreateBuilder(
                new WebApplicationOptions { EnvironmentName = environment }
            );
            builder.Logging.ClearProviders();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Services.AddSingleton<TimeProvider>(site.Phones.Clock);
            builder.Services.AddTasselliPush(options =>
            {
                options.Apps["main"] = site.Phones.App();
                options.ConfigureHandler = site.Providers.Trust;
                WebApp.Add(site.Providers, options);
            });
            builder.Services.AddSingleton(site.Phones.Sender);
            change?.Invoke(builder.Services);
            site._app = builder.Build();
            site._app.MapTasselliPushTestPage();
            await site._app.StartAsync();
            site.Origin = site
                ._app.Services.GetRequiredService<IServer>()
                .Features.Get<IServerAddressesFeature>()!
                .Addresses.Single();
            site.Client.BaseAddress = new(site.Origin);
            return site;
        }

        public async Task<HttpResponseMessage> PostAsync(
            string kind,
            string recipient,
            string? data,
            string? host,
            string? origin
        )
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Post,
                "/push-test"
            )
            {
                Content = JsonContent.Create(
                    new
                    {
                        kind,
                        recipient,
                        app = "main",
                        title = "Hi",
                        body = "There",
                        data,
                        life = 60,
                    }
                ),
            };
            request.Headers.Host = host;
            if (origin is not null)
            {
                request.Headers.Add("Origin", origin);
            }
            return await Client.SendAsync(request);
        }

        public async Task<JsonObject> SendAsync(
            string kind,
            string recipient,
            string? data = null,
            HttpStatusCode status = HttpStatusCode.OK
        )
        {
            using HttpResponseMessage answer = await PostAsync(
                kind,
                recipient,
                data,
                null,
                Origin
            );
            Assert.Equal(status, answer.StatusCode);
            return (await answer.Content.ReadFromJsonAsync<JsonObject>())!;
        }

        public async ValueTask DisposeAsync()
        {
            Client.Dispose();
            await _app.DisposeAsync();
            await Phones.DisposeAsync();
        }
    }
}
