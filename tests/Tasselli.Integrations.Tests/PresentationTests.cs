using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Tasselli.Application.Localization;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

[Trait("Platform", "true")]
public sealed class PresentationTests
{
    [Fact]
    public async Task ConcurrentPresentationPreservesTechnicalNumbersExplicitOffsetAndAmbientCulture()
    {
        await using WebApplication app = await StartAsync();
        using HttpClient client = app.GetTestClient();
        async Task<JsonDocument> ViewAsync(string locale, string zone)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/view");
            request.Headers.Add("x-locale", locale);
            request.Headers.Add("x-timezone", zone);
            using HttpResponseMessage response = await client.SendAsync(
                request
            );
            response.EnsureSuccessStatusCode();
            Assert.Equal(
                locale,
                response.Content.Headers.ContentLanguage.Single()
            );
            Assert.Contains("Origin", response.Headers.Vary);
            Assert.Contains("x-locale", response.Headers.Vary);
            Assert.Contains("x-timezone", response.Headers.Vary);
            Assert.Contains("Accept-Language", response.Headers.Vary);
            return JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
        }
        JsonDocument[] views = await Task.WhenAll(
            ViewAsync("it-IT", "Europe/Rome"),
            ViewAsync("en-US", "UTC")
        );
        using JsonDocument italian = views[0];
        using JsonDocument english = views[1];
        Assert.Equal(
            "1.234,56",
            italian.RootElement.GetProperty("number").GetString()
        );
        Assert.Equal(
            "1,234.56",
            english.RootElement.GetProperty("number").GetString()
        );
        Assert.Equal(
            "13:00",
            italian.RootElement.GetProperty("time").GetString()
        );
        Assert.Equal(
            "12:00",
            english.RootElement.GetProperty("time").GetString()
        );
        foreach (JsonDocument view in views)
        {
            Assert.Equal(
                1234.56m,
                view.RootElement.GetProperty("amount").GetDecimal()
            );
            Assert.Equal(
                "2026-11-16T14:00:00+02:00",
                view.RootElement.GetProperty("at").GetString()
            );
            Assert.Equal(
                CultureInfo.CurrentCulture.Name,
                view.RootElement.GetProperty("ambient").GetString()
            );
        }
    }

    [Theory]
    [InlineData("fr-FR;q=1,it-IT;q=0.9,en-US;q=0.1", "it-IT")]
    [InlineData("it-IT;q=0,en-US;q=0.5", "en-US")]
    [InlineData("fr-FR", "en-US")]
    [InlineData("it", "it-IT")]
    public async Task AcceptLanguageNegotiationIsBoundedAndDeterministic(
        string preference,
        string expected
    )
    {
        await using WebApplication app = await StartAsync();
        using HttpClient client = app.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/view");
        request.Headers.TryAddWithoutValidation("Accept-Language", preference);
        using HttpResponseMessage response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        Assert.Equal(
            expected,
            response.Content.Headers.ContentLanguage.Single()
        );
    }

    [Theory]
    [InlineData("x-locale", "fr-FR")]
    [InlineData("x-locale", "it_IT")]
    [InlineData("x-timezone", "unknown")]
    [InlineData("x-timezone", "../../etc/localtime")]
    public async Task UnsupportedOverridesCannotBecomeProcessSettings(
        string header,
        string value
    )
    {
        await using WebApplication app = await StartAsync();
        using HttpClient client = app.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/view");
        request.Headers.Add(header, value);
        using HttpResponseMessage response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl!.ToString());
    }

    [Fact]
    public void TenantOverridesAreCopiedNamespacedAndRevisionScoped()
    {
        var scope = new TranslationCatalogScope(
            "cloud",
            "fabricators.crm",
            "tenant-a"
        );
        var original = new Dictionary<string, string>
        {
            ["ticket.title"] = "Ticket",
            ["ticket.close"] = "Close",
        };
        var app = new TranslationCatalogSnapshot(
            scope with
            {
                TenantId = null,
            },
            "en-US",
            "app-v1",
            original
        );
        var tenant = new TranslationCatalogSnapshot(
            scope,
            "en-US",
            "tenant-v1",
            new Dictionary<string, string> { ["ticket.title"] = "Case" }
        );
        TranslationCatalogSnapshot resolved =
            TranslationCatalogComposer.Compose(scope, app, tenant);
        original["ticket.close"] = "changed after publication";
        Assert.Equal("Case", resolved.Messages["ticket.title"]);
        Assert.Equal("Close", resolved.Messages["ticket.close"]);
        Assert.NotEqual(
            resolved.Revision,
            TranslationCatalogComposer
                .Compose(scope, app, tenant with { Revision = "tenant-v2" })
                .Revision
        );
        Assert.NotEqual(
            TranslationCatalogComposer.Compose(scope, app).Revision,
            TranslationCatalogComposer
                .Compose(scope with { TenantId = "tenant-b" }, app)
                .Revision
        );
        Assert.Throws<ArgumentException>(() =>
            TranslationCatalogComposer.Compose(
                scope with
                {
                    TenantId = "tenant-b",
                },
                app,
                tenant
            )
        );
        Assert.Throws<ArgumentException>(() =>
            TranslationCatalogComposer.Compose(
                scope with
                {
                    AppId = "fabricators.helpdesk",
                },
                app,
                tenant
            )
        );
        Assert.Throws<ArgumentException>(() =>
            TranslationCatalogComposer.Compose(
                scope,
                app,
                tenant with
                {
                    Locale = "it-IT",
                }
            )
        );
    }

    private static async Task<WebApplication> StartAsync()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddTasselliRuntimeDefaults();
        builder.Services.AddTasselliPresentation(options =>
        {
            options.SupportedLocales = ["en-US", "it-IT"];
            options.SupportedTimeZones = ["UTC", "Europe/Rome"];
        });
        WebApplication app = builder.Build();
        app.Use(
            async (http, next) =>
            {
                http.Response.Headers.Vary = "Origin";
                await next(http);
            }
        );
        app.UseTasselliPresentation();
        app.MapGet("/view", (RequestPresentation presentation) => new
            {
                amount = 1234.56m,
                at = new DateTimeOffset(
                    2026,
                    11,
                    16,
                    14,
                    0,
                    0,
                    TimeSpan.FromHours(2)
                ),
                number = presentation.FormatNumber(1234.56m),
                time = presentation.FormatInstant(
                    new(2026, 11, 16, 12, 0, 0, TimeSpan.Zero),
                    "HH:mm"
                ),
                ambient = CultureInfo.CurrentCulture.Name,
            });
        await app.StartAsync();
        return app;
    }
}
