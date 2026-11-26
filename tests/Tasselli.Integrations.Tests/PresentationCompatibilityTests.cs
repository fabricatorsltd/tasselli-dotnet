using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

[Trait("Platform", "true")]
public sealed class PresentationCompatibilityTests
{
    [Theory]
    [InlineData("it", "it-IT")]
    [InlineData("EN", "en-US")]
    [InlineData("it-it", "it-IT")]
    public async Task ExplicitLanguageUsesTheSameSupportedParentFallback(
        string input,
        string expected
    )
    {
        await using WebApplication app = await StartAsync();
        using HttpClient client = app.GetTestClient();
        client.DefaultRequestHeaders.Add("x-locale", input);
        client.DefaultRequestHeaders.Add("x-timezone", "europe/rome");
        using HttpResponseMessage response = await client.GetAsync(
            "/presentation"
        );
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(
            expected,
            response.Content.Headers.ContentLanguage.Single()
        );
        Assert.Equal(
            "Europe/Rome",
            response.Headers.GetValues("x-resolved-timezone").Single()
        );
    }

    [Fact]
    public async Task SfeedoConfigurationAcceptsResolvableZonesAndRecordsUnsupportedOverrideFallback()
    {
        await using WebApplication app = await StartAsync(
            strict: false,
            anyZone: true
        );
        using HttpClient client = app.GetTestClient();
        client.DefaultRequestHeaders.Add("x-locale", "unsupported-language");
        client.DefaultRequestHeaders.Add("Accept-Language", "en-US");
        client.DefaultRequestHeaders.Add("x-timezone", "unknown-zone");
        using HttpResponseMessage fallback = await client.GetAsync(
            "/presentation"
        );
        Assert.Equal(HttpStatusCode.OK, fallback.StatusCode);
        using var body = JsonDocument.Parse(
            await fallback.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            "it-IT",
            body.RootElement.GetProperty("locale").GetString()
        );
        Assert.Equal(
            "Europe/Rome",
            body.RootElement.GetProperty("zone").GetString()
        );
        Assert.True(
            body.RootElement.GetProperty("localeOverrideFallback").GetBoolean()
        );
        Assert.True(
            body.RootElement.GetProperty("timeZoneOverrideFallback")
                .GetBoolean()
        );
        Assert.Equal(
            CultureInfo.CurrentCulture.Name,
            body.RootElement.GetProperty("ambient").GetString()
        );
        client.DefaultRequestHeaders.Remove("x-locale");
        client.DefaultRequestHeaders.Remove("x-timezone");
        client.DefaultRequestHeaders.Add("x-timezone", "Asia/Tokyo");
        using HttpResponseMessage foreign = await client.GetAsync(
            "/presentation"
        );
        Assert.Equal(HttpStatusCode.OK, foreign.StatusCode);
        Assert.Equal(
            "Asia/Tokyo",
            foreign.Headers.GetValues("x-resolved-timezone").Single()
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MalformedOverridesFollowTheExplicitStrictnessPolicy(
        bool strict
    )
    {
        await using WebApplication app = await StartAsync(strict, true);
        using HttpClient client = app.GetTestClient();
        foreach (string value in new[] { "it,en", new string('x', 129), " " })
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Get,
                "/presentation"
            );
            request.Headers.TryAddWithoutValidation("x-locale", value);
            using HttpResponseMessage response = await client.SendAsync(
                request
            );
            Assert.Equal(
                strict ? HttpStatusCode.BadRequest : HttpStatusCode.OK,
                response.StatusCode
            );
        }
        using var duplicate = new HttpRequestMessage(
            HttpMethod.Get,
            "/presentation"
        );
        duplicate.Headers.TryAddWithoutValidation(
            "x-timezone",
            ["UTC", "Europe/Rome"]
        );
        using HttpResponseMessage rejected = await client.SendAsync(duplicate);
        Assert.Equal(
            strict ? HttpStatusCode.BadRequest : HttpStatusCode.OK,
            rejected.StatusCode
        );
    }

    private static async Task<WebApplication> StartAsync(
        bool strict = true,
        bool anyZone = false
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddTasselliPresentation(options =>
        {
            options.DefaultLocale = "it-IT";
            options.SupportedLocales = ["it-IT", "en-US"];
            options.DefaultTimeZone = "Europe/Rome";
            options.SupportedTimeZones = anyZone ? [] : ["UTC", "Europe/Rome"];
            options.RejectUnsupportedOverrides = strict;
            options.AcceptAnyResolvableTimeZone = anyZone;
        });
        WebApplication app = builder.Build();
        app.UseTasselliPresentation();
        app.MapGet("/presentation", (RequestPresentation presentation) => new
            {
                locale = presentation.Culture.Name,
                zone = presentation.TimeZone.Id,
                presentation.LocaleOverrideFallback,
                presentation.TimeZoneOverrideFallback,
                ambient = CultureInfo.CurrentCulture.Name,
            });
        await app.StartAsync();
        return app;
    }
}
