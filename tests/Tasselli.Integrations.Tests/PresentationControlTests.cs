using System.Net;
using System.Text.Json;
using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Common;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;

namespace Fabricators.Integrations.Tests;

public sealed class PresentationControlTests
{
    [Theory]
    [InlineData(true, true, true, true)]
    [InlineData(false, true, true, true)]
    [InlineData(true, false, true, true)]
    [InlineData(true, true, false, true)]
    [InlineData(true, true, true, false)]
    [InlineData(false, false, false, false)]
    public async Task HeaderControlsAreIndependentAndPreserveCachePolicy(
        bool language,
        bool locale,
        bool zone,
        bool vary
    )
    {
        await using WebApplication app = await StartAsync(options =>
        {
            options.EmitContentLanguageHeader = language;
            options.EmitResolvedLocaleHeader = locale;
            options.EmitResolvedTimeZoneHeader = zone;
            options.AddVaryHeader = vary;
        });
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage response = await client.GetAsync("/view");
        Assert.Equal(
            language,
            response.Content.Headers.Contains("Content-Language")
        );
        Assert.Equal(locale, response.Headers.Contains("x-resolved-locale"));
        Assert.Equal(zone, response.Headers.Contains("x-resolved-timezone"));
        Assert.Contains("Origin", response.Headers.Vary);
        Assert.Equal(vary, response.Headers.Vary.Contains("x-locale"));
        Assert.Equal(vary, response.Headers.Vary.Contains("x-timezone"));
        Assert.Equal(vary, response.Headers.Vary.Contains("Accept-Language"));
        Assert.True(response.Headers.CacheControl?.Public);
        Assert.Equal(
            TimeSpan.FromSeconds(60),
            response.Headers.CacheControl?.MaxAge
        );
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            1234.56m,
            json.RootElement.GetProperty("amount").GetDecimal()
        );
        Assert.Equal(
            "2026-11-17T12:00:00+00:00",
            json.RootElement.GetProperty("at").GetString()
        );
    }

    [Fact]
    public async Task DisabledEmissionLeavesApplicationHeadersAndWildcardUntouched()
    {
        await using WebApplication app = await StartAsync(
            options =>
            {
                options.EmitContentLanguageHeader = false;
                options.EmitResolvedLocaleHeader = false;
                options.EmitResolvedTimeZoneHeader = false;
            },
            existingHeaders: true
        );
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage response = await client.GetAsync("/view");
        Assert.Equal(
            "fr-FR",
            Assert.Single(response.Content.Headers.ContentLanguage)
        );
        Assert.Equal(
            "consumer",
            Assert.Single(response.Headers.GetValues("x-resolved-locale"))
        );
        Assert.Equal(
            "consumer",
            Assert.Single(response.Headers.GetValues("x-resolved-timezone"))
        );
        Assert.Equal("*", Assert.Single(response.Headers.Vary));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CustomPlainTextErrorGetsOnlySafeMetadataWhenStrict(
        bool strict
    )
    {
        PresentationPreferenceError? observed = null;
        await using WebApplication app = await StartAsync(options =>
        {
            options.RejectUnsupportedOverrides = strict;
            options.OnInvalidPreferences = (http, error) =>
            {
                observed = error;
                http.Response.ContentType = "text/plain";
                return http.Response.WriteAsync(
                    "Invalid " + error.HeaderName + " value.",
                    http.RequestAborted
                );
            };
        });
        using HttpClient client = app.GetTestClient();
        client.DefaultRequestHeaders.TryAddWithoutValidation(
            "x-timezone",
            "UTC,secret-canary"
        );
        using HttpResponseMessage malformed = await client.GetAsync("/view");
        if (strict)
        {
            Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
            Assert.True(malformed.Headers.CacheControl?.NoStore);
            Assert.Equal(
                "text/plain",
                malformed.Content.Headers.ContentType?.MediaType
            );
            Assert.Equal(
                "Invalid x-timezone value.",
                await malformed.Content.ReadAsStringAsync()
            );
            Assert.Equal(
                PresentationPreferenceErrorKind.Malformed,
                observed?.Kind
            );
            Assert.DoesNotContain("secret-canary", observed?.ToString());
        }
        else
        {
            Assert.Equal(HttpStatusCode.OK, malformed.StatusCode);
            Assert.Null(observed);
        }
        client.DefaultRequestHeaders.Remove("x-timezone");
        client.DefaultRequestHeaders.Add("x-timezone", "unknown-zone");
        using HttpResponseMessage unsupported = await client.GetAsync("/view");
        Assert.Equal(
            strict ? HttpStatusCode.BadRequest : HttpStatusCode.OK,
            unsupported.StatusCode
        );
        if (strict)
        {
            Assert.Equal(
                PresentationPreferenceErrorKind.Unsupported,
                observed?.Kind
            );
        }
    }

    [Fact]
    public async Task DefaultErrorStillUsesThePublishedJsonWireShape()
    {
        await using WebApplication app = await StartAsync(_ => { });
        using HttpClient client = app.GetTestClient();
        client.DefaultRequestHeaders.Add("x-locale", "unsupported");
        using HttpResponseMessage response = await client.GetAsync("/view");
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            "application/json",
            response.Content.Headers.ContentType?.MediaType
        );
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            "Presentation.InvalidPreferences",
            json.RootElement.GetProperty("code").GetString()
        );
    }

    private static async Task<WebApplication> StartAsync(
        Action<PresentationOptions> configure,
        bool existingHeaders = false
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddFoundationPresentation(configure);
        WebApplication app = builder.Build();
        app.UseFoundationPresentation();
        app.Use(
            async (http, next) =>
            {
                http.Response.Headers.CacheControl = "public,max-age=60";
                http.Response.Headers.Vary = existingHeaders ? "*" : "Origin";
                if (existingHeaders)
                {
                    http.Response.Headers.ContentLanguage = "fr-FR";
                    http.Response.Headers["x-resolved-locale"] = "consumer";
                    http.Response.Headers["x-resolved-timezone"] = "consumer";
                }
                await next(http);
            }
        );
        app.MapGet("/view", (RequestPresentation presentation) => new
            {
                amount = 1234.56m,
                at = new DateTimeOffset(2026, 11, 17, 12, 0, 0, TimeSpan.Zero),
                zone = presentation.TimeZone.Id,
            });
        await app.StartAsync();
        return app;
    }
}
