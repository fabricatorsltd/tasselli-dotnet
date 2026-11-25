using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Fabricators.Application.Services;
using Fabricators.Kernel.AspNetCore;
using Fabricators.Kernel.Common;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

public sealed class RequestZoneJsonTests
{
    [Theory]
    [InlineData("Europe/Rome", "2026-11-17T19:45:00Z", "+01:00")]
    [InlineData("Europe/Rome", "2026-07-17T19:45:00Z", "+02:00")]
    [InlineData("America/New_York", "2026-11-17T19:45:00Z", "-05:00")]
    [InlineData("Asia/Kathmandu", "2026-11-17T19:45:00Z", "+05:45")]
    public async Task OptInConvertsUtcOutputUsingThisRequestsZone(
        string zone,
        string instant,
        string offset
    )
    {
        await using WebApplication app = await StartAsync();
        using HttpClient client = app.GetTestClient();
        client.DefaultRequestHeaders.Add("x-timezone", zone);
        using HttpResponseMessage response = await client.GetAsync(
            "/view?at=" + instant
        );
        response.EnsureSuccessStatusCode();
        using JsonDocument json = await JsonDocument.ParseAsync(
            await response.Content.ReadAsStreamAsync()
        );
        string value = json.RootElement.GetProperty("at").GetString()!;
        Assert.EndsWith(offset, value);
        Assert.Equal(
            DateTimeOffset.Parse(instant, CultureInfo.InvariantCulture),
            DateTimeOffset.Parse(value, CultureInfo.InvariantCulture)
        );
        Assert.Equal(
            zone,
            response.Headers.GetValues("x-resolved-timezone").Single()
        );
    }

    [Fact]
    public async Task ParallelRequestsCannotReuseAnotherRequestsZone()
    {
        await using WebApplication app = await StartAsync();
        using HttpClient client = app.GetTestClient();
        await Task.WhenAll(
            Enumerable
                .Range(0, 30)
                .Select(async index =>
                {
                    bool rome = index % 2 == 0;
                    using var request = new HttpRequestMessage(
                        HttpMethod.Get,
                        "/view?at=2026-11-17T19:45:00Z"
                    );
                    request.Headers.Add(
                        "x-timezone",
                        rome ? "Europe/Rome" : "America/New_York"
                    );
                    using HttpResponseMessage response = await client.SendAsync(
                        request
                    );
                    using JsonDocument json = await JsonDocument.ParseAsync(
                        await response.Content.ReadAsStreamAsync()
                    );
                    Assert.EndsWith(
                        rome ? "+01:00" : "-05:00",
                        json.RootElement.GetProperty("at").GetString()
                    );
                })
        );
    }

    [Fact]
    public async Task DateAdoptionPreservesExistingQuotedNumberParsingAndStrictDateInput()
    {
        await using WebApplication app = await StartAsync();
        using HttpClient client = app.GetTestClient();
        using var validBody = new StringContent(
            "{\"amount\":\"1234.56\",\"at\":\"2026-11-17T20:45:00+01:00\"}",
            Encoding.UTF8,
            "application/json"
        );
        using HttpResponseMessage valid = await client.PostAsync(
            "/echo",
            validBody
        );
        Assert.Equal(HttpStatusCode.OK, valid.StatusCode);
        Echo? parsed = await valid.Content.ReadFromJsonAsync<Echo>();
        Assert.Equal(1234.56m, parsed!.Amount);
        Assert.Equal(TimeSpan.Zero, parsed.At.Offset);
        using var ambiguousBody = new StringContent(
            "{\"amount\":\"1234.56\",\"at\":\"2026-11-17T20:45:00\"}",
            Encoding.UTF8,
            "application/json"
        );
        using HttpResponseMessage ambiguous = await client.PostAsync(
            "/echo",
            ambiguousBody
        );
        Assert.Equal(HttpStatusCode.BadRequest, ambiguous.StatusCode);
    }

    [Fact]
    public void NumberAndTimestampPoliciesCanBeConfiguredIndependently()
    {
        var dates = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        FoundationRuntime.ConfigureJson(
            dates,
            new JsonTimeOptions { ConfigureNumbers = false }
        );
        Assert.Equal(
            12.34m,
            JsonSerializer.Deserialize<decimal>("\"12.34\"", dates)
        );
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<DateTimeOffset>(
                "\"2026-11-17T12:00:00\"",
                dates
            )
        );
        var numbers = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        FoundationRuntime.ConfigureJson(
            numbers,
            new JsonTimeOptions { ConfigureTimestamps = false }
        );
        Assert.Empty(numbers.Converters);
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<decimal>("\"12.34\"", numbers)
        );
    }

    [Fact]
    public void ApiHostedBackgroundWorkHasAnExplicitPresenceFlagAndStrictOptIn()
    {
        var services = new ServiceCollection();
        services.AddFoundationPresentation(_ => { });
        services.AddFoundationRequestZoneJson();
        using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        RequestPresentation fallback =
            scope.ServiceProvider.GetRequiredService<RequestPresentation>();
        Assert.False(fallback.HasHttpRequest);
        Assert.Throws<InvalidOperationException>(() =>
            fallback.RequireHttpRequest()
        );
        JsonSerializerOptions json = provider
            .GetRequiredService<
                IOptions<Microsoft.AspNetCore.Http.Json.JsonOptions>
            >()
            .Value.SerializerOptions;
        Assert.Throws<InvalidOperationException>(() =>
            JsonSerializer.Serialize(DateTimeOffset.UtcNow, json)
        );
        var strictServices = new ServiceCollection();
        strictServices.AddFoundationPresentation(options =>
            options.RequireHttpContext = true
        );
        using ServiceProvider strict = strictServices.BuildServiceProvider();
        using IServiceScope strictScope = strict.CreateScope();
        Assert.Throws<InvalidOperationException>(() =>
            strictScope.ServiceProvider.GetRequiredService<RequestPresentation>()
        );
        var workerPreferences = new RequestPresentation(
            CultureInfo.GetCultureInfo("it-IT"),
            TimeZoneInfo.FindSystemTimeZoneById("Europe/Rome")
        );
        var adapter = new PresentationTimeZoneContext(workerPreferences);
        Assert.Same(workerPreferences.TimeZone, adapter.TimeZone);
        var workerJson = new JsonSerializerOptions();
        FoundationRuntime.ConfigureJson(
            workerJson,
            new JsonTimeOptions
            {
                OutputZone = () => workerPreferences.TimeZone,
            }
        );
        Assert.EndsWith(
            "+01:00\"",
            JsonSerializer.Serialize(
                new DateTimeOffset(2026, 11, 17, 19, 45, 0, TimeSpan.Zero),
                workerJson
            )
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OptionalOrderGuardDetectsPresentationBeforeAuthentication(
        bool correctOrder
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthentication();
        builder.Services.AddFoundationPresentation(options =>
            options.RequireAuthenticationMiddleware = true
        );
        await using WebApplication app = builder.Build();
        if (correctOrder)
        {
            app.UseAuthentication();
        }
        app.UseFoundationPresentation();
        if (!correctOrder)
        {
            app.UseAuthentication();
        }
        app.MapGet("/", () => "ok");
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        if (correctOrder)
        {
            using HttpResponseMessage result = await client.GetAsync("/");
            Assert.Equal(HttpStatusCode.OK, result.StatusCode);
        }
        else
        {
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    client.GetAsync("/")
                );
            Assert.Contains("must follow UseAuthentication", error.Message);
        }
    }

    private static async Task<WebApplication> StartAsync()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddFoundationPresentation(options =>
            options.AcceptAnyResolvableTimeZone = true
        );
        builder.Services.AddFoundationRequestZoneJson();
        WebApplication app = builder.Build();
        app.UseFoundationPresentation();
        app.MapGet("/view", (DateTimeOffset at) => new { at });
        app.MapPost("/echo", (Echo value) => value);
        await app.StartAsync();
        return app;
    }

    private sealed record Echo(decimal Amount, DateTimeOffset At);
}
