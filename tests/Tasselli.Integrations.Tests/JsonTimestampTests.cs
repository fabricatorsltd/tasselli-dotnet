using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

[Trait("Platform", "true")]
public sealed class JsonTimestampTests
{
    [Theory]
    [InlineData("it-IT", 60)]
    [InlineData("en-US", -480)]
    [InlineData("de-DE", 345)]
    [InlineData("tr-TR", 0)]
    public void OutputPreservesExplicitOffsetAndInputStillNormalizesToUtc(
        string locale,
        int offsetMinutes
    )
    {
        CultureInfo before = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(locale);
            var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
            TasselliRuntime.ConfigureJson(options);
            DateTimeOffset instant = new(
                2026,
                11,
                17,
                20,
                45,
                0,
                TimeSpan.FromMinutes(offsetMinutes)
            );
            string json = JsonSerializer.Serialize(instant, options);
            Assert.Equal(JsonSerializer.Serialize(instant), json);
            DateTimeOffset read = JsonSerializer.Deserialize<DateTimeOffset>(
                json,
                options
            );
            Assert.Equal(TimeSpan.Zero, read.Offset);
            Assert.Equal(instant, read);
            Assert.Equal(
                "null",
                JsonSerializer.Serialize<DateTimeOffset?>(null, options)
            );
            Assert.Equal(
                json,
                JsonSerializer.Serialize<DateTimeOffset?>(instant, options)
            );
        }
        finally
        {
            CultureInfo.CurrentCulture = before;
        }
    }

    [Fact]
    public void UtcOutputIsExplicitAndReconfigurationReplacesOnlyOwnedConverters()
    {
        var options = new JsonSerializerOptions();
        var unrelated =
            new System.Text.Json.Serialization.JsonStringEnumConverter();
        options.Converters.Add(unrelated);
        TasselliRuntime.ConfigureJson(options);
        var policy = new JsonTimeOptions { NormalizeOutputToUtc = true };
        TasselliRuntime.ConfigureJson(options, policy);
        TasselliRuntime.ConfigureJson(options, policy);
        policy.NormalizeOutputToUtc = false;
        Assert.Equal(3, options.Converters.Count);
        Assert.Contains(unrelated, options.Converters);
        DateTimeOffset instant = new(
            2026,
            11,
            17,
            20,
            45,
            0,
            TimeSpan.FromHours(1)
        );
        Assert.Equal(
            "\"2026-11-17T19:45:00+00:00\"",
            JsonSerializer.Serialize(instant, options)
        );
        Assert.Equal(
            "\"2026-11-17T19:45:00Z\"",
            JsonSerializer.Serialize(instant.UtcDateTime, options)
        );
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Serialize(instant.DateTime, options)
        );
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Serialize(
                DateTime.SpecifyKind(instant.DateTime, DateTimeKind.Local),
                options
            )
        );
    }

    [Theory]
    [InlineData(false, "Europe/Rome", 11, "2026-11-17T20:45:00+01:00")]
    [InlineData(false, "Europe/Rome", 7, "2026-07-17T21:45:00+02:00")]
    [InlineData(false, "America/New_York", 11, "2026-11-17T14:45:00-05:00")]
    [InlineData(false, "America/New_York", 7, "2026-07-17T15:45:00-04:00")]
    [InlineData(true, "Europe/Rome", 11, "2026-11-17T19:45:00+00:00")]
    [InlineData(false, "UTC", 11, "2026-11-17T19:45:00+00:00")]
    public async Task HttpPresentationAndRuntimeDefaultsPreserveHandlerChosenZone(
        bool utcOnly,
        string zone,
        int month,
        string expected
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        JsonTimeOptions? captured = null;
        builder.Services.AddTasselliRuntimeDefaults(options =>
        {
            options.NormalizeOutputToUtc = utcOnly;
            captured = options;
        });
        captured!.NormalizeOutputToUtc = !utcOnly;
        builder.Services.AddTasselliPresentation(options =>
            options.SupportedTimeZones = [
                "UTC",
                "Europe/Rome",
                "America/New_York",
            ]
        );
        await using WebApplication app = builder.Build();
        app.UseTasselliPresentation();
        app.MapGet("/kickoff", (RequestPresentation presentation) =>
            new
            {
                At = TimeZoneInfo.ConvertTime(
                    new DateTimeOffset(
                        2026,
                        month,
                        17,
                        19,
                        45,
                        0,
                        TimeSpan.Zero
                    ),
                    presentation.TimeZone
                ),
                Amount = 1234.56m,
            }
        );
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/kickoff");
        request.Headers.Add("x-timezone", zone);
        using HttpResponseMessage response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        Assert.Equal(
            zone,
            Assert.Single(response.Headers.GetValues("x-resolved-timezone"))
        );
        using var body = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        Assert.Equal(expected, body.RootElement.GetProperty("at").GetString());
        Assert.Equal(
            1234.56m,
            body.RootElement.GetProperty("amount").GetDecimal()
        );
    }
}
