using System.Globalization;
using System.Text.Json;
using Tasselli.Application.Services;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

[Trait("Platform", "true")]
public sealed class RuntimeDefaultsTests
{
    [Fact]
    public void ExistingStoredUtcPresentationHelperCannotRetagLocalWallClockTime()
    {
        ITimeZoneContext context = new ZoneContext();
        Assert.Throws<ArgumentException>(() =>
            context.ToTargetOffset(
                new DateTime(2026, 11, 16, 12, 0, 0, DateTimeKind.Local)
            )
        );
        DateTime utc = new(2026, 11, 16, 12, 0, 0, DateTimeKind.Utc);
        Assert.Equal(new DateTimeOffset(utc), context.ToTargetOffset(utc));
        Assert.Equal(
            new DateTimeOffset(utc),
            context.ToTargetOffset(
                DateTime.SpecifyKind(utc, DateTimeKind.Unspecified)
            )
        );
    }

    [Theory]
    [InlineData("it-IT")]
    [InlineData("en-US")]
    [InlineData("de-DE")]
    [InlineData("tr-TR")]
    public void TechnicalNumbersAndInstantsDoNotDependOnAmbientCulture(
        string locale
    )
    {
        CultureInfo before = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(locale);
            var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
            TasselliRuntime.ConfigureJson(options);
            TasselliRuntime.ConfigureJson(options);
            Assert.Equal(2, options.Converters.Count);
            Assert.Equal(
                "1234.56",
                JsonSerializer.Serialize(1234.56m, options)
            );
            Assert.Equal(
                1234.56m,
                JsonSerializer.Deserialize<decimal>("1234.56", options)
            );
            Assert.Throws<JsonException>(() =>
                JsonSerializer.Deserialize<decimal>("\"1.234,56\"", options)
            );
            Assert.Throws<JsonException>(() =>
                JsonSerializer.Deserialize<decimal>("\"1,234.56\"", options)
            );
            DateTimeOffset utc = JsonSerializer.Deserialize<DateTimeOffset>(
                "\"2026-11-16T14:00:00+02:00\"",
                options
            );
            Assert.Equal(TimeSpan.Zero, utc.Offset);
            Assert.Equal(
                new DateTimeOffset(2026, 11, 16, 12, 0, 0, TimeSpan.Zero),
                utc
            );
            Assert.Equal(
                utc,
                JsonSerializer.Deserialize<DateTimeOffset>(
                    "\"2026-11-16T04:00:00-08:00\"",
                    options
                )
            );
            Assert.Equal(
                DateTimeKind.Utc,
                JsonSerializer
                    .Deserialize<DateTime>(
                        "\"2026-11-16T14:00:00+02:00\"",
                        options
                    )
                    .Kind
            );
            Assert.Equal(
                "\"2026-11-16\"",
                JsonSerializer.Serialize(new DateOnly(2026, 11, 16), options)
            );
            Assert.Null(
                JsonSerializer.Deserialize<DateTimeOffset?>("null", options)
            );
            Assert.Equal(
                CultureInfo.GetCultureInfo(locale),
                CultureInfo.CurrentCulture
            );
        }
        finally
        {
            CultureInfo.CurrentCulture = before;
        }
    }

    [Theory]
    [InlineData("2026-11-16T14:00:00")]
    [InlineData("2026-11-16")]
    [InlineData("16/11/2026 14:00")]
    public void AmbiguousInputCannotInheritDeploymentTimezone(string value)
    {
        var options = new JsonSerializerOptions();
        TasselliRuntime.ConfigureJson(options);
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<DateTimeOffset>(
                JsonSerializer.Serialize(value),
                options
            )
        );
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Deserialize<DateTime>(
                JsonSerializer.Serialize(value),
                options
            )
        );
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Serialize(new DateTime(2026, 11, 16), options)
        );
        Assert.Throws<JsonException>(() =>
            JsonSerializer.Serialize(
                new DateTime(2026, 11, 16, 12, 0, 0, DateTimeKind.Local),
                options
            )
        );
    }

    private sealed class ZoneContext : ITimeZoneContext
    {
        public string TimeZoneId => "UTC";
        public TimeZoneInfo TimeZone => TimeZoneInfo.Utc;
    }
}
