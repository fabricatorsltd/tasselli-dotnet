using System.Globalization;

namespace Fabricators.Kernel.Common;

/// <summary>Explicit presentation only; never establishes data/tenant authority.</summary>
public sealed record RequestPresentation(
    CultureInfo Culture,
    TimeZoneInfo TimeZone
)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public bool HasHttpRequest { get; init; }
    public bool LocaleOverrideFallback { get; init; }
    public bool TimeZoneOverrideFallback { get; init; }

    public RequestPresentation RequireHttpRequest() =>
        HasHttpRequest
            ? this
            : throw new InvalidOperationException(
                "Presentation.NoHttpRequest: provide explicit job preferences."
            );

    public string FormatNumber(decimal value, string format = "N2") =>
        value.ToString(format, Culture);

    public string FormatInstant(DateTimeOffset instant, string format = "g") =>
        TimeZoneInfo.ConvertTime(instant, TimeZone).ToString(format, Culture);

    public string FormatDate(DateOnly date, string format = "d") =>
        date.ToString(format, Culture);
}
