using System.Text.Json;
using System.Text.Json.Serialization;

namespace Fabricators.Kernel.Common;

/// <summary>
/// Strict offset-qualified ISO input normalized to UTC; explicit output policy.
/// A zone resolver is evaluated for every write and must never capture a scoped
/// service in singleton serializer options. No ambient machine culture/zone.
/// </summary>
public sealed class OffsetTimestampConverter : JsonConverter<DateTimeOffset>
{
    private readonly bool _normalizeOutputToUtc;
    private readonly Func<TimeZoneInfo>? _outputZone;

    public OffsetTimestampConverter(
        bool normalizeOutputToUtc = false,
        Func<TimeZoneInfo>? outputZone = null
    )
    {
        if (normalizeOutputToUtc && outputZone is not null)
        {
            throw new ArgumentException(
                "Choose UTC or an output zone, not both."
            );
        }
        _normalizeOutputToUtc = normalizeOutputToUtc;
        _outputZone = outputZone;
    }

    public override DateTimeOffset Read(
        ref Utf8JsonReader reader,
        Type typeToConvert,
        JsonSerializerOptions options
    ) => FoundationRuntime.ReadInstant(ref reader);

    public override void Write(
        Utf8JsonWriter writer,
        DateTimeOffset value,
        JsonSerializerOptions options
    )
    {
        DateTimeOffset output =
            _outputZone is { } resolve
                ? TimeZoneInfo.ConvertTime(value, resolve())
            : _normalizeOutputToUtc ? value.ToUniversalTime()
            : value;
        writer.WriteStringValue(output);
    }
}
