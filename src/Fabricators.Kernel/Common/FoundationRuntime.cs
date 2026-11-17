using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Fabricators.Kernel.Common;

/// <summary>Explicit host defaults for culture-independent technical contracts.</summary>
public static class FoundationRuntime
{
    /// <summary>
    /// Call once at process entry, before constructing the host or workers.
    /// Presentation may select a culture explicitly without changing wire formats.
    /// Libraries never change process-wide culture as a registration side effect.
    /// </summary>
    public static void UseInvariantCulture()
    {
        CultureInfo.DefaultThreadCurrentCulture = CultureInfo.InvariantCulture;
        CultureInfo.DefaultThreadCurrentUICulture =
            CultureInfo.InvariantCulture;
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        CultureInfo.CurrentUICulture = CultureInfo.InvariantCulture;
    }

    /// <summary>
    /// Requires JSON numbers and offset-qualified ISO instants. Reads normalize
    /// to UTC; writes reject ambiguous/local DateTime. DateOnly is unchanged.
    /// Configure both HTTP and any product-owned durable serializers explicitly.
    /// </summary>
    public static void ConfigureJson(JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.NumberHandling = JsonNumberHandling.Strict;
        if (
            !options.Converters.Any(converter =>
                converter is UtcOffsetConverter
            )
        )
        {
            options.Converters.Insert(0, new UtcOffsetConverter());
        }
        if (
            !options.Converters.Any(converter =>
                converter is UtcDateTimeConverter
            )
        )
        {
            options.Converters.Insert(0, new UtcDateTimeConverter());
        }
    }

    private static DateTimeOffset ReadInstant(ref Utf8JsonReader reader)
    {
        if (reader.TokenType != JsonTokenType.String)
        {
            throw new JsonException(
                "An offset-qualified ISO timestamp is required."
            );
        }
        string value = reader.GetString()!;
        bool qualified =
            value.Length >= 20
            && (
                value.EndsWith('Z')
                || value.Length >= 25
                    && value[^6] is '+' or '-'
                    && value[^3] == ':'
            );
        if (
            !qualified
            || !reader.TryGetDateTimeOffset(out DateTimeOffset instant)
        )
        {
            throw new JsonException(
                "An offset-qualified ISO timestamp is required."
            );
        }
        return instant.ToUniversalTime();
    }

    private sealed class UtcOffsetConverter : JsonConverter<DateTimeOffset>
    {
        public override DateTimeOffset Read(
            ref Utf8JsonReader reader,
            Type typeToConvert,
            JsonSerializerOptions options
        ) => ReadInstant(ref reader);

        public override void Write(
            Utf8JsonWriter writer,
            DateTimeOffset value,
            JsonSerializerOptions options
        ) => writer.WriteStringValue(value.ToUniversalTime());
    }

    private sealed class UtcDateTimeConverter : JsonConverter<DateTime>
    {
        public override DateTime Read(
            ref Utf8JsonReader reader,
            Type typeToConvert,
            JsonSerializerOptions options
        ) => ReadInstant(ref reader).UtcDateTime;

        public override void Write(
            Utf8JsonWriter writer,
            DateTime value,
            JsonSerializerOptions options
        )
        {
            if (value.Kind != DateTimeKind.Utc)
            {
                throw new JsonException(
                    "DateTime instants must have UTC kind."
                );
            }
            writer.WriteStringValue(value);
        }
    }
}
