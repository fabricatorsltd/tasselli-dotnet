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
    /// to UTC; DateTimeOffset writes preserve their explicit offset. DateTime
    /// writes require UTC kind. DateOnly is unchanged.
    /// Configure both HTTP and any product-owned durable serializers explicitly.
    /// </summary>
    public static void ConfigureJson(JsonSerializerOptions options) =>
        ConfigureJson(options, new JsonTimeOptions());

    /// <summary>
    /// Applies an explicit timestamp output policy, snapshotted at configuration.
    /// Reconfiguration replaces Foundation's converters, leaving others intact.
    /// Configure serializers before their first use.
    /// </summary>
    public static void ConfigureJson(
        JsonSerializerOptions options,
        JsonTimeOptions timeOptions
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(timeOptions);
        options.NumberHandling = JsonNumberHandling.Strict;
        for (int index = options.Converters.Count - 1; index >= 0; index--)
        {
            if (
                options.Converters[index]
                is OffsetTimestampConverter
                    or UtcDateTimeConverter
            )
            {
                options.Converters.RemoveAt(index);
            }
        }
        options.Converters.Insert(
            0,
            new OffsetTimestampConverter(timeOptions.NormalizeOutputToUtc)
        );
        options.Converters.Insert(0, new UtcDateTimeConverter());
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

    private sealed class OffsetTimestampConverter(bool normalizeOutputToUtc)
        : JsonConverter<DateTimeOffset>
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
        ) =>
            writer.WriteStringValue(
                normalizeOutputToUtc ? value.ToUniversalTime() : value
            );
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
