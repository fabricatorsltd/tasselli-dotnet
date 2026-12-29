using System.Globalization;
using System.Text.Json;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars;

/// <summary>
/// Reads the JSON of a provider. A value of another kind than expected, and a
/// text that is no valid Unicode, throws where it is read.
/// </summary>
internal static class CalendarJson
{
    /// <summary>A member that is null counts as absent.</summary>
    public static JsonElement? Member(JsonElement parent, string name) =>
        parent.TryGetProperty(name, out JsonElement value)
        && value.ValueKind != JsonValueKind.Null
            ? value
            : null;

    public static string? Text(JsonElement parent, string name) =>
        Member(parent, name)?.GetString();

    public static bool? Flag(JsonElement parent, string name) =>
        Member(parent, name)?.GetBoolean();

    /// <summary>The id of an entry; null when there is none that can be used.</summary>
    public static string? Id(JsonElement entry)
    {
        string? id = null;
        return TryRead(() => id = Text(entry, "id")) && CalendarText.IsId(id)
            ? id
            : null;
    }

    /// <summary>False when the entry cannot be understood.</summary>
    public static bool TryRead(Action read)
    {
        try
        {
            read();
            return true;
        }
        catch (Exception error)
            when (error is InvalidOperationException or FormatException)
        {
            return false;
        }
    }

    /// <summary>The list of a page; without one the page cannot be read.</summary>
    public static JsonElement.ArrayEnumerator Entries(
        JsonElement page,
        string name
    ) =>
        page.TryGetProperty(name, out JsonElement entries)
        && entries.ValueKind == JsonValueKind.Array
            ? entries.EnumerateArray()
            : throw new CalendarException(CalendarFailure.Rejected);

    /// <summary>A time in UTC for a query, in whole seconds that leave nothing of the window out.</summary>
    public static string Stamp(DateTimeOffset value, bool up)
    {
        long ticks = value.UtcTicks;
        long rest = ticks % TimeSpan.TicksPerSecond;
        ticks -= rest;
        if (
            up
            && rest > 0
            && ticks <= DateTime.MaxValue.Ticks - TimeSpan.TicksPerSecond
        )
        {
            ticks += TimeSpan.TicksPerSecond;
        }
        return new DateTime(ticks, DateTimeKind.Utc).ToString(
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture
        );
    }
}
