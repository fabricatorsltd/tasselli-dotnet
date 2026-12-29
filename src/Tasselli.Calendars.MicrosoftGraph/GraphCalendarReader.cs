using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars.MicrosoftGraph;

/// <summary>Reads the calendars of a Microsoft 365 account through Graph, with GET requests only.</summary>
internal sealed class GraphCalendarReader(CalendarHttp http)
    : ICalendarProviderReader
{
    private const string Root = "https://graph.microsoft.com/v1.0/";

    // Bounds on what a server can make one call do.
    private const int MaximumCalendarPages = 100;
    private const int MaximumEventPages = 500;

    private const int EventPageSize = 500;

    // Ids of events that stay the same when an event moves.
    private const string ImmutableIds = "IdType=\"ImmutableId\"";

    private const string EventFields =
        "id,changeKey,subject,start,end,isAllDay,isCancelled,showAs,sensitivity,"
        + "location,type,seriesMasterId,responseStatus,originalStartTimeZone,originalEndTimeZone";

    public CalendarProvider Provider => CalendarProvider.MicrosoftGraph;

    public async Task<ImmutableArray<CalendarInfo>> ListCalendarsAsync(
        CalendarAccessToken token,
        CancellationToken cancellationToken
    )
    {
        List<CalendarInfo> calendars = [];
        var first = new Uri(
            Root
                + "me/calendars?$select=id,name,canEdit,isDefaultCalendar&$top=100"
        );
        bool whole = await PagesAsync(
            first,
            token,
            null,
            MaximumCalendarPages,
            entry =>
            {
                CalendarJson.TryRead(() =>
                {
                    if (CalendarJson.Text(entry, "id") is { } id)
                    {
                        calendars.Add(
                            new(
                                id,
                                CalendarJson.Text(entry, "name")
                                    ?? string.Empty,
                                CalendarJson.Flag(entry, "isDefaultCalendar")
                                    == true,
                                CalendarJson.Flag(entry, "canEdit") == true
                            )
                        );
                    }
                });
                return true;
            },
            cancellationToken
        );
        // A list has no mark for being short.
        return whole
            ? [.. calendars]
            : throw new CalendarException(CalendarFailure.Rejected);
    }

    public async Task<CalendarProviderWindow> ReadAsync(
        CalendarAccessToken token,
        CalendarProviderRequest request,
        CancellationToken cancellationToken
    )
    {
        if (!IsPathId(request.CalendarId))
        {
            throw new CalendarException(CalendarFailure.CalendarNotFound);
        }
        var first = new Uri(
            string.Create(
                CultureInfo.InvariantCulture,
                $"{Root}me/calendars/{Uri.EscapeDataString(request.CalendarId)}/calendarView?startDateTime={CalendarJson.Stamp(request.AskFrom, up: false)}&endDateTime={CalendarJson.Stamp(request.AskTo, up: true)}&$select={EventFields}&$top={EventPageSize}"
            )
        );
        var events = new CalendarEventCollector(request);
        bool whole = await PagesAsync(
            first,
            token,
            ImmutableIds,
            MaximumEventPages,
            entry =>
            {
                if (!CalendarJson.TryRead(() => Read(entry, events)))
                {
                    events.Refuse();
                }
                return !events.IsOver;
            },
            cancellationToken
        );
        return events.Window(whole);
    }

    /// <summary>
    /// The day of the start or end of a whole day. Both are midnight in one
    /// zone, which Graph can give in UTC; null when no exact midnight comes out.
    /// </summary>
    internal static DateOnly? Day(
        DateTime value,
        string? timeZone,
        string? originalZone
    )
    {
        if (value.TimeOfDay == TimeSpan.Zero)
        {
            return DateOnly.FromDateTime(value);
        }
        if (
            timeZone != "UTC"
            || originalZone is null
            || !IsZoneName(originalZone)
            || !TimeZoneInfo.TryFindSystemTimeZoneById(
                originalZone,
                out TimeZoneInfo? zone
            )
        )
        {
            return null;
        }
        var utc = DateTime.SpecifyKind(value, DateTimeKind.Utc);
        DateTime local = TimeZoneInfo.ConvertTimeFromUtc(utc, zone);
        // Where the clocks go forward at midnight, that day starts later.
        bool starts =
            local.TimeOfDay == TimeSpan.Zero
            || TimeZoneInfo.ConvertTimeFromUtc(utc.AddTicks(-1), zone).Date
                < local.Date;
        return starts ? DateOnly.FromDateTime(local) : null;
    }

    // Whoever invites can name the zone, and outside Windows a name is looked
    // up as a file: nothing that leaves the folder of the zones.
    private static bool IsZoneName(string name) =>
        name.Length is > 0 and <= 64
        && name[0] != '/'
        && !name.Contains("..", StringComparison.Ordinal)
        && name.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || character is ' ' or '.' or '_' or '+' or '-' or '(' or ')' or '/'
        );

    // The characters of a Graph id. Points are not among them, so no id can
    // step out of its place in a path.
    private static bool IsPathId(string id) =>
        id.Length is > 0 and <= CalendarText.MaximumIdLength
        && id.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || character is '-' or '_' or '=' or '+' or '/'
        );

    private static void Read(JsonElement entry, CalendarEventCollector events)
    {
        string? id = CalendarJson.Text(entry, "id");
        if (CalendarJson.Flag(entry, "isCancelled") == true)
        {
            if (id is not null)
            {
                events.Remove(id);
            }
            return;
        }
        if (
            id is null
            || CalendarJson.Text(entry, "changeKey") is not { } version
            || CalendarJson.Flag(entry, "isAllDay") is not { } allDay
            || Time(entry, "start", "originalStartTimeZone", allDay)
                is not { } start
            || Time(entry, "end", "originalStartTimeZone", allDay)
                is not { } end
        )
        {
            events.Refuse();
            return;
        }
        events.Add(
            new(id, version, start, end)
            {
                SeriesId = CalendarJson.Text(entry, "seriesMasterId"),
                Title = CalendarJson.Text(entry, "subject"),
                Location = CalendarJson.Member(entry, "location") is { } place
                    ? CalendarJson.Text(place, "displayName")
                    : null,
                Availability = CalendarJson.Text(entry, "showAs") switch
                {
                    "free" => CalendarAvailability.Free,
                    "tentative" => CalendarAvailability.Tentative,
                    "busy" => CalendarAvailability.Busy,
                    "oof" => CalendarAvailability.OutOfOffice,
                    "workingElsewhere" => CalendarAvailability.WorkingElsewhere,
                    _ => CalendarAvailability.Unknown,
                },
                IsPrivate =
                    CalendarJson.Text(entry, "sensitivity")
                        is "personal"
                            or "private"
                            or "confidential",
                IsDeclined =
                    CalendarJson.Member(entry, "responseStatus") is { } answer
                    && CalendarJson.Text(answer, "response") == "declined",
            }
        );
    }

    private static CalendarTime? Time(
        JsonElement entry,
        string name,
        string zoneName,
        bool allDay
    )
    {
        // Without an offset: read as it is, never as the time of this machine.
        if (
            CalendarJson.Member(entry, name) is not { } time
            || !DateTime.TryParseExact(
                CalendarJson.Text(time, "dateTime"),
                "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF",
                CultureInfo.InvariantCulture,
                DateTimeStyles.None,
                out DateTime value
            )
        )
        {
            return null;
        }
        string? timeZone = CalendarJson.Text(time, "timeZone");
        if (allDay)
        {
            return
                Day(value, timeZone, CalendarJson.Text(entry, zoneName))
                    is { } day
                ? CalendarTime.On(day)
                : null;
        }
        return timeZone == "UTC"
            ? CalendarTime.At(new DateTimeOffset(value, TimeSpan.Zero))
            : null;
    }

    // False when a bound ended the reading before the last page.
    private async Task<bool> PagesAsync(
        Uri first,
        CalendarAccessToken token,
        string? prefer,
        int maximumPages,
        Func<JsonElement, bool> take,
        CancellationToken cancellationToken
    )
    {
        HashSet<string> seen = new(StringComparer.Ordinal)
        {
            first.AbsoluteUri,
        };
        Uri address = first;
        for (int page = 0; page < maximumPages; page++)
        {
            using JsonDocument answer = await http.GetAsync(
                address,
                token,
                prefer,
                null,
                cancellationToken
            );
            bool more = true;
            foreach (
                JsonElement entry in CalendarJson.Entries(
                    answer.RootElement,
                    "value"
                )
            )
            {
                // The page is read to its end: a later entry can cancel one.
                more &= take(entry);
            }
            // Only a link that is not there ends the list.
            if (
                !answer.RootElement.TryGetProperty(
                    "@odata.nextLink",
                    out JsonElement link
                )
            )
            {
                return true;
            }
            address = Next(first, link);
            if (!seen.Add(address.AbsoluteUri))
            {
                throw new CalendarException(CalendarFailure.Rejected);
            }
            if (!more)
            {
                return false;
            }
        }
        return false;
    }

    // Only the query of a link is used, on the address of the first request,
    // and only of a link that names that address.
    private static Uri Next(Uri first, JsonElement link) =>
        link.ValueKind == JsonValueKind.String
        && Uri.TryCreate(link.GetString(), UriKind.Absolute, out Uri? next)
        && next.Scheme == first.Scheme
        && next.Host == first.Host
        && next.Port == first.Port
        && next.UserInfo.Length == 0
        && next.Fragment.Length == 0
        && next.Query.Length > 1
        && Segments(next).SequenceEqual(Segments(first), StringComparer.Ordinal)
            ? new Uri(first.GetLeftPart(UriPartial.Path) + next.Query)
            : throw new CalendarException(CalendarFailure.Rejected);

    // Graph writes calendars('id') in its links for calendars/id.
    private static IEnumerable<string> Segments(Uri address)
    {
        foreach (string part in address.AbsolutePath.Split('/'))
        {
            string segment = Uri.UnescapeDataString(part);
            int key = segment.IndexOf("('", StringComparison.Ordinal);
            if (key > 0 && segment.EndsWith("')", StringComparison.Ordinal))
            {
                yield return segment[..key];
                yield return segment[
                    (key + 2)..Math.Max(key + 2, segment.Length - 2)
                ];
            }
            else
            {
                yield return segment;
            }
        }
    }
}
