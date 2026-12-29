using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars.Google;

/// <summary>Reads the calendars of a Google account through the Calendar API, with GET requests only.</summary>
internal sealed class GoogleCalendarReader(CalendarHttp http)
    : ICalendarProviderReader
{
    private const string Root = "https://www.googleapis.com/calendar/v3/";

    // Bounds on what a server can make one call do.
    private const int MaximumCalendarPages = 100;
    private const int MaximumEventPages = 500;
    private const int MaximumPageTokenLength = 4096;

    private const int EventPageSize = 500;

    private const string CalendarFields =
        "kind,nextPageToken,items(id,summary,summaryOverride,accessRole,primary,deleted)";

    private const string EventFields =
        "kind,nextPageToken,items(id,etag,recurringEventId,summary,location,start,end,"
        + "visibility,transparency,eventType,status,attendees(self,responseStatus))";

    public CalendarProvider Provider => CalendarProvider.Google;

    public async Task<ImmutableArray<CalendarInfo>> ListCalendarsAsync(
        CalendarAccessToken token,
        CancellationToken cancellationToken
    )
    {
        List<CalendarInfo> calendars = [];
        bool whole = await PagesAsync(
            Root
                + "users/me/calendarList?maxResults=250&fields="
                + Uri.EscapeDataString(CalendarFields),
            "calendar#calendarList",
            token,
            MaximumCalendarPages,
            entry =>
            {
                CalendarJson.TryRead(() => Read(entry, calendars));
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
        // Escaping leaves points, and these two would change the path.
        if (request.CalendarId is "." or "..")
        {
            throw new CalendarException(CalendarFailure.CalendarNotFound);
        }
        string first = string.Create(
            CultureInfo.InvariantCulture,
            $"{Root}calendars/{Uri.EscapeDataString(request.CalendarId)}/events?singleEvents=true&timeMin={Uri.EscapeDataString(CalendarJson.Stamp(request.From, up: false))}&timeMax={Uri.EscapeDataString(CalendarJson.Stamp(request.To, up: true))}&maxResults={EventPageSize}&maxAttendees=1&eventTypes=default&eventTypes=focusTime&eventTypes=fromGmail&eventTypes=outOfOffice&fields={Uri.EscapeDataString(EventFields)}"
        );
        var events = new CalendarEventCollector(request.MaximumEvents);
        bool whole = await PagesAsync(
            first,
            "calendar#events",
            token,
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

    private static void Read(JsonElement entry, List<CalendarInfo> calendars)
    {
        string? role = CalendarJson.Text(entry, "accessRole");
        if (
            CalendarJson.Flag(entry, "deleted") != true
            && role is not (null or "freeBusyReader")
            && CalendarJson.Text(entry, "id") is { } id
        )
        {
            calendars.Add(
                new(
                    id,
                    CalendarJson.Text(entry, "summaryOverride")
                        ?? CalendarJson.Text(entry, "summary")
                        ?? string.Empty,
                    CalendarJson.Flag(entry, "primary") == true,
                    role is "writer" or "owner"
                )
            );
        }
    }

    private static void Read(JsonElement entry, CalendarEventCollector events)
    {
        string? id = CalendarJson.Text(entry, "id");
        string? status = CalendarJson.Text(entry, "status");
        if (status == "cancelled")
        {
            if (id is not null)
            {
                events.Remove(id);
            }
            return;
        }
        if (
            id is null
            || CalendarJson.Text(entry, "etag") is not { } version
            || Time(entry, "start") is not { } start
            || Time(entry, "end") is not { } end
        )
        {
            events.Refuse();
            return;
        }
        events.Add(
            new(id, version, start, end)
            {
                SeriesId = CalendarJson.Text(entry, "recurringEventId"),
                Title = CalendarJson.Text(entry, "summary"),
                Location = CalendarJson.Text(entry, "location"),
                Availability = Availability(entry, status),
                IsPrivate =
                    CalendarJson.Text(entry, "visibility")
                        is "private"
                            or "confidential",
                IsDeclined = IsDeclined(entry),
            }
        );
    }

    private static CalendarAvailability Availability(
        JsonElement entry,
        string? status
    )
    {
        if (CalendarJson.Text(entry, "transparency") == "transparent")
        {
            return CalendarAvailability.Free;
        }
        if (CalendarJson.Text(entry, "eventType") == "outOfOffice")
        {
            return CalendarAvailability.OutOfOffice;
        }
        return status == "tentative"
            ? CalendarAvailability.Tentative
            : CalendarAvailability.Busy;
    }

    // With one attendee asked for, that is the person or nobody to look at.
    private static bool IsDeclined(JsonElement entry) =>
        CalendarJson.Member(entry, "attendees") is { } attendees
        && attendees
            .EnumerateArray()
            .Any(attendee =>
                CalendarJson.Flag(attendee, "self") == true
                && CalendarJson.Text(attendee, "responseStatus") == "declined"
            );

    private static CalendarTime? Time(JsonElement entry, string name)
    {
        if (CalendarJson.Member(entry, name) is not { } time)
        {
            return null;
        }
        string? date = CalendarJson.Text(time, "date");
        string? moment = CalendarJson.Text(time, "dateTime");
        if (date is not null)
        {
            return
                moment is null
                && DateOnly.TryParseExact(
                    date,
                    "yyyy-MM-dd",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.None,
                    out DateOnly day
                )
                ? CalendarTime.On(day)
                : null;
        }
        // Without an offset the parser would take the zone of this machine.
        return
            moment is not null
            && HasOffset(moment)
            && DateTimeOffset.TryParseExact(
                moment,
                "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK",
                CultureInfo.InvariantCulture,
                DateTimeStyles.None,
                out DateTimeOffset instant
            )
            ? CalendarTime.At(instant)
            : null;
    }

    private static bool HasOffset(string moment) =>
        moment.EndsWith('Z') || moment.Length > 6 && moment[^6] is '+' or '-';

    // False when a bound ended the reading before the last page.
    private async Task<bool> PagesAsync(
        string first,
        string kind,
        CalendarAccessToken token,
        int maximumPages,
        Func<JsonElement, bool> take,
        CancellationToken cancellationToken
    )
    {
        HashSet<string> seen = new(StringComparer.Ordinal);
        string address = first;
        for (int page = 0; page < maximumPages; page++)
        {
            using JsonDocument answer = await http.GetAsync(
                new Uri(address),
                token,
                null,
                Forbidden,
                cancellationToken
            );
            JsonElement root = answer.RootElement;
            if (
                !root.TryGetProperty("kind", out JsonElement found)
                || found.ValueKind != JsonValueKind.String
                || !found.ValueEquals(kind)
            )
            {
                throw new CalendarException(CalendarFailure.Rejected);
            }
            bool more = true;
            // A list without entries may leave them out altogether.
            if (root.TryGetProperty("items", out _))
            {
                foreach (
                    JsonElement entry in CalendarJson.Entries(root, "items")
                )
                {
                    // The page is read to its end: a later entry can cancel one.
                    more &= take(entry);
                }
            }
            // Only a token that is not there ends the list.
            if (!root.TryGetProperty("nextPageToken", out JsonElement next))
            {
                return true;
            }
            if (
                next.ValueKind != JsonValueKind.String
                || next.GetString()
                    is not { Length: > 0 and <= MaximumPageTokenLength } value
                || !seen.Add(value)
            )
            {
                throw new CalendarException(CalendarFailure.Rejected);
            }
            if (!more)
            {
                return false;
            }
            address = first + "&pageToken=" + Uri.EscapeDataString(value);
        }
        return false;
    }

    private static CalendarFailure? Forbidden(string reason) =>
        reason switch
        {
            "rateLimitExceeded" or "userRateLimitExceeded" or "quotaExceeded" =>
                CalendarFailure.Throttled,
            "insufficientPermissions" => CalendarFailure.AuthenticationRequired,
            _ => null,
        };
}
