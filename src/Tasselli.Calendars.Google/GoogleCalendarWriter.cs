using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars.Google;

/// <summary>
/// Writes to a secondary calendar of a Google account. The key of an event is
/// its id, so two writers at once meet on one event. No request sends a mail.
/// </summary>
internal sealed class GoogleCalendarWriter(CalendarHttp http)
    : ICalendarProviderWriter
{
    private const string Silent = "?sendUpdates=none";

    private const int MaximumHtmlLength = 8192;

    public CalendarProvider Provider => CalendarProvider.Google;

    // The events are asked for, and not the calendar: a consent to publish
    // alone was seen to open them.
    public async Task<bool> HasCalendarAsync(
        CalendarAccessToken token,
        string calendarId,
        CancellationToken cancellationToken
    )
    {
        try
        {
            using JsonDocument _ = await http.GetAsync(
                new Uri(
                    Calendar(calendarId) + "/events?maxResults=1&fields=kind"
                ),
                token,
                null,
                GoogleCalendarApi.Meaning,
                cancellationToken
            );
            return true;
        }
        catch (CalendarException error) when (IsGone(error))
        {
            return false;
        }
    }

    public async Task<string> CreateCalendarAsync(
        CalendarAccessToken token,
        string name,
        CancellationToken cancellationToken
    )
    {
        using JsonDocument made = await http.ChangeAsync(
            HttpMethod.Post,
            new Uri(GoogleCalendarApi.Root + "calendars?fields=id"),
            token,
            null,
            new JsonObject { ["summary"] = name },
            GoogleCalendarApi.Meaning,
            cancellationToken
        );
        return CalendarJson.Id(made.RootElement) is { } id && IsSecondary(id)
            ? id
            : throw new CalendarException(CalendarFailure.Rejected);
    }

    public Task DeleteCalendarAsync(
        CalendarAccessToken token,
        string calendarId,
        CancellationToken cancellationToken
    ) => DeleteAsync(new Uri(Calendar(calendarId)), token, cancellationToken);

    public async Task PutAsync(
        CalendarAccessToken token,
        string calendarId,
        PublishedEvent item,
        CancellationToken cancellationToken
    )
    {
        string events = Calendar(calendarId) + "/events";
        var place = new Uri(events + "/" + item.Key + Silent + "&fields=id");
        try
        {
            // Also brings back an event that was removed.
            await SendAsync(HttpMethod.Put, place);
            return;
        }
        catch (CalendarException error) when (error.StatusCode == 404)
        {
            // The event was never there, or the calendar is gone.
        }
        try
        {
            await SendAsync(
                HttpMethod.Post,
                new Uri(events + Silent + "&fields=id")
            );
            return;
        }
        catch (CalendarException error) when (error.StatusCode == 409)
        {
            // Another writer created it since.
        }
        try
        {
            await SendAsync(HttpMethod.Put, place);
        }
        catch (CalendarException error) when (error.StatusCode == 404)
        {
            // The calendar knew the event a moment ago.
            throw new CalendarException(
                CalendarFailure.Conflict,
                statusCode: 404
            );
        }

        Task SendAsync(HttpMethod method, Uri address) =>
            http.ApplyAsync(
                method,
                address,
                token,
                null,
                Body(item),
                GoogleCalendarApi.Meaning,
                cancellationToken
            );
    }

    public Task RemoveAsync(
        CalendarAccessToken token,
        string calendarId,
        string eventKey,
        CancellationToken cancellationToken
    ) =>
        DeleteAsync(
            new Uri(Calendar(calendarId) + "/events/" + eventKey + Silent),
            token,
            cancellationToken
        );

    // Every field we own, so that nothing the person changed in them stays.
    // The answer to a PUT without a field is to clear it; the texts are sent
    // empty all the same.
    private static JsonObject Body(PublishedEvent item) =>
        new()
        {
            ["id"] = item.Key,
            ["status"] = "confirmed",
            ["summary"] = item.Title,
            ["description"] = Html(item.Description),
            ["location"] = item.Location ?? string.Empty,
            ["start"] = Time(item.Start),
            ["end"] = Time(item.End),
            // Google knows free and busy alone.
            ["transparency"] = item.Availability
                is CalendarAvailability.Free
                    or CalendarAvailability.WorkingElsewhere
                ? "transparent"
                : "opaque",
            ["visibility"] = item.IsPrivate ? "private" : "default",
            ["reminders"] = new JsonObject { ["useDefault"] = false },
        };

    // Google shows a description as HTML. Only what would start a tag or an
    // entity is changed, so that a client that shows it as it is stays legible.
    // Google cuts the result without a word, also inside an entity.
    private static string Html(string? text)
    {
        var html = new StringBuilder();
        foreach (Rune rune in (text ?? string.Empty).EnumerateRunes())
        {
            string part = rune.Value switch
            {
                '&' => "&amp;",
                '<' => "&lt;",
                '>' => "&gt;",
                _ => rune.ToString(),
            };
            if (html.Length + part.Length > MaximumHtmlLength)
            {
                break;
            }
            html.Append(part);
        }
        return html.ToString();
    }

    private static JsonObject Time(CalendarTime time) =>
        time.IsDate
            ? new()
            {
                ["date"] = time.Date.ToString(
                    "yyyy-MM-dd",
                    CultureInfo.InvariantCulture
                ),
            }
            : new()
            {
                ["dateTime"] = CalendarJson.Stamp(time.Instant, up: false),
            };

    // "primary" names the main calendar of whoever asks.
    private static bool IsSecondary(string id) =>
        GoogleCalendarApi.IsPathId(id)
        && !id.Equals("primary", StringComparison.OrdinalIgnoreCase);

    private static string Calendar(string id) =>
        IsSecondary(id)
            ? GoogleCalendarApi.Calendar(id)
            : throw new CalendarException(CalendarFailure.InvalidConfiguration);

    private static bool IsGone(CalendarException error) =>
        error.StatusCode is 404 or 410;

    private async Task DeleteAsync(
        Uri address,
        CalendarAccessToken token,
        CancellationToken cancellationToken
    )
    {
        try
        {
            await http.ApplyAsync(
                HttpMethod.Delete,
                address,
                token,
                null,
                null,
                GoogleCalendarApi.Meaning,
                cancellationToken
            );
        }
        catch (CalendarException error) when (IsGone(error))
        {
            // Somebody removed it before.
        }
    }
}
