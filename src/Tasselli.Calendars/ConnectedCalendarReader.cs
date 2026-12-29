using System.Collections.Immutable;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars;

/// <summary>
/// Resolves the connection, applies every rule that does not depend on the
/// provider and hands over to its reader. What the reader returns is checked,
/// bounded and cleaned before the host sees it.
/// </summary>
internal sealed class ConnectedCalendarReader(
    ICalendarConnectionAuthority authority,
    IEnumerable<ICalendarProviderReader> readers,
    TimeProvider clock,
    ICalendarTokenSource? tokens = null
) : ICalendarReader
{
    private readonly CalendarCalls<ICalendarProviderReader> _calls = new(
        authority,
        readers,
        clock,
        tokens
    );

    /// <summary>How long one call may take, all its pages included.</summary>
    public TimeSpan Limit => _calls.Limit;

    public async Task<ImmutableArray<CalendarInfo>> ListCalendarsAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken = default
    )
    {
        CalendarText.RequireConnectionId(connectionId);
        return await _calls.RunAsync(
            connectionId,
            databaseIndex,
            CalendarCapability.ListCalendars,
            null,
            (call, limit) =>
                call.AskAsync(
                    async (reader, token, cancellation) =>
                        Calendars(
                            await reader.ListCalendarsAsync(token, cancellation)
                        ),
                    limit
                ),
            cancellationToken
        );
    }

    public async Task<CalendarWindow> ReadAsync(
        CalendarReadRequest request,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        CalendarText.RequireConnectionId(request.ConnectionId);
        if (
            !CalendarText.IsId(request.CalendarId)
            || request.From >= request.To
            || request.To - request.From
                > TimeSpan.FromDays(CalendarReadRequest.MaximumDays)
            || request.MaximumEvents is < 1 or > CalendarReadRequest.EventLimit
        )
        {
            throw new ArgumentException("Invalid calendar read request.");
        }
        var asked = new CalendarProviderRequest(
            request.CalendarId,
            request.From,
            request.To,
            request.MaximumEvents
        );
        return await _calls.RunAsync(
            request.ConnectionId,
            request.DatabaseIndex,
            CalendarCapability.Read,
            connection => RequireReadable(connection, request.CalendarId),
            (call, limit) =>
                call.AskAsync(
                    async (reader, token, cancellation) =>
                    {
                        CalendarWindow window = Window(
                            asked,
                            await reader.ReadAsync(token, asked, cancellation)
                        );
                        CalendarTelemetry.Read(
                            token.Provider,
                            window.Events.Length
                        );
                        return window;
                    },
                    limit
                ),
            cancellationToken
        );
    }

    private static ImmutableArray<CalendarInfo> Calendars(
        ImmutableArray<CalendarInfo> calendars
    )
    {
        if (calendars.IsDefault)
        {
            throw new CalendarException(CalendarFailure.Rejected);
        }
        Dictionary<string, CalendarInfo> unique = new(StringComparer.Ordinal);
        foreach (CalendarInfo calendar in calendars)
        {
            // An id with a control character could be EveryCalendar, and who
            // chooses that calendar would allow all of them.
            if (CalendarText.IsId(calendar.Id))
            {
                unique[calendar.Id] = calendar with
                {
                    Name = CalendarText.Line(
                        calendar.Name,
                        CalendarText.MaximumNameLength
                    ) ?? string.Empty,
                };
            }
        }
        return [.. unique.Values];
    }

    private static CalendarWindow Window(
        CalendarProviderRequest request,
        CalendarProviderWindow window
    )
    {
        if (window.Events.IsDefault)
        {
            throw new CalendarException(CalendarFailure.Rejected);
        }
        Dictionary<string, CalendarEvent> events = new(StringComparer.Ordinal);
        int unreadable = window.Unreadable;
        foreach (CalendarEvent item in window.Events)
        {
            if (!IsReadable(item))
            {
                unreadable++;
            }
            else if (!request.Holds(item))
            {
                // The later entry of an id counts, also when it moved away.
                events.Remove(item.Id);
            }
            else
            {
                events[item.Id] = item with
                {
                    Title = CalendarText.Line(
                        item.Title,
                        CalendarText.MaximumTextLength
                    ),
                    Location = CalendarText.Line(
                        item.Location,
                        CalendarText.MaximumTextLength
                    ),
                };
            }
        }
        bool complete =
            window.IsComplete
            && unreadable == 0
            && events.Count <= request.MaximumEvents;
        return new(
            [.. events.Values.Take(request.MaximumEvents)],
            complete,
            unreadable
        );
    }

    private static bool IsReadable(CalendarEvent item) =>
        CalendarText.IsId(item.Id)
        && CalendarText.IsId(item.Version)
        && (item.SeriesId is null || CalendarText.IsId(item.SeriesId))
        && item.Start.IsDate == item.End.IsDate
        && (
            item.Start.IsDate
                ? item.End.Date >= item.Start.Date
                : item.End.Instant >= item.Start.Instant
        );

    // A consent opens every calendar, so this list is the only limit.
    private static void RequireReadable(
        CalendarConnection connection,
        string calendarId
    )
    {
        ImmutableArray<string> readable = connection.ReadableCalendars;
        if (
            readable.IsDefaultOrEmpty
            || !readable.Any(id =>
                string.Equals(id, calendarId, StringComparison.Ordinal)
                || string.Equals(
                    id,
                    CalendarConnection.EveryCalendar,
                    StringComparison.Ordinal
                )
            )
        )
        {
            throw new CalendarException(CalendarFailure.AccessDenied);
        }
    }
}
