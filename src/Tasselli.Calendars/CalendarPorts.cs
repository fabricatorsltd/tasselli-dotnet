using System.Collections.Immutable;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars;

/// <summary>
/// Gives the access token of a connection. Without a registered source every
/// call ends with CalendarFailure.AuthenticationRequired.
/// </summary>
internal interface ICalendarTokenSource
{
    Task<CalendarAccessToken> GetAsync(
        CalendarConnection connection,
        CancellationToken cancellationToken
    );

    /// <summary>Drops a token the provider refused.</summary>
    void Invalidate(CalendarAccessToken token);
}

/// <summary>A token and what it is bound to. It never prints.</summary>
internal sealed class CalendarAccessToken(
    string value,
    string connectionId,
    short? databaseIndex,
    long revision,
    CalendarProvider provider,
    CalendarCapability covers
)
{
    public string ConnectionId { get; } = connectionId;

    public short? DatabaseIndex { get; } = databaseIndex;

    public long Revision { get; } = revision;

    public CalendarProvider Provider { get; } = provider;

    /// <summary>What the consent behind the token covers.</summary>
    public CalendarCapability Covers { get; } = covers;

    public string Reveal() => value;

    /// <summary>Throws unless the token is of this connection and its consent covers the capability.</summary>
    public void RequireFor(
        CalendarConnection connection,
        CalendarCapability capability
    )
    {
        if (
            ConnectionId != connection.Id
            || DatabaseIndex != connection.DatabaseIndex
            || Revision != connection.Revision
            || Provider != connection.Provider
        )
        {
            throw new CalendarException(CalendarFailure.InvalidConfiguration);
        }
        if ((Covers & capability) != capability)
        {
            throw new CalendarException(CalendarFailure.AuthenticationRequired);
        }
    }

    public override string ToString() => "[calendar access token]";
}

internal sealed class NoCalendarTokenSource : ICalendarTokenSource
{
    public Task<CalendarAccessToken> GetAsync(
        CalendarConnection connection,
        CancellationToken cancellationToken
    ) =>
        Task.FromException<CalendarAccessToken>(
            new CalendarException(CalendarFailure.AuthenticationRequired)
        );

    public void Invalidate(CalendarAccessToken token) { }
}

/// <summary>
/// Calls one provider. It throws CalendarException, with the status 401 when
/// the token was refused. What it returns is checked again by the reader.
/// </summary>
internal interface ICalendarProviderReader : ICalendarProviderPort
{
    Task<ImmutableArray<CalendarInfo>> ListCalendarsAsync(
        CalendarAccessToken token,
        CancellationToken cancellationToken
    );

    Task<CalendarProviderWindow> ReadAsync(
        CalendarAccessToken token,
        CalendarProviderRequest request,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Writes at one provider, only under the calendar it is given, which is always
/// the stored one. It throws CalendarException as the reader does.
/// CalendarNotFound means that the calendar is gone.
/// </summary>
internal interface ICalendarProviderWriter : ICalendarProviderPort
{
    Task<bool> HasCalendarAsync(
        CalendarAccessToken token,
        string calendarId,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// The id of the new calendar. An exception with a status from 400 to 499,
    /// except 408, says that none was made; any other leaves it open.
    /// </summary>
    Task<string> CreateCalendarAsync(
        CalendarAccessToken token,
        string name,
        CancellationToken cancellationToken
    );

    /// <summary>A calendar that is already gone is a success.</summary>
    Task DeleteCalendarAsync(
        CalendarAccessToken token,
        string calendarId,
        CancellationToken cancellationToken
    );

    /// <param name="token">The token of the call.</param>
    /// <param name="calendarId">The stored calendar.</param>
    /// <param name="item">What to write. Its key is the one of CalendarEventKey, not the one of the host.</param>
    /// <param name="cancellationToken">Ends the requests.</param>
    Task PutAsync(
        CalendarAccessToken token,
        string calendarId,
        PublishedEvent item,
        CancellationToken cancellationToken
    );

    /// <summary>An event that is already gone is a success, also with its whole calendar.</summary>
    Task RemoveAsync(
        CalendarAccessToken token,
        string calendarId,
        string eventKey,
        CancellationToken cancellationToken
    );
}

internal sealed record CalendarProviderRequest(
    string CalendarId,
    DateTimeOffset From,
    DateTimeOffset To,
    int MaximumEvents
)
{
    // The farthest zones in use, ahead of UTC and behind it.
    private const long Ahead = 14 * TimeSpan.TicksPerHour;
    private const long Behind = 12 * TimeSpan.TicksPerHour;

    /// <summary>
    /// The bounds for the provider, wider than the window: it places a whole
    /// day in the zone of the calendar, and can leave out an event without
    /// length at the start. Holds decides what is in the window.
    /// </summary>
    public DateTimeOffset AskFrom =>
        new(Math.Max(From.UtcTicks - Ahead, 0), TimeSpan.Zero);

    public DateTimeOffset AskTo =>
        new(
            Math.Min(To.UtcTicks + Behind, DateTimeOffset.MaxValue.Ticks),
            TimeSpan.Zero
        );

    /// <summary>
    /// Whether the event is in the window. A whole day counts from midnight to
    /// midnight in UTC, a rule the host can apply to its copy.
    /// </summary>
    public bool Holds(CalendarEvent item)
    {
        if (item.Start.IsDate != item.End.IsDate)
        {
            // The reader counts these two as events it cannot understand.
            return true;
        }
        long start = Ticks(item.Start);
        long end = Ticks(item.End);
        if (end < start)
        {
            return true;
        }
        if (item.Start.IsDate)
        {
            // An end that equals the start is taken as one day.
            end = Math.Max(end, start + TimeSpan.TicksPerDay);
        }
        return start < To.UtcTicks
            && (end > From.UtcTicks || end == start && start >= From.UtcTicks);
    }

    public override string ToString() => "[calendar provider request]";

    private static long Ticks(CalendarTime time) =>
        time.IsDate
            ? time.Date.ToDateTime(TimeOnly.MinValue).Ticks
            : time.Instant.UtcTicks;
}

/// <param name="Events">What was understood.</param>
/// <param name="IsComplete">Every page was read.</param>
/// <param name="Unreadable">Events left out because they could not be understood.</param>
internal sealed record CalendarProviderWindow(
    ImmutableArray<CalendarEvent> Events,
    bool IsComplete,
    int Unreadable
)
{
    public override string ToString() => "[calendar provider window]";
}

/// <summary>Gathers the events of the pages of one reading.</summary>
internal sealed class CalendarEventCollector(CalendarProviderRequest request)
{
    private readonly Dictionary<string, CalendarEvent> _events = new(
        StringComparer.Ordinal
    );
    private int _unreadable;

    /// <summary>There is more than the caller takes: reading can stop.</summary>
    public bool IsOver => _events.Count > request.MaximumEvents;

    /// <summary>The later entry of an id counts, also when it is outside the window.</summary>
    public void Add(CalendarEvent item)
    {
        if (request.Holds(item))
        {
            _events[item.Id] = item;
        }
        else
        {
            _events.Remove(item.Id);
        }
    }

    /// <summary>For a cancelled event, which an earlier page can still hold.</summary>
    public void Remove(string id) => _events.Remove(id);

    public void Refuse() => _unreadable++;

    public CalendarProviderWindow Window(bool complete) =>
        new([.. _events.Values], complete, _unreadable);
}
