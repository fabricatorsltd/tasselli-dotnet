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
    // A whole day has no zone: these are the farthest ones in use.
    private static readonly long EarliestZone = TimeSpan.FromHours(14).Ticks;
    private static readonly long LatestZone = TimeSpan.FromHours(12).Ticks;

    private readonly Dictionary<
        CalendarProvider,
        ICalendarProviderReader
    > _readers = readers.ToDictionary(reader => reader.Provider);

    private readonly ICalendarTokenSource _tokens = tokens
        ?? new NoCalendarTokenSource();

    /// <summary>How long one call may take, all its pages included.</summary>
    public TimeSpan Limit { get; init; } = TimeSpan.FromSeconds(60);

    public async Task<ImmutableArray<CalendarInfo>> ListCalendarsAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken = default
    )
    {
        RequireConnectionId(connectionId);
        return await CallAsync(
            connectionId,
            databaseIndex,
            CalendarCapability.ListCalendars,
            null,
            async (reader, token, cancellation) =>
                Calendars(await reader.ListCalendarsAsync(token, cancellation)),
            cancellationToken
        );
    }

    public async Task<CalendarWindow> ReadAsync(
        CalendarReadRequest request,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        RequireConnectionId(request.ConnectionId);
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
        return await CallAsync(
            request.ConnectionId,
            request.DatabaseIndex,
            CalendarCapability.Read,
            request.CalendarId,
            async (reader, token, cancellation) =>
            {
                CalendarWindow window = Window(
                    request,
                    await reader.ReadAsync(
                        token,
                        new(
                            request.CalendarId,
                            request.From,
                            request.To,
                            request.MaximumEvents
                        ),
                        cancellation
                    )
                );
                CalendarTelemetry.Read(token.Provider, window.Events.Length);
                return window;
            },
            cancellationToken
        );
    }

    private static void RequireConnectionId(string connectionId)
    {
        if (!CalendarText.IsId(connectionId) || connectionId.Length > 200)
        {
            throw new ArgumentException("Invalid connection selector.");
        }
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
        CalendarReadRequest request,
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
            else if (!Overlaps(item, request.From, request.To))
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

    private static bool Overlaps(
        CalendarEvent item,
        DateTimeOffset from,
        DateTimeOffset to
    )
    {
        if (item.Start.IsDate)
        {
            // Left out only when no zone puts it in the window. The end of a
            // day that equals its start is taken as one day.
            long start = Midnight(item.Start.Date);
            long end = Math.Max(
                Midnight(item.End.Date),
                start + TimeSpan.TicksPerDay
            );
            return start - EarliestZone < to.UtcTicks
                && end + LatestZone > from.UtcTicks;
        }
        DateTimeOffset begins = item.Start.Instant;
        return begins < to
            && (
                item.End.Instant > from
                || item.End.Instant == begins && begins >= from
            );
    }

    private static long Midnight(DateOnly day) =>
        day.ToDateTime(TimeOnly.MinValue).Ticks;

    private async Task<T> CallAsync<T>(
        string connectionId,
        short? databaseIndex,
        CalendarCapability capability,
        string? calendarId,
        Func<
            ICalendarProviderReader,
            CalendarAccessToken,
            CancellationToken,
            Task<T>
        > call,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        CalendarProvider? provider = null;
        using var deadline = new CancellationTokenSource(Limit, clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            deadline.Token
        );
        try
        {
            CalendarConnection? connection = await authority.ResolveAsync(
                connectionId,
                databaseIndex,
                capability,
                linked.Token
            );
            if (
                connection is null
                || connection.Id != connectionId
                || connection.DatabaseIndex != databaseIndex
                || (connection.Capabilities & capability) != capability
            )
            {
                throw new CalendarException(CalendarFailure.AccessDenied);
            }
            provider = connection.Provider;
            CalendarTelemetry.Called(connection.Provider);
            if (calendarId is not null)
            {
                RequireReadable(connection, calendarId);
            }
            if (
                !_readers.TryGetValue(
                    connection.Provider,
                    out ICalendarProviderReader? reader
                )
            )
            {
                throw new CalendarException(CalendarFailure.Unavailable);
            }
            for (int attempt = 0; ; attempt++)
            {
                linked.Token.ThrowIfCancellationRequested();
                CalendarAccessToken token = await _tokens.GetAsync(
                    connection,
                    linked.Token
                );
                RequireToken(token, connection, capability);
                try
                {
                    return await call(reader, token, linked.Token);
                }
                catch (CalendarException error) when (error.StatusCode == 401)
                {
                    _tokens.Invalidate(token);
                    if (attempt > 0)
                    {
                        throw new CalendarException(
                            CalendarFailure.AuthenticationRequired,
                            statusCode: 401
                        );
                    }
                }
            }
        }
        catch (Exception) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (Exception error)
        {
            // Another error can name an address or a calendar, so none of it
            // goes on.
            CalendarException failure =
                error as CalendarException
                ?? new CalendarException(CalendarFailure.Unavailable);
            if (provider is { } known)
            {
                CalendarTelemetry.Failed(known, failure.Failure);
            }
            if (ReferenceEquals(error, failure))
            {
                throw;
            }
            throw failure;
        }
    }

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

    private static void RequireToken(
        CalendarAccessToken token,
        CalendarConnection connection,
        CalendarCapability capability
    )
    {
        if (
            token.ConnectionId != connection.Id
            || token.DatabaseIndex != connection.DatabaseIndex
            || token.Revision != connection.Revision
            || token.Provider != connection.Provider
        )
        {
            throw new CalendarException(CalendarFailure.InvalidConfiguration);
        }
        if ((token.Covers & capability) != capability)
        {
            throw new CalendarException(CalendarFailure.AuthenticationRequired);
        }
    }
}
