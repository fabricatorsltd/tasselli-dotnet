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
internal interface ICalendarProviderReader
{
    CalendarProvider Provider { get; }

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

internal sealed record CalendarProviderRequest(
    string CalendarId,
    DateTimeOffset From,
    DateTimeOffset To,
    int MaximumEvents
)
{
    public override string ToString() => "[calendar provider request]";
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
internal sealed class CalendarEventCollector(int maximum)
{
    private readonly Dictionary<string, CalendarEvent> _events = new(
        StringComparer.Ordinal
    );
    private int _unreadable;

    /// <summary>There is more than the caller takes: reading can stop.</summary>
    public bool IsOver => _events.Count > maximum;

    public void Add(CalendarEvent item) => _events[item.Id] = item;

    /// <summary>For a cancelled event, which an earlier page can still hold.</summary>
    public void Remove(string id) => _events.Remove(id);

    public void Refuse() => _unreadable++;

    public CalendarProviderWindow Window(bool complete) =>
        new([.. _events.Values], complete, _unreadable);
}
