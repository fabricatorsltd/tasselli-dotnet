using System.Collections.Immutable;

namespace Tasselli.Application.Calendars;

/// <summary>
/// Reads the connected calendars of a person. Every call asks the authority of
/// the host first and throws CalendarException when it cannot answer.
/// </summary>
public interface ICalendarReader
{
    /// <summary>
    /// The calendars the provider lists for the account, except those that
    /// cannot be understood and, at Google, those the person may only see as
    /// free or busy. A calendar that others share can be listed and refused
    /// when it is read. Needs CalendarCapability.ListCalendars.
    /// </summary>
    Task<ImmutableArray<CalendarInfo>> ListCalendarsAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// The events of one calendar that overlap a window of time, each
    /// occurrence of a series on its own. Needs CalendarCapability.Read and the
    /// calendar in CalendarConnection.ReadableCalendars. A whole day counts
    /// from midnight to midnight in UTC. Cancelled events are left out, and at
    /// Google birthdays and working locations too. Read the window again to
    /// see what changed.
    /// </summary>
    Task<CalendarWindow> ReadAsync(
        CalendarReadRequest request,
        CancellationToken cancellationToken = default
    );
}

/// <param name="Id">For CalendarReadRequest.CalendarId and CalendarConnection.ReadableCalendars; case-sensitive.</param>
/// <param name="Name">What the person sees, cleaned and at most 256 characters. Text of the person: encode it on the page.</param>
/// <param name="IsPrimary">The main calendar of the account.</param>
/// <param name="CanWrite">Whether the person may change it at the provider. Tasselli never writes to a calendar it did not create.</param>
public sealed record CalendarInfo(
    string Id,
    string Name,
    bool IsPrimary,
    bool CanWrite
)
{
    public override string ToString() => "[calendar]";
}

/// <param name="ConnectionId">The connection to read.</param>
/// <param name="DatabaseIndex">Its database; null on a host without tenant databases.</param>
/// <param name="CalendarId">A CalendarInfo.Id.</param>
/// <param name="From">The start of the window.</param>
/// <param name="To">The end of the window, not included; at most 366 days after From.</param>
public sealed record CalendarReadRequest(
    string ConnectionId,
    short? DatabaseIndex,
    string CalendarId,
    DateTimeOffset From,
    DateTimeOffset To
)
{
    public const int MaximumDays = 366;

    /// <summary>The highest value of MaximumEvents.</summary>
    public const int EventLimit = 10_000;

    /// <summary>Where the reading stops, from 1 to EventLimit. CalendarWindow.IsComplete is then false: read a shorter window.</summary>
    public int MaximumEvents { get; init; } = 2_500;

    public override string ToString() => "[calendar read request]";
}

/// <param name="Events">In no fixed order, each id once.</param>
/// <param name="IsComplete">True when every page of the window was read and every event in it understood. Remove what is missing from your copy only then, and after a second reading that agrees: a change between two pages can hide an event once.</param>
/// <param name="Unreadable">Events of the provider that were left out because they could not be understood. Above zero IsComplete is false.</param>
public sealed record CalendarWindow(
    ImmutableArray<CalendarEvent> Events,
    bool IsComplete,
    int Unreadable
)
{
    public override string ToString() => "[calendar window]";
}

/// <summary>
/// One event, or one occurrence of a series. Its texts come from the person or
/// from whoever invited them: they are cleaned of control characters and
/// bounded, and the host encodes them on the page.
/// </summary>
/// <param name="Id">Stable while the event stays in its calendar, and unique there; case-sensitive.</param>
/// <param name="Version">Changes at each change of the event. Compare it only for equality.</param>
/// <param name="Start">The start.</param>
/// <param name="End">The end, not included. Of the same kind as Start.</param>
public sealed record CalendarEvent(
    string Id,
    string Version,
    CalendarTime Start,
    CalendarTime End
)
{
    /// <summary>The series of an occurrence; null for an event on its own.</summary>
    public string? SeriesId { get; init; }

    /// <summary>At most 1024 characters; null when the event has none.</summary>
    public string? Title { get; init; }

    /// <summary>At most 1024 characters; null when the event has none.</summary>
    public string? Location { get; init; }

    public CalendarAvailability Availability { get; init; }

    /// <summary>The person marked the event as private. Its texts are there all the same: do not show them to others.</summary>
    public bool IsPrivate { get; init; }

    /// <summary>The person refused this invitation, so it does not take their time.</summary>
    public bool IsDeclined { get; init; }

    public override string ToString() => "[calendar event]";
}

public enum CalendarAvailability
{
    /// <summary>The provider said something else, or nothing. Treat it as Busy.</summary>
    Unknown,
    Free,
    Tentative,
    Busy,
    OutOfOffice,
    WorkingElsewhere,
}

/// <summary>
/// A moment, or a whole day. A whole day is a date without a time zone: turned
/// into an instant it would move to the day before or after for someone else.
/// </summary>
public readonly record struct CalendarTime
{
    /// <summary>True for a whole day: read Date. False for a moment: read Instant.</summary>
    public bool IsDate { get; }

    /// <summary>The moment, in UTC. Throws InvalidOperationException for a whole day.</summary>
    public DateTimeOffset Instant =>
        IsDate
            ? throw new InvalidOperationException(
                "A whole day has no instant; read Date."
            )
            : field;

    /// <summary>The day. Throws InvalidOperationException for a moment.</summary>
    public DateOnly Date =>
        IsDate
            ? field
            : throw new InvalidOperationException(
                "A moment has no date without a time zone; read Instant."
            );

    private CalendarTime(DateTimeOffset instant, DateOnly date, bool isDate)
    {
        Instant = instant;
        Date = date;
        IsDate = isDate;
    }

    public static CalendarTime At(DateTimeOffset instant) =>
        new(instant.ToUniversalTime(), default, false);

    public static CalendarTime On(DateOnly date) => new(default, date, true);

    // Never the value: it is part of someone's private life.
    public override string ToString() => IsDate ? "[day]" : "[moment]";
}
