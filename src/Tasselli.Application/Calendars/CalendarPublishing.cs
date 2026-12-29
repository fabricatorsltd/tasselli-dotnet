namespace Tasselli.Application.Calendars;

/// <summary>
/// Writes to the one calendar that Tasselli creates for a connection. No call
/// takes the id of a calendar, so none can reach another one. Every call needs
/// CalendarCapability.Publish in the consent and from the authority of the
/// host, and throws CalendarException when it cannot answer.
/// </summary>
public interface ICalendarPublisher
{
    /// <summary>
    /// Creates the calendar of the connection and returns its id at the
    /// provider, so that a host that also reads can leave it out. One that is
    /// still there is returned as it is, with its name. Call it again after
    /// CalendarNotFound, which means that the person deleted the calendar.
    /// NameTaken asks for another name, of 1 to 200 characters on one line.
    /// Conflict means that the calendar is being created, or was asked for less
    /// than CalendarPublication.ReservedFor ago without an answer.
    /// </summary>
    Task<string> CreateCalendarAsync(
        string connectionId,
        short? databaseIndex,
        string name,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Deletes the calendar of the connection with all its events. A disconnect
    /// leaves the calendar to the person, so call this before one. A calendar
    /// that is already gone is a success.
    /// </summary>
    Task DeleteCalendarAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Creates the event with this key or makes it as given, also when the
    /// person changed it. A repeated call makes no second event, so repeat one
    /// that failed. Of two different calls at once the last wins.
    /// CalendarNotFound when there is no calendar, or no longer.
    /// </summary>
    Task PutAsync(
        string connectionId,
        short? databaseIndex,
        PublishedEvent item,
        CancellationToken cancellationToken = default
    );

    /// <summary>Deletes the event with this key; one that is already gone is a success, also with its whole calendar.</summary>
    Task RemoveAsync(
        string connectionId,
        short? databaseIndex,
        string key,
        CancellationToken cancellationToken = default
    );
}

/// <summary>
/// An event for ICalendarPublisher. It invites nobody, and reminds nobody. When
/// the person adds guests to it at Microsoft, a later change or removal can
/// make Microsoft write to them.
/// </summary>
/// <param name="Key">The host's name for the event, such as the id of what it shows; case-sensitive, 1 to 200 characters. The same key is the same event. It is not sent to the provider.</param>
/// <param name="Title">1 to 1024 characters on one line.</param>
/// <param name="Start">The start. A moment is written in whole seconds.</param>
/// <param name="End">The end, not included. Of the same kind as Start, at most 366 days after it, and for a whole day at least the day after.</param>
public sealed record PublishedEvent(
    string Key,
    string Title,
    CalendarTime Start,
    CalendarTime End
)
{
    /// <summary>
    /// Plain text, at most 8192 characters. Google counts an ampersand as five
    /// and an angle bracket as four, and what goes beyond is cut there.
    /// </summary>
    public string? Description { get; init; }

    /// <summary>At most 1024 characters on one line.</summary>
    public string? Location { get; init; }

    /// <summary>
    /// Busy by default; Unknown is refused. Google knows free and busy alone:
    /// WorkingElsewhere becomes free, Tentative and OutOfOffice busy.
    /// </summary>
    public CalendarAvailability Availability { get; init; } =
        CalendarAvailability.Busy;

    /// <summary>Marks the event as private at the provider.</summary>
    public bool IsPrivate { get; init; }

    public override string ToString() => "[published event]";
}
