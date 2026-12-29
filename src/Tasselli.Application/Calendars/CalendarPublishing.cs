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
    /// provider, so that a host that also reads can leave it out. Call it again
    /// after CalendarNotFound, which means that the person deleted the
    /// calendar. NameTaken asks for another name.
    /// </summary>
    Task<string> CreateCalendarAsync(
        string connectionId,
        short? databaseIndex,
        string name,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Deletes the calendar of the connection with all its events. A disconnect
    /// leaves the calendar to the person, so call this before one.
    /// </summary>
    Task DeleteCalendarAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Creates the event with this key or makes it as given, also when the
    /// person changed it. A repeated call makes no second event.
    /// CalendarNotFound when there is no calendar, or no longer.
    /// </summary>
    Task PutAsync(
        string connectionId,
        short? databaseIndex,
        PublishedEvent item,
        CancellationToken cancellationToken = default
    );

    /// <summary>Deletes the event with this key; one that is already gone is a success.</summary>
    Task RemoveAsync(
        string connectionId,
        short? databaseIndex,
        string key,
        CancellationToken cancellationToken = default
    );
}

/// <summary>An event for ICalendarPublisher. It invites nobody, and reminds nobody.</summary>
/// <param name="Key">The host's name for the event, such as the id of what it shows; case-sensitive. The same key is the same event.</param>
/// <param name="Title">The title.</param>
/// <param name="Start">The start.</param>
/// <param name="End">The end, not included. Of the same kind as Start.</param>
public sealed record PublishedEvent(
    string Key,
    string Title,
    CalendarTime Start,
    CalendarTime End
)
{
    public string? Description { get; init; }

    public string? Location { get; init; }

    /// <summary>Busy by default.</summary>
    public CalendarAvailability Availability { get; init; } =
        CalendarAvailability.Busy;

    /// <summary>Marks the event as private at the provider.</summary>
    public bool IsPrivate { get; init; }

    public override string ToString() => "[published event]";
}
