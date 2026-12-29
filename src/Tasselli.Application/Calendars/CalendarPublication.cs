namespace Tasselli.Application.Calendars;

/// <summary>
/// The calendar that Tasselli created for a connection, or the reservation of
/// the one it is creating now.
/// </summary>
/// <param name="ConnectionId">The connection, unique within its database.</param>
/// <param name="DatabaseIndex">Its database; null on a host without tenant databases.</param>
/// <param name="Version">Another random value at every write, never used again.</param>
/// <param name="CalendarId">The id at the provider, case-sensitive; null while the calendar is being created.</param>
public sealed record CalendarPublication(
    string ConnectionId,
    short? DatabaseIndex,
    Guid Version,
    string? CalendarId
)
{
    /// <summary>The longest CalendarId, in characters.</summary>
    public const int MaximumCalendarIdLength = 1024;

    /// <summary>How long a reservation keeps others away.</summary>
    public static TimeSpan ReservedFor { get; } = TimeSpan.FromMinutes(2);

    public override string ToString() => "[calendar publication]";

    internal static bool IsCalendarId(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= MaximumCalendarIdLength
        && !value.Any(char.IsControl);
}

/// <summary>
/// Remembers which calendar Tasselli created for each connection, one at most.
/// AddTasselliCalendarGrants registers one over EF Core; a host with an
/// ICalendarGrantStore of its own implements this one too, and then also
/// deletes the entry when it erases the person. An entry belongs to the account
/// of the consent it was reserved with. It stays after a disconnect, so that
/// the same account finds its calendar again. It gives no access: that needs
/// the token of a consent. Every write is one transaction, and ids compare with
/// their case.
/// </summary>
public interface ICalendarPublicationStore
{
    /// <summary>
    /// The calendar of the connection, or its reservation. Null when there is
    /// none for this account. Without a live consent of the account it throws
    /// CalendarException with AuthenticationRequired: a null would say that
    /// there is nothing to remove.
    /// </summary>
    /// <param name="connectionId">The connection.</param>
    /// <param name="databaseIndex">Its database; null on a host without tenant databases.</param>
    /// <param name="accountId">The account the caller has a token for, the one of CalendarConnection.AccountId.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    Task<CalendarPublication?> FindAsync(
        string connectionId,
        short? databaseIndex,
        string accountId,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Takes the place of the calendar of the connection before it is created
    /// at the provider, so that two calls at once make one. Null when somebody
    /// else has it: a reservation younger than ReservedFor, a calendar whose
    /// version is not the one of replaces, or a consent that ended or is of
    /// another account than accountId. An entry of another account is replaced
    /// without naming it.
    /// </summary>
    /// <param name="connectionId">The connection.</param>
    /// <param name="databaseIndex">Its database; null on a host without tenant databases.</param>
    /// <param name="accountId">The account the caller has a token for, the one of CalendarConnection.AccountId.</param>
    /// <param name="replaces">The version of the calendar that the provider no longer has; null when there was none.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    Task<CalendarPublication?> TryReserveAsync(
        string connectionId,
        short? databaseIndex,
        string accountId,
        Guid? replaces,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Stores the id of the calendar that was created. False when the
    /// reservation lost its place to another one or to an erasure: delete the
    /// new calendar at the provider then. One that is only older than
    /// ReservedFor still counts. The entry goes to the person whose consent
    /// the connection holds now, so that their erasure deletes it.
    /// </summary>
    Task<bool> TryCompleteAsync(
        CalendarPublication reservation,
        string calendarId,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Deletes the entry, after the calendar was deleted at the provider or
    /// when it refused to create one. False when the stored version is no
    /// longer the given one.
    /// </summary>
    Task<bool> TryRemoveAsync(
        CalendarPublication publication,
        CancellationToken cancellationToken
    );
}
