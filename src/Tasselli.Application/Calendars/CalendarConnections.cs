using System.Collections.Immutable;

namespace Tasselli.Application.Calendars;

public enum CalendarProvider
{
    MicrosoftGraph,
    Google,
}

[Flags]
public enum CalendarCapability
{
    None = 0,

    /// <summary>Reads the events of the calendars in CalendarConnection.ReadableCalendars.</summary>
    Read = 1,

    /// <summary>
    /// Shows the names of every calendar of the account. Give it to the screen
    /// that configures the connection, not to the job that reads events.
    /// </summary>
    ListCalendars = 2,

    /// <summary>
    /// Writes to the one calendar that Tasselli created for the connection, and
    /// to no other; see ICalendarPublisher.
    /// </summary>
    Publish = 4,
}

/// <summary>
/// The connected account of a person, as the host's authority resolved it:
/// a snapshot of the server, not proof supplied by an API caller.
/// </summary>
/// <param name="Id">The id of the host's connection, unique in its database; at most 200 characters.</param>
/// <param name="Revision">Goes up at every change of the connection, a new consent included.</param>
/// <param name="Provider">Where the calendars are.</param>
/// <param name="Capabilities">What the host may do with the connection now.</param>
public sealed record CalendarConnection(
    string Id,
    long Revision,
    CalendarProvider Provider,
    CalendarCapability Capabilities
)
{
    /// <summary>
    /// The database the authority read the connection in; null on a host
    /// without tenant databases. A tenant authority must set it.
    /// </summary>
    public short? DatabaseIndex { get; init; }

    /// <summary>
    /// The account whose calendars these are, the Subject of
    /// CalendarConsent.Account as the completion saved it. AddTasselliCalendarTokens
    /// refuses with InvalidConfiguration a connection without it, or one whose
    /// consent is of another account.
    /// </summary>
    public string? AccountId { get; init; }

    /// <summary>
    /// The calendars CalendarCapability.Read may read, by exact id. A consent
    /// opens every calendar of the account, so this is the only limit. Empty
    /// or unset means none, EveryCalendar all.
    /// </summary>
    public ImmutableArray<string> ReadableCalendars { get; init; } = [];

    /// <summary>The entry of ReadableCalendars that allows every calendar. It equals no calendar id, since those have no control characters.</summary>
    public const string EveryCalendar = "\u0001every-calendar";

    public override string ToString() => "[calendar connection]";
}

/// <summary>Resolves a connection from what the host knows, and denies when it does not know. The host implements it.</summary>
public interface ICalendarConnectionAuthority
{
    /// <summary>
    /// The connection with this id in the named database, with
    /// CalendarConnection.DatabaseIndex set to it; null when that database
    /// holds none, when it is disabled, or when the caller may not use the
    /// capability. A connection id is unique only within its database, so
    /// never search another one. databaseIndex is null on a host without
    /// tenant databases.
    /// </summary>
    Task<CalendarConnection?> ResolveAsync(
        string connectionId,
        short? databaseIndex,
        CalendarCapability capability,
        CancellationToken cancellationToken
    );
}

public enum CalendarFailure
{
    /// <summary>The provider, the network or the host's store did not answer: try again later.</summary>
    Unavailable,

    /// <summary>Something the operator has to correct, such as the client secret or a provider whose package is not registered.</summary>
    InvalidConfiguration,

    /// <summary>The consent is missing or ended, or does not cover the capability: the person has to connect again.</summary>
    AuthenticationRequired,

    /// <summary>The authority of the host or the provider refused.</summary>
    AccessDenied,

    /// <summary>The provider asks to wait; see RetryAfter.</summary>
    Throttled,

    /// <summary>The account has no such calendar, or no longer.</summary>
    CalendarNotFound,

    /// <summary>The provider refused the request or gave an answer that cannot be read.</summary>
    Rejected,

    /// <summary>The account already has a calendar with this name: choose another one.</summary>
    NameTaken,

    /// <summary>Somebody else is changing the same thing now: try again.</summary>
    Conflict,
}

/// <summary>What a call on a connected calendar throws. The message names the failure alone, never an account, a calendar or an event.</summary>
public sealed class CalendarException(
    CalendarFailure failure,
    TimeSpan? retryAfter = null,
    int? statusCode = null
) : Exception("Calendar access failed: " + failure)
{
    public CalendarFailure Failure { get; } = failure;

    public TimeSpan? RetryAfter { get; } = retryAfter;

    /// <summary>The HTTP status of the provider, when there was an answer.</summary>
    public int? StatusCode { get; } = statusCode;
}
