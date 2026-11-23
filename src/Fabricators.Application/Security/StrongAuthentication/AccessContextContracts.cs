using Fabricators.Kernel.Common.Pagination;

namespace Fabricators.Application.Security.StrongAuthentication;

/// <summary>
/// Client data of the current request, server-observed or validated by the
/// service that received it. Descriptive only: never identity or assurance
/// proof, and Foundation never derives a location from an IP address.
/// </summary>
public interface IAccessContextAccessor
{
    /// <summary>Null outside a request that UseFoundationAccessContext started, or when no field was captured.</summary>
    SessionLoginInformation? Current { get; }

    /// <summary>
    /// Adds the client labels and location of validated login information.
    /// IP address and user agent are ignored: they are server-observed. A
    /// location without ConsentReported throws
    /// Authentication.InvalidLoginInformation. Outside a request scope it does
    /// nothing.
    /// </summary>
    void AddClientReported(SessionLoginInformation information);
}

/// <summary>
/// Newest first, cursor-paged, at most MaximumLimit per page. Page is a
/// cursor request from PaginationParser.Parse.
/// </summary>
public sealed record AccessHistoryQuery(CursorRequest Page)
{
    public const int MaximumLimit = 100;
}

/// <summary>One authentication event of a subject. Client is null when nothing was captured, after retention or after erasure.</summary>
public sealed record AccessHistoryItem(
    Guid EventId,
    string EventCode,
    DateTimeOffset OccurredAt
)
{
    public Guid? SessionId { get; init; }

    public SessionLoginInformation? Client { get; init; }

    public string? ActorKey { get; init; }

    public override string ToString() => "[access history item]";
}

/// <summary>
/// Per-subject history for a recent-activity page or a staff
/// investigation. Who may read another subject's history is the product's
/// permission decision.
/// </summary>
public interface IAccessHistory
{
    Task<CursorPage<AccessHistoryItem>> ListAsync(
        AuthenticationSubject subject,
        AccessHistoryQuery query,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Storage of access context rows (authentication_access_context), kept
/// apart from the events: the events stay when their client data expires or
/// is erased.
/// </summary>
public interface IAccessContextStore : IAccessHistory
{
    /// <summary>Deletes up to batchSize rows whose retention ended at now; returns the count. The host schedules it.</summary>
    Task<int> PruneAccessContextAsync(
        DateTimeOffset now,
        int batchSize,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Deletes every access context row of the subject before its retention
    /// ends and writes one Authentication.AccessContextErased event, in one
    /// transaction; the events stay. Returns the deleted count.
    /// </summary>
    Task<int> EraseAccessContextAsync(
        AuthenticationSubject subject,
        string? actorKey,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// An authentication_audit row that committed, with the client data of its
/// request. AccountKey is the Foundation subject key, null when the account
/// is unknown.
/// </summary>
public sealed record AccessContextEvent(
    Guid EventId,
    string EventCode,
    DateTimeOffset OccurredAt
)
{
    public string? AccountKey { get; init; }

    public Guid? SessionId { get; init; }

    public string? ActorKey { get; init; }

    public SessionLoginInformation? Client { get; init; }

    public override string ToString() => "[access context event]";
}

/// <summary>
/// After the write committed, awaited, at most once; for alerting rules the
/// product writes (new device, new country). Exceptions are counted on
/// fabricators.access_context.observer_failures and swallowed. The
/// authentication_audit row is the durable record.
/// </summary>
public interface IAccessContextObserver
{
    Task OnAccessAsync(
        AccessContextEvent accessEvent,
        CancellationToken cancellationToken
    );
}
