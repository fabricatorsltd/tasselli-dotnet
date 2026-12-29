using System.Collections.Concurrent;
using Tasselli.Application.Calendars;

namespace Tasselli.Integrations.Tests;

// The calendar grants of a host without a database, as MemoryMailboxGrants.
internal sealed class MemoryCalendarGrants : ICalendarGrantStore
{
    private readonly ConcurrentDictionary<
        (short?, string),
        CalendarGrant
    > _grants = new();

    public IReadOnlyCollection<CalendarGrant> All => [.. _grants.Values];

    public void Save(CalendarGrant grant) =>
        _grants[(grant.DatabaseIndex, grant.ConnectionId)] = grant;

    public Task<CalendarGrant?> FindAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            _grants.GetValueOrDefault((databaseIndex, connectionId))
        );

    public Task<bool> TryRenewAsync(
        CalendarGrant grant,
        string protectedPayload,
        DateTimeOffset renewedAt,
        CancellationToken cancellationToken
    ) =>
        Write(
            grant,
            grant with
            {
                Version = grant.Version + 1,
                ProtectedPayload = protectedPayload,
                RenewedAt = renewedAt,
            }
        );

    public Task<bool> TryEndAsync(
        CalendarGrant grant,
        DateTimeOffset endedAt,
        CancellationToken cancellationToken
    ) =>
        Write(
            grant,
            grant with
            {
                Version = grant.Version + 1,
                EndedAt = endedAt,
            }
        );

    // The whole record is compared, its version included.
    private Task<bool> Write(CalendarGrant before, CalendarGrant after) =>
        Task.FromResult(
            before.EndedAt is null
                && _grants.TryUpdate(
                    (before.DatabaseIndex, before.ConnectionId),
                    after,
                    before
                )
        );
}
