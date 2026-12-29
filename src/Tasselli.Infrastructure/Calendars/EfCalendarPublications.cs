using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Consents;

namespace Tasselli.Infrastructure.Calendars;

// Beside the consents, whose row says which account the connection has now.
internal sealed class EfCalendarPublicationStore(
    ConsentDatabases<CalendarGrantRecord, CalendarRevocationRecord> databases,
    ISecretProtector protector,
    TimeProvider clock
) : ICalendarPublicationStore
{
    public async Task<CalendarPublication?> FindAsync(
        string connectionId,
        short? databaseIndex,
        string accountId,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connectionId);
        ArgumentException.ThrowIfNullOrEmpty(accountId);
        ConsentDatabase database = await databases.FindAsync(
            databaseIndex,
            cancellationToken
        );
        string key = ConsentKeys.OfConnection(connectionId);
        await using DbContext context = await database.Open(cancellationToken);
        CalendarPublicationRecord? row = await RowAsync(
            context,
            key,
            cancellationToken
        );
        CalendarGrantRecord? grant = await GrantAsync(
            context,
            key,
            cancellationToken
        );
        if (
            grant is not { EndedUtcTicks: null }
            || !IsOf(grant, databaseIndex, accountId)
        )
        {
            throw new CalendarException(CalendarFailure.AuthenticationRequired);
        }
        return row is not null && row.AccountHash == grant.AccountHash
            ? new(connectionId, databaseIndex, row.Version, row.CalendarId)
            : null;
    }

    public async Task<CalendarPublication?> TryReserveAsync(
        string connectionId,
        short? databaseIndex,
        string accountId,
        Guid? replaces,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(connectionId);
        ArgumentException.ThrowIfNullOrEmpty(accountId);
        ConsentDatabase database = await databases.FindAsync(
            databaseIndex,
            cancellationToken
        );
        string key = ConsentKeys.OfConnection(connectionId);
        var version = Guid.NewGuid();
        return await database.TransactAsync(
            (context, _) =>
                ReserveAsync(
                    context,
                    key,
                    databaseIndex,
                    accountId,
                    replaces,
                    version,
                    cancellationToken
                ),
            cancellationToken
        )
            ? new(connectionId, databaseIndex, version, null)
            : null;
    }

    public async Task<bool> TryCompleteAsync(
        CalendarPublication reservation,
        string calendarId,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(reservation);
        if (!CalendarPublication.IsCalendarId(calendarId))
        {
            throw new ArgumentException(
                "Invalid calendar id.",
                nameof(calendarId)
            );
        }
        ConsentDatabase database = await databases.FindAsync(
            reservation.DatabaseIndex,
            cancellationToken
        );
        string key = ConsentKeys.OfConnection(reservation.ConnectionId);
        Guid before = reservation.Version;
        var after = Guid.NewGuid();
        long now = clock.GetUtcNow().UtcTicks;
        return await database.TransactAsync(
            async (context, again) =>
            {
                // Another person can have connected the account since the
                // reservation, without seeing its row.
                CalendarGrantRecord? grant = await LockAsync(
                    context,
                    key,
                    cancellationToken
                )
                    ? await GrantAsync(context, key, cancellationToken)
                    : null;
                string account = grant?.AccountHash ?? string.Empty;
                string subject = grant?.SubjectKey ?? string.Empty;
                DbSet<CalendarPublicationRecord> rows =
                    context.Set<CalendarPublicationRecord>();
                return await rows.Where(row =>
                            row.KeyHash == key
                            && row.Version == before
                            && row.CalendarId == null
                        )
                        .ExecuteUpdateAsync(
                            update =>
                                update
                                    .SetProperty(
                                        row => row.CalendarId,
                                        calendarId
                                    )
                                    .SetProperty(
                                        row => row.CreatedUtcTicks,
                                        now
                                    )
                                    .SetProperty(
                                        row => row.SubjectKey,
                                        row =>
                                            row.AccountHash == account
                                                ? subject
                                                : row.SubjectKey
                                    )
                                    .SetProperty(row => row.Version, after),
                            cancellationToken
                        ) == 1
                    || again
                        && await rows.AnyAsync(
                            row => row.KeyHash == key && row.Version == after,
                            cancellationToken
                        );
            },
            cancellationToken
        );
    }

    public async Task<bool> TryRemoveAsync(
        CalendarPublication publication,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(publication);
        ConsentDatabase database = await databases.FindAsync(
            publication.DatabaseIndex,
            cancellationToken
        );
        string key = ConsentKeys.OfConnection(publication.ConnectionId);
        Guid version = publication.Version;
        return await database.TransactAsync(
            async (context, again) =>
            {
                DbSet<CalendarPublicationRecord> rows =
                    context.Set<CalendarPublicationRecord>();
                return await rows.Where(row =>
                            row.KeyHash == key && row.Version == version
                        )
                        .ExecuteDeleteAsync(cancellationToken) == 1
                    || again
                        && !await rows.AnyAsync(
                            row => row.KeyHash == key,
                            cancellationToken
                        );
            },
            cancellationToken
        );
    }

    public override string ToString() => "[calendar publication store]";

    private async Task<bool> ReserveAsync(
        DbContext context,
        string key,
        short? index,
        string accountId,
        Guid? replaces,
        Guid version,
        CancellationToken cancellationToken
    )
    {
        // Callers of one connection go one after the other, and an erasure,
        // which ends the consent first, never misses a row written here.
        if (
            !await LockAsync(context, key, cancellationToken)
            || await GrantAsync(context, key, cancellationToken)
                is not {
                    AccountHash: { } account,
                    SubjectKey: { } subject
                } grant
            || !IsOf(grant, index, accountId)
        )
        {
            return false;
        }
        CalendarPublicationRecord? row = await RowAsync(
            context,
            key,
            cancellationToken
        );
        // An earlier try of this call that was committed without an answer.
        if (row?.Version == version)
        {
            return true;
        }
        DateTimeOffset now = clock.GetUtcNow();
        if (row is null)
        {
            context.Add(
                new CalendarPublicationRecord
                {
                    KeyHash = key,
                    ConnectionId = grant.ConnectionId,
                    Version = version,
                    ProviderId = grant.ProviderId,
                    AccountHash = account,
                    SubjectKey = subject,
                    CreatedUtcTicks = now.UtcTicks,
                }
            );
            return true;
        }
        bool free =
            row.AccountHash != account
            || (
                row.CalendarId is null
                    ? row.CreatedUtcTicks
                        <= (now - CalendarPublication.ReservedFor).UtcTicks
                    : row.Version == replaces
            );
        // A completion after a disconnect locks nothing: the version decides.
        Guid before = row.Version;
        string provider = grant.ProviderId;
        return free
            && await context
                .Set<CalendarPublicationRecord>()
                .Where(value => value.KeyHash == key && value.Version == before)
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(value => value.Version, version)
                            .SetProperty(value => value.ProviderId, provider)
                            .SetProperty(value => value.AccountHash, account)
                            .SetProperty(value => value.SubjectKey, subject)
                            .SetProperty(
                                value => value.CalendarId,
                                (string?)null
                            )
                            .SetProperty(
                                value => value.CreatedUtcTicks,
                                now.UtcTicks
                            ),
                    cancellationToken
                ) == 1;
    }

    // Locks the live consent and changes nothing; false without one.
    private static async Task<bool> LockAsync(
        DbContext context,
        string key,
        CancellationToken cancellationToken
    ) =>
        await context
            .Set<CalendarGrantRecord>()
            .Where(row => row.KeyHash == key && row.EndedUtcTicks == null)
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(row => row.Version, row => row.Version),
                cancellationToken
            ) == 1;

    // The sealed account of the consent is the only one with its name. An
    // erased consent has none.
    private bool IsOf(
        CalendarGrantRecord grant,
        short? index,
        string accountId
    ) =>
        grant.ProtectedPayload is { } payload
        && CalendarGrantSeal.Consents.Open(
            protector,
            CalendarGrantSeal.Consents.Grant(grant.ConnectionId, index),
            payload
        )
            is { } secret
        && string.Equals(
            secret.Account.Subject,
            accountId,
            StringComparison.Ordinal
        );

    private static Task<CalendarGrantRecord?> GrantAsync(
        DbContext context,
        string key,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<CalendarGrantRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(row => row.KeyHash == key, cancellationToken);

    private static Task<CalendarPublicationRecord?> RowAsync(
        DbContext context,
        string key,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<CalendarPublicationRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(row => row.KeyHash == key, cancellationToken);
}
