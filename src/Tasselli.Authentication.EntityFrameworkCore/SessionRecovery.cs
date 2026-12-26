using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Recovery;

namespace Tasselli.Authentication.EntityFrameworkCore;

// Revokes every session that came back. Only the rows: each use of a session
// reads its own, so the version of the account stays and no account has to be
// decrypted.
internal sealed class SessionRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    TimeProvider time
)
    : StoreRecovery<InteractiveSessionRecord>(
        "tasselli.sessions",
        RecoveryStage.Access,
        open
    )
{
    public override async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await OpenAsync(cancellationToken);
        // To count or find the live rows it can read all those that are not.
        database.Database.SetCommandTimeout(
            RecoveryWork.ScanTimeout(
                database.Database.GetCommandTimeout(),
                database.Database.GetDbConnection()
            )
        );
        IQueryable<InteractiveSessionRecord> live = database
            .Set<InteractiveSessionRecord>()
            .Where(row => row.RevokedUtcTicks == null);
        long now = time.GetUtcNow().UtcTicks;
        long revoked = await RecoveryWork.PagesAsync(
            context,
            token => live.LongCountAsync(token),
            RecoveryWork.Onward<Guid>(
                (size, token) => FirstAsync(live, size, token),
                (last, size, token) =>
                    FirstAsync(
                        live.Where(row => row.Id.CompareTo(last) > 0),
                        size,
                        token
                    )
            ),
            (ids, token) =>
                live.Where(row => ids.Contains(row.Id))
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(row => row.RevokedUtcTicks, now),
                        token
                    ),
            cancellationToken
        );
        return RecoveryWork.Result(context, ("revoked", revoked));
    }

    public override Task<DateTimeOffset?> NewestRowAsync(
        CancellationToken cancellationToken
    ) =>
        NewestAsync<InteractiveSessionRecord>(
            row => row.CreatedUtcTicks,
            cancellationToken
        );

    private static Task<Guid[]> FirstAsync(
        IQueryable<InteractiveSessionRecord> rows,
        int size,
        CancellationToken cancellationToken
    ) =>
        rows.OrderBy(row => row.Id)
            .Select(row => row.Id)
            .Take(size)
            .ToArrayAsync(cancellationToken);
}
