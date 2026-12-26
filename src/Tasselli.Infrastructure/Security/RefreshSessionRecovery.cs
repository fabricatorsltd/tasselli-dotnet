using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security.Persistence;

namespace Tasselli.Infrastructure.Security;

// Revokes every session of the older refresh store and raises the counter of
// its users, which their access tokens carry. A copy does the same.
internal sealed class RefreshSessionRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    TimeProvider clock
) : IRecoveryStep, IRecoveryTables
{
    public string Name => "tasselli.refresh-sessions";

    public RecoveryStage Stage => RecoveryStage.Access;

    public async ValueTask<bool> AppliesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return Mapped(context);
    }

    public async ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return
        [
            .. new[]
            {
                typeof(RefreshSessionRecord),
                typeof(UserSessionCounter),
            }
                .Select(type =>
                    context
                        .Model.FindEntityType(type)
                        ?.GetSchemaQualifiedTableName()
                )
                .OfType<string>(),
        ];
    }

    public async Task<DateTimeOffset?> NewestRowAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        context.Database.SetCommandTimeout(
            RecoveryWork.ScanTimeout(
                context.Database.GetCommandTimeout(),
                context.Database.GetDbConnection()
            )
        );
        return Mapped(context)
            ? await context
                .Set<RefreshSessionRecord>()
                .OrderByDescending(row => row.CreatedUtc)
                .Select(row => (DateTimeOffset?)row.CreatedUtc)
                .FirstOrDefaultAsync(cancellationToken)
            : null;
    }

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await open(cancellationToken);
        // To count or find the live rows it can read all those that are not.
        database.Database.SetCommandTimeout(
            RecoveryWork.ScanTimeout(
                database.Database.GetCommandTimeout(),
                database.Database.GetDbConnection()
            )
        );
        DateTimeOffset now = clock.GetUtcNow();
        IQueryable<RefreshSessionRecord> live = database
            .Set<RefreshSessionRecord>()
            .Where(row => row.RevokedUtc == null);
        // Pages of sessions, not of users: a user id of another spelling
        // reads as Guid.Empty and could not select its own rows again.
        long revoked = await RecoveryWork.PagesAsync(
            context,
            token => live.LongCountAsync(token),
            RecoveryWork.Onward<string>(
                (size, token) => FirstAsync(live, size, token),
                (last, size, token) =>
                    FirstAsync(
                        live.Where(row => row.Id.CompareTo(last) > 0),
                        size,
                        token
                    )
            ),
            (ids, token) => RevokeAsync(database, ids, now, token),
            cancellationToken
        );
        return RecoveryWork.Result(context, ("revoked", revoked));
    }

    private static bool Mapped(DbContext context) =>
        context.Model.FindEntityType(typeof(RefreshSessionRecord)) is not null;

    private static Task<string[]> FirstAsync(
        IQueryable<RefreshSessionRecord> rows,
        int size,
        CancellationToken cancellationToken
    ) =>
        rows.OrderBy(row => row.Id)
            .Select(row => row.Id)
            .Take(size)
            .ToArrayAsync(cancellationToken);

    // The counters first, as the store does, and only those of users with a
    // live row in the page: run again, the page raises nothing.
    private static Task RevokeAsync(
        DbContext database,
        string[] ids,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        database
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                await using IDbContextTransaction transaction =
                    await database.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                IQueryable<RefreshSessionRecord> page = database
                    .Set<RefreshSessionRecord>()
                    .Where(row =>
                        ids.Contains(row.Id) && row.RevokedUtc == null
                    );
                await database
                    .Set<UserSessionCounter>()
                    .Where(counter =>
                        page.Any(row => row.UserId == counter.UserId)
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                counter => counter.Version,
                                counter => counter.Version + 1
                            ),
                        cancellationToken
                    );
                await page.ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            row => row.RevokedUtc,
                            row => row.CreatedUtc > now ? row.CreatedUtc : now
                        ),
                    cancellationToken
                );
                await transaction.CommitAsync(cancellationToken);
            });
}
