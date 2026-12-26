using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Recovery;

namespace Tasselli.Authentication.EntityFrameworkCore;

// Reads the newest protected rows of a store and writes nothing: a key ring
// older than the database fails on those first. It fails when none can be
// read, unless the operator accepts that the keys are lost.
internal abstract class KeyRecovery<TRecord>(
    string name,
    Func<CancellationToken, ValueTask<DbContext>> open
) : StoreRecovery<TRecord>(name, RecoveryStage.Keys, open)
    where TRecord : class
{
    protected const int Sample = 100;

    public override async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await OpenAsync(cancellationToken);
        long readable = 0;
        long unreadable = 0;
        await foreach (
            bool read in ReadAsync(database, cancellationToken)
                .WithCancellation(cancellationToken)
        )
        {
            if (read)
            {
                readable++;
            }
            else
            {
                unreadable++;
            }
        }
        RecoveryStepResult result = RecoveryWork.Result(
            context,
            ("readable", readable),
            ("unreadable", unreadable)
        );
        return
            readable == 0
            && unreadable > 0
            && !context.Request.AcceptUnreadableKeys
            ? result with
            {
                Outcome = RecoveryOutcome.Failed,
            }
            : result;
    }

    // One answer for each row of the sample: whether it can be read.
    protected abstract IAsyncEnumerable<bool> ReadAsync(
        DbContext database,
        CancellationToken cancellationToken
    );
}

internal sealed class AccountKeyRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    Func<IRecoveryAccounts> accounts
) : KeyRecovery<AuthenticationAccountRecord>("tasselli.accounts.keys", open)
{
    // An account holds no instant, so its newest sign-in event orders it. One
    // without events comes last and still counts.
    protected override async IAsyncEnumerable<bool> ReadAsync(
        DbContext database,
        [System.Runtime.CompilerServices.EnumeratorCancellation]
            CancellationToken cancellationToken
    )
    {
        IQueryable<AuthenticationAccountRecord> rows = database
            .Set<AuthenticationAccountRecord>()
            .AsNoTracking();
        IOrderedQueryable<AuthenticationAccountRecord> newest = rows.OrderBy(
            row => row.Key
        );
        if (Maps<AuthenticationAuditRecord>(database))
        {
            IQueryable<AuthenticationAuditRecord> events =
                database.Set<AuthenticationAuditRecord>();
            newest = rows.OrderByDescending(row =>
                    events
                        .Where(item => item.AccountKey == row.Key)
                        .Max(item => (long?)item.OccurredUtcTicks)
                    ?? 0
                )
                .ThenBy(row => row.Key);
        }
        // It reads every account to find the newest ones.
        database.Database.SetCommandTimeout(
            RecoveryWork.ScanTimeout(
                database.Database.GetCommandTimeout(),
                database.Database.GetDbConnection()
            )
        );
        string[] keys = await newest
            .Select(row => row.Key)
            .Take(Sample)
            .ToArrayAsync(cancellationToken);
        IRecoveryAccounts store = accounts();
        await foreach (
            AuthenticationAccountRecord row in rows.Where(row =>
                    keys.Contains(row.Key)
                )
                .AsAsyncEnumerable()
                .WithCancellation(cancellationToken)
        )
        {
            yield return store.CanRead(row);
        }
    }
}
