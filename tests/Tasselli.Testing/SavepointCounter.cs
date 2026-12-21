using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Tasselli.Integrations.Tests;

// Counts the savepoints EF creates inside a transaction a caller started.
internal sealed class SavepointCounter : DbTransactionInterceptor
{
    private int _created;

    public int Created => Volatile.Read(ref _created);

    public override ValueTask<InterceptionResult> CreatingSavepointAsync(
        DbTransaction transaction,
        TransactionEventData eventData,
        InterceptionResult result,
        CancellationToken cancellationToken = default
    )
    {
        Interlocked.Increment(ref _created);
        return base.CreatingSavepointAsync(
            transaction,
            eventData,
            result,
            cancellationToken
        );
    }

    public override InterceptionResult CreatingSavepoint(
        DbTransaction transaction,
        TransactionEventData eventData,
        InterceptionResult result
    )
    {
        Interlocked.Increment(ref _created);
        return base.CreatingSavepoint(transaction, eventData, result);
    }
}
