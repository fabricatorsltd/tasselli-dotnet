using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Tasselli.Integrations.Tests;

// Plays a SQL Server deadlock victim on SQLite or PostgreSQL: every INSERT
// into the table fails with a provider error, and the transaction is gone,
// so a rollback to a savepoint throws as SQL Server's does.
internal sealed class DeadlockVictim(string table)
{
    private int _inserts;

    public int Inserts => _inserts;

    public IInterceptor[] Interceptors => [new Commands(this), new Rollbacks()];

    private void Fail(DbCommand command)
    {
        if (
            command.CommandText.Contains(
                "INSERT INTO \"" + table + "\"",
                StringComparison.OrdinalIgnoreCase
            )
        )
        {
            Interlocked.Increment(ref _inserts);
            throw new Error();
        }
    }

    internal sealed class Error() : DbException("deadlock victim");

    private sealed class Commands(DeadlockVictim victim) : DbCommandInterceptor
    {
        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            victim.Fail(command);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            victim.Fail(command);
            return ValueTask.FromResult(result);
        }
    }

    private sealed class Rollbacks : DbTransactionInterceptor
    {
        public override ValueTask<InterceptionResult> RollingBackToSavepointAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) =>
            throw new InvalidOperationException(
                "The ROLLBACK TRANSACTION request has no corresponding BEGIN TRANSACTION."
            );
    }
}
