using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;

namespace Tasselli.Integrations.Tests;

// Refuses a transaction it does not run, as EnableRetryOnFailure does, and
// retries the failures FailingCommit plays.
internal sealed class RetryingStrategy(
    ExecutionStrategyDependencies dependencies
) : ExecutionStrategy(dependencies, 3, TimeSpan.Zero)
{
    protected override bool ShouldRetryOn(Exception exception) =>
        exception is TransientCommitException or TransientDbException;
}

// A failure no store filter catches, so only the strategy sees it.
internal sealed class TransientCommitException : Exception;

// A provider failure, as a deadlock is: the stores' own filters see it first.
internal sealed class TransientDbException()
    : DbException("Simulated transient failure.");

// Fails the next commit once armed: before it reaches the database, or with
// afterCommit once it landed, as a lost acknowledgement.
internal sealed class FailingCommit : DbTransactionInterceptor
{
    private Func<Exception>? _next;
    private bool _afterCommit;

    public bool Armed => Volatile.Read(ref _next) is not null;

    public void Arm(Func<Exception>? failure = null, bool afterCommit = false)
    {
        Volatile.Write(ref _afterCommit, afterCommit);
        Volatile.Write(
            ref _next,
            failure ?? (() => new TransientCommitException())
        );
    }

    public override ValueTask<InterceptionResult> TransactionCommittingAsync(
        DbTransaction transaction,
        TransactionEventData eventData,
        InterceptionResult result,
        CancellationToken cancellationToken = default
    )
    {
        if (!Volatile.Read(ref _afterCommit))
        {
            Fail();
        }
        return ValueTask.FromResult(result);
    }

    public override Task TransactionCommittedAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        if (Volatile.Read(ref _afterCommit))
        {
            Fail();
        }
        return Task.CompletedTask;
    }

    private void Fail()
    {
        if (Interlocked.Exchange(ref _next, null) is { } failure)
        {
            throw failure();
        }
    }
}
