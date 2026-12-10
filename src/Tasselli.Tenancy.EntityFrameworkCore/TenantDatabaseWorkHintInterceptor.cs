using System.Data.Common;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Tasselli.Tenancy;

/// <summary>
/// Signals "rows of type TRow were committed on database N": after a save
/// that added or changed TRow rows commits, it asks the router for the
/// context's index and calls Hint on the passes. Without an explicit
/// transaction it hints after SaveChanges; inside one, after the commit and
/// never after a rollback. A transaction committed outside EF Core (an
/// enlisted DbTransaction) sends no hint; the passes still poll. On a
/// synchronous save the hint is sent only when IndexOfAsync completes
/// synchronously, so the save never blocks on the router.
/// </summary>
/// <typeparam name="TRow">The row type whose commits mean work.</typeparam>
public sealed class TenantDatabaseWorkHintInterceptor<TRow>(
    ITenantDatabaseRouter router,
    TenantDatabasePasses passes
) : SaveChangesInterceptor, IDbTransactionInterceptor
    where TRow : class
{
    private readonly ConditionalWeakTable<DbContext, Pending> _pending = [];

    /// <inheritdoc/>
    public override InterceptionResult<int> SavingChanges(
        DbContextEventData eventData,
        InterceptionResult<int> result
    )
    {
        Track(eventData.Context);
        return result;
    }

    /// <inheritdoc/>
    public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        Track(eventData.Context);
        return ValueTask.FromResult(result);
    }

    /// <inheritdoc/>
    public override int SavedChanges(
        SaveChangesCompletedEventData eventData,
        int result
    )
    {
        if (Committed(eventData.Context, null) is { } context)
        {
            Hint(context);
        }
        return result;
    }

    /// <inheritdoc/>
    public override async ValueTask<int> SavedChangesAsync(
        SaveChangesCompletedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    )
    {
        if (Committed(eventData.Context, null) is { } context)
        {
            await HintAsync(context, cancellationToken);
        }
        return result;
    }

    /// <inheritdoc/>
    public override void SaveChangesFailed(DbContextErrorEventData eventData) =>
        Discard(eventData.Context, transactionEnded: false);

    /// <inheritdoc/>
    public override Task SaveChangesFailedAsync(
        DbContextErrorEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        Discard(eventData.Context, transactionEnded: false);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public void TransactionCommitted(
        DbTransaction transaction,
        TransactionEndEventData eventData
    )
    {
        if (
            Committed(eventData.Context, eventData.TransactionId) is { } context
        )
        {
            Hint(context);
        }
    }

    /// <inheritdoc/>
    public async Task TransactionCommittedAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        if (
            Committed(eventData.Context, eventData.TransactionId) is { } context
        )
        {
            await HintAsync(context, cancellationToken);
        }
    }

    /// <inheritdoc/>
    public void TransactionRolledBack(
        DbTransaction transaction,
        TransactionEndEventData eventData
    ) => Discard(eventData.Context, transactionEnded: true);

    /// <inheritdoc/>
    public Task TransactionRolledBackAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        Discard(eventData.Context, transactionEnded: true);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public void TransactionFailed(
        DbTransaction transaction,
        TransactionErrorEventData eventData
    ) => Discard(eventData.Context, transactionEnded: true);

    /// <inheritdoc/>
    public Task TransactionFailedAsync(
        DbTransaction transaction,
        TransactionErrorEventData eventData,
        CancellationToken cancellationToken = default
    )
    {
        Discard(eventData.Context, transactionEnded: true);
        return Task.CompletedTask;
    }

    private void Track(DbContext? context)
    {
        if (
            context is not null
            && context
                .ChangeTracker.Entries<TRow>()
                .Any(entry =>
                    entry.State is EntityState.Added or EntityState.Modified
                )
        )
        {
            Pending pending = _pending.GetOrCreateValue(context);
            pending.Rows = true;
            pending.Transaction = context
                .Database
                .CurrentTransaction
                ?.TransactionId;
        }
    }

    // The context to hint when its rows are now committed: after a save
    // outside a transaction (transaction null), or when the transaction that
    // held them commits. Rows of a transaction disposed without a commit,
    // which raises no event, match neither and are never hinted.
    private DbContext? Committed(DbContext? context, Guid? transaction)
    {
        if (
            context is null
            || !_pending.TryGetValue(context, out Pending? pending)
            || !pending.Rows
            || pending.Transaction != transaction
            || transaction is null
                && context.Database.CurrentTransaction is not null
        )
        {
            return null;
        }
        pending.Rows = false;
        return context;
    }

    private void Discard(DbContext? context, bool transactionEnded)
    {
        if (
            context is not null
            && (transactionEnded || context.Database.CurrentTransaction is null)
            && _pending.TryGetValue(context, out Pending? pending)
        )
        {
            pending.Rows = false;
        }
    }

    // A hint only shortens the wait; it never fails the committed save.
    private async Task HintAsync(
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        try
        {
            Send(await router.IndexOfAsync(context, cancellationToken));
        }
        catch (Exception error)
        {
            passes.LogHintFailure(error);
        }
    }

    // The synchronous path never blocks: an answer still pending is
    // observed for its failure but sends no hint, since the context belongs
    // to the caller again once the save returns.
    private void Hint(DbContext context)
    {
        try
        {
            ValueTask<short?> index = router.IndexOfAsync(
                context,
                CancellationToken.None
            );
            if (index.IsCompleted)
            {
                Send(index.GetAwaiter().GetResult());
            }
            else
            {
                _ = ObserveAsync(index);
            }
        }
        catch (Exception error)
        {
            passes.LogHintFailure(error);
        }
    }

    private async Task ObserveAsync(ValueTask<short?> index)
    {
        try
        {
            await index;
        }
        catch (Exception error)
        {
            passes.LogHintFailure(error);
        }
    }

    private void Send(short? index)
    {
        if (index is { } value and >= 0)
        {
            passes.Hint(value);
        }
    }

    private sealed class Pending
    {
        public bool Rows { get; set; }

        public Guid? Transaction { get; set; }
    }
}
