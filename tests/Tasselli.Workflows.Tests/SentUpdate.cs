using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Tasselli.Workflows.Tests;

// Tells when a context sends its first change of stored rows, which then waits for the lock of another transaction.
internal sealed class SentUpdate : DbCommandInterceptor
{
    private readonly TaskCompletionSource _sent = new(
        TaskCreationOptions.RunContinuationsAsynchronously
    );

    public DbContext? Context { get; set; }

    // Whichever context it is.
    public bool Any { get; set; }

    public Task Sent => _sent.Task;

    public override ValueTask<
        InterceptionResult<DbDataReader>
    > ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default
    )
    {
        See(command, eventData);
        return ValueTask.FromResult(result);
    }

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        See(command, eventData);
        return ValueTask.FromResult(result);
    }

    private void See(DbCommand command, CommandEventData eventData)
    {
        if (
            (Any || Context is not null && eventData.Context == Context)
            && (
                command.CommandText.Contains("UPDATE", StringComparison.Ordinal)
                || command.CommandText.Contains(
                    "DELETE",
                    StringComparison.Ordinal
                )
            )
        )
        {
            _sent.TrySetResult();
        }
    }
}
