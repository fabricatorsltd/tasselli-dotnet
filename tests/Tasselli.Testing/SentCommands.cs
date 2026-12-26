using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Tasselli.Integrations.Tests;

// The queries that reached the database, each with its timeout in seconds.
internal sealed class SentCommands : DbCommandInterceptor
{
    public ConcurrentQueue<(string Text, int Timeout)> Queries { get; } = [];

    public override ValueTask<
        InterceptionResult<DbDataReader>
    > ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default
    )
    {
        Queries.Enqueue((command.CommandText, command.CommandTimeout));
        return ValueTask.FromResult(result);
    }
}
