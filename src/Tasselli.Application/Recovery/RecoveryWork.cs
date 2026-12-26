using System.Collections.Immutable;
using System.Data.Common;
using System.Globalization;

namespace Tasselli.Application.Recovery;

// What the steps of Tasselli share.
//
// Registration. The method that registers a store adds its steps, with
//   services.TryAddEnumerable(
//       ServiceDescriptor.Scoped<IRecoveryStep, TStep>(provider => ...));
// The factory matters: a host that validates its container at build would
// otherwise need what only the recovery uses. TStep is not generic, so a
// second call with another TContext adds nothing, as the store itself.
//
// Context. A step takes a Func<CancellationToken, ValueTask<DbContext>> that
// opens the database as its store does: the IDbContextFactory of TContext, or
// the AccountDatabase of the ITenantDatabaseRouter, as Application, where the
// store works through the router. It opens one context for each run and
// disposes it, and never takes the one of the scope.
//
// AppliesAsync looks for the records of the step in the model of such a
// context, which opens no connection. The step applies when the context maps
// one of the tables it changes, and leaves out those that it does not map:
// asking for all of them would leave rows as they came back, without a word.
//
// TablesAsync names the tables the step works on, from the same model. The row
// of the recovery records each one, because another process can map the same
// records to another table, and the name of the step alone would count for it.
internal static class RecoveryWork
{
    public const int PageSize = 500;

    // For the queries that read a whole table, such as the search of a newest
    // row that no index answers. The database has just been restored, so
    // nothing of it is in memory.
    private const int ScanSeconds = 600;

    // The names that SQL Server, PostgreSQL and SQLite give to it.
    private static readonly string[] TimeoutKeys =
    [
        "Command Timeout",
        "CommandTimeout",
        "Default Timeout",
    ];

    // At least ten minutes. A host with a longer time, or with 0 for no limit,
    // keeps it, also when only its connection string says so: that one is not
    // in the options of the context.
    public static int ScanTimeout(int? configured, DbConnection connection)
    {
        if (configured is null)
        {
            var text = new DbConnectionStringBuilder
            {
                ConnectionString = connection.ConnectionString,
            };
            foreach (string key in TimeoutKeys)
            {
                if (
                    text.TryGetValue(key, out object? value)
                    && int.TryParse(
                        value.ToString(),
                        CultureInfo.InvariantCulture,
                        out int seconds
                    )
                )
                {
                    configured = seconds;
                }
            }
        }
        return configured == 0
            ? 0
            : Math.Max(configured ?? ScanSeconds, ScanSeconds);
    }

    // Changes rows in pages of primary keys and answers how many. The three
    // delegates use one filter, of the rows that still have to change: count
    // is all a dry run calls, next reads the first keys in the order of the
    // key, and change writes the rows of those keys only. A changed row leaves
    // the filter, so a run that stopped goes on where it was. A page of more
    // than one statement brings its own transaction and execution strategy.
    public static async Task<long> PagesAsync<TKey>(
        RecoveryContext context,
        Func<CancellationToken, Task<long>> count,
        Func<int, CancellationToken, Task<TKey[]>> next,
        Func<TKey[], CancellationToken, Task> change,
        CancellationToken cancellationToken
    )
        where TKey : notnull
    {
        if (!context.Request.Apply)
        {
            return await count(cancellationToken);
        }
        long changed = 0;
        TKey[] previous = [];
        while (true)
        {
            await context.ContinueAsync(cancellationToken);
            TKey[] keys = await next(PageSize, cancellationToken);
            if (keys.Length == 0)
            {
                return changed;
            }
            // Not by the affected rows: a commit whose answer was lost runs
            // again and changes none.
            if (keys.SequenceEqual(previous))
            {
                throw new InvalidOperationException(
                    "A page of the recovery did not change its rows."
                );
            }
            await change(keys, cancellationToken);
            changed += keys.Length;
            previous = keys;
        }
    }

    // The next of a step whose changed rows stay in its table. Each page goes
    // on after the last key of the one before, and does not read again all the
    // rows that are done. After the last page it reads from the first key as
    // the other steps do, so a row that did not change is still found.
    public static Func<int, CancellationToken, Task<TKey[]>> Onward<TKey>(
        Func<int, CancellationToken, Task<TKey[]>> first,
        Func<TKey, int, CancellationToken, Task<TKey[]>> after
    )
        where TKey : notnull
    {
        TKey[] last = [];
        bool ended = false;
        return async (size, cancellationToken) =>
        {
            if (!ended && last.Length > 0)
            {
                last = await after(last[^1], size, cancellationToken);
                if (last.Length > 0)
                {
                    return last;
                }
                ended = true;
            }
            last = await first(size, cancellationToken);
            return last;
        };
    }

    public static RecoveryStepResult Result(
        RecoveryContext context,
        params (string Name, long Count)[] counts
    ) =>
        new(
            context.Request.Apply
                ? RecoveryOutcome.Done
                : RecoveryOutcome.WouldChange,
            counts.ToImmutableDictionary(
                item => item.Name,
                item => item.Count,
                StringComparer.Ordinal
            )
        );
}

// What every step of Tasselli that works on tables answers besides its name.
internal interface IRecoveryTables
{
    // The tables with their schema, less those that the context does not map.
    // It reads the model and opens no connection.
    ValueTask<string[]> TablesAsync(CancellationToken cancellationToken);
}

// A worker that sends the rows a step holds back. Its registration can name
// another context than the one of the step, so it says which table it takes
// its work from, or null when its context does not map one.
internal sealed record RecoveryWorker(
    string Name,
    string Step,
    Func<IServiceProvider, CancellationToken, ValueTask<string?>> TableAsync
);

// What ContinueAsync throws. A step lets it pass, and the runner then writes
// nothing more: the row belongs to the other run.
internal sealed class RecoveryLeaseLostException()
    : InvalidOperationException(
        "Another run has taken the lease of this recovery."
    );
