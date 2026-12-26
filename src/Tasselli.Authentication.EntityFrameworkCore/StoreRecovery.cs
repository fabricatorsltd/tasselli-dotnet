using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Recovery;

namespace Tasselli.Authentication.EntityFrameworkCore;

// What the recovery steps of this package share: a name, a stage and the
// record a context has to map for the step to apply. The rules are in
// RecoveryWork.
internal abstract class StoreRecovery<TRecord>(
    string name,
    RecoveryStage stage,
    Func<CancellationToken, ValueTask<DbContext>> open
) : IRecoveryStep, IRecoveryTables
    where TRecord : class
{
    public string Name => name;

    public RecoveryStage Stage => stage;

    public async ValueTask<bool> AppliesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await open(cancellationToken);
        return Maps<TRecord>(database);
    }

    public async ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await open(cancellationToken);
        return
            database
                .Model.FindEntityType(typeof(TRecord))
                ?.GetSchemaQualifiedTableName()
                is { } table
            ? [table]
            : [];
    }

    public abstract Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    );

    public virtual Task<DateTimeOffset?> NewestRowAsync(
        CancellationToken cancellationToken
    ) => Task.FromResult<DateTimeOffset?>(null);

    protected ValueTask<DbContext> OpenAsync(
        CancellationToken cancellationToken
    ) => open(cancellationToken);

    protected static bool Maps<T>(DbContext database) =>
        database.Model.FindEntityType(typeof(T)) is not null;

    protected async Task<DateTimeOffset?> NewestAsync<T>(
        Expression<Func<T, long?>> ticks,
        CancellationToken cancellationToken
    )
        where T : class
    {
        await using DbContext database = await open(cancellationToken);
        database.Database.SetCommandTimeout(
            RecoveryWork.ScanTimeout(
                database.Database.GetCommandTimeout(),
                database.Database.GetDbConnection()
            )
        );
        return
            Maps<T>(database)
            && await database.Set<T>().MaxAsync(ticks, cancellationToken)
                is { } newest
            ? new DateTimeOffset(newest, TimeSpan.Zero)
            : null;
    }
}
