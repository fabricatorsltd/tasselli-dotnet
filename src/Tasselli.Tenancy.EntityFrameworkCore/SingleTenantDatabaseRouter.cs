using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Tasselli.Tenancy;

// The built-in router for a host with one database: index 0, also the account
// database. Each access role maps to its own factory; Sealer falls back to the
// application factory with a warning, Retention never falls back.
internal sealed class SingleTenantDatabaseRouter<TContext>(
    IDbContextFactory<TContext> application,
    IDbContextFactory<TContext>? sealer,
    IDbContextFactory<TContext>? retention,
    ILogger logger
) : ITenantDatabaseRouter, ISingleTenantDatabaseRouter
    where TContext : DbContext
{
    private static readonly TenantDatabase Database = new(0);
    private static readonly TenantDatabaseSnapshot Listed = new(
        [Database],
        TimeSpan.Zero
    );
    private int _sealerWarned;

    public TenantDatabase AccountDatabase => Database;

    public TenantListState ListState => TenantListState.Fixed;

    public bool HasPrincipal(TenantDatabaseAccess access) =>
        access switch
        {
            TenantDatabaseAccess.Application => true,
            TenantDatabaseAccess.Sealer => sealer is not null,
            TenantDatabaseAccess.Retention => retention is not null,
            _ => false,
        };

    public ValueTask<TenantDatabase?> ForScopeAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(scope);
        return ValueTask.FromResult<TenantDatabase?>(Database);
    }

    public ValueTask<TenantDatabase?> ForIndexAsync(
        short index,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(index == 0 ? Database : null);

    public async IAsyncEnumerable<TenantDatabase> AllAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        await Task.CompletedTask;
        yield return Database;
    }

    public ValueTask<short?> IndexOfAsync(
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        return ValueTask.FromResult<short?>(0);
    }

    public async ValueTask<DbContext> OpenAsync(
        TenantDatabase database,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(database);
        if (database.Index != 0)
        {
            throw new ArgumentException(
                "The single tenant database has only index 0.",
                nameof(database)
            );
        }
        IDbContextFactory<TContext> factory = access switch
        {
            TenantDatabaseAccess.Application => application,
            TenantDatabaseAccess.Sealer => sealer ?? SharedSealer(),
            TenantDatabaseAccess.Retention => retention
                ?? throw new InvalidOperationException(
                    "No retention database principal is registered; retention never uses the application principal."
                ),
            _ => throw new ArgumentOutOfRangeException(nameof(access)),
        };
        return await factory.CreateDbContextAsync(cancellationToken);
    }

    public ValueTask<TResult> RunAsync<TResult>(
        TenantDatabase database,
        Func<TenantDatabase, CancellationToken, ValueTask<TResult>> work,
        CancellationToken cancellationToken
    ) => work(database, cancellationToken);

    public bool AcceptsDispatch(TenantDatabase database) => true;

    public ValueTask<TenantDatabaseSnapshot> SnapshotAsync(
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(Listed);

    public string? FaultOf(
        TenantDatabase database,
        TenantDatabaseAccess access
    ) => null;

    private IDbContextFactory<TContext> SharedSealer()
    {
        if (Interlocked.Exchange(ref _sealerWarned, 1) == 0)
        {
            logger.LogWarning(
                "The audit sealer shares the application context factory; seal tables are not protected from the application principal."
            );
        }
        return application;
    }
}

// Marks the built-in router of one database.
internal interface ISingleTenantDatabaseRouter;
