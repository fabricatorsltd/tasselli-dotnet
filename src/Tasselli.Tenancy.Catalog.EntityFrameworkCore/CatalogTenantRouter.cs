using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy.Catalog;

// The factories of the account database, one for each access role. They are
// resolved at the first use: an interceptor of the account context can need
// the router.
internal sealed class TenantAccountFactories<TAccount>(
    IServiceProvider services,
    TenantCatalogOptions<TAccount> options,
    Func<IServiceProvider, IDbContextFactory<TAccount>> application
)
    where TAccount : DbContext
{
    private readonly Lazy<IDbContextFactory<TAccount>> _application = new(() =>
        application(services)
    );
    private readonly Lazy<IDbContextFactory<TAccount>> _catalog = new(() =>
        (options.CatalogContextFactory ?? application)(services)
    );
    private readonly Lazy<IDbContextFactory<TAccount>?> _sealer = new(() =>
        options.AccountSealerContextFactory?.Invoke(services)
    );
    private readonly Lazy<IDbContextFactory<TAccount>?> _retention = new(() =>
        options.AccountRetentionContextFactory?.Invoke(services)
    );

    public IDbContextFactory<TAccount> Catalog => _catalog.Value;

    public IDbContextFactory<TAccount>? Of(TenantDatabaseAccess access) =>
        access switch
        {
            TenantDatabaseAccess.Application => _application.Value,
            TenantDatabaseAccess.Sealer => _sealer.Value,
            TenantDatabaseAccess.Retention => _retention.Value,
            _ => throw new ArgumentOutOfRangeException(nameof(access)),
        };
}

// The router of a host with a database for each tenant (RFC 0017, The router).
// Index 0 is the account database.
internal sealed class CatalogTenantRouter<TAccount, TTenant>(
    TenantCatalog catalog,
    TenantDatabases<TTenant> databases,
    TenantAccountFactories<TAccount> accounts,
    Func<string, string?> tenantOfScope
) : ITenantDatabaseRouter
    where TAccount : DbContext
    where TTenant : DbContext
{
    private static readonly TenantDatabase Account = new(0);

    public TenantDatabase AccountDatabase => Account;

    public TenantListState ListState =>
        catalog.Usable() is null ? TenantListState.TooOld
        : catalog.LastReadFailed ? TenantListState.Unread
        : TenantListState.Current;

    public async ValueTask<TenantDatabase?> ForScopeAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(scope);
        return
            tenantOfScope(scope) is { } tenantId && TenantIds.IsValid(tenantId)
            ? (await catalog.FindAsync(tenantId, cancellationToken))?.Database
            : null;
    }

    public async ValueTask<TenantDatabase?> ForTenantAsync(
        string tenantId,
        CancellationToken cancellationToken
    ) => (await catalog.FindAsync(tenantId, cancellationToken))?.Database;

    public async ValueTask<TenantDatabase?> ForIndexAsync(
        short index,
        CancellationToken cancellationToken
    ) =>
        index switch
        {
            0 => Account,
            < 0 => null,
            _ => (await catalog.FindAsync(index, cancellationToken))?.Database,
        };

    // Always from a new read: an erasure must not miss a database that was
    // activated on another node.
    public async IAsyncEnumerable<TenantDatabase> AllAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        TenantCatalogRead read = await catalog.ReadAsync(cancellationToken);
        foreach (TenantDatabase database in read.Databases)
        {
            yield return database;
        }
    }

    // Always answered at once: a synchronous save drops an answer that is
    // still pending.
    public ValueTask<short?> IndexOfAsync(
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        return ValueTask.FromResult(
            context is TAccount ? 0 : databases.IndexOf(context)
        );
    }

    public async ValueTask<DbContext> OpenAsync(
        TenantDatabase database,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(database);
        if (!Enum.IsDefined(access))
        {
            throw new ArgumentOutOfRangeException(nameof(access));
        }
        if (database.Index == 0)
        {
            IDbContextFactory<TAccount> factory = accounts.Of(access)
                ?? throw new InvalidOperationException(
                    $"No {access} principal is registered for the account database; set its context factory in TenantCatalogOptions."
                );
            return await factory.CreateDbContextAsync(cancellationToken);
        }
        TenantCatalogEntry entry = await RequireAsync(
            database,
            cancellationToken
        );
        if (
            TenantFrame.Current is { } frame
            && !string.Equals(
                frame.TenantId,
                entry.TenantId,
                StringComparison.Ordinal
            )
        )
        {
            throw new InvalidOperationException(
                "The database of another tenant cannot be opened from inside a tenant or from the work across tenants."
            );
        }
        return databases.Open(
            entry,
            await databases.SettleAsync(entry, access, cancellationToken)
        );
    }

    public async ValueTask<TResult> RunAsync<TResult>(
        TenantDatabase database,
        Func<TenantDatabase, CancellationToken, ValueTask<TResult>> work,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(database);
        ArgumentNullException.ThrowIfNull(work);
        if (database.Index == 0)
        {
            return TenantFrame.Current is { TenantId: not null }
                ? throw new InvalidOperationException(
                    "The work of the account database cannot run inside a tenant."
                )
                : await work(database, cancellationToken);
        }
        TenantCatalogEntry entry = await RequireAsync(
            database,
            cancellationToken
        );
        TenantFrame.RequireEnterable(entry.TenantId);
        // A suspended tenant too: erasure, sealing and retention go on.
        await databases.SettleAsync(
            entry,
            TenantDatabaseAccess.Application,
            cancellationToken
        );
        TResult? result = default;
        await TenantFrame.RunAsync(
            entry.TenantId,
            async token => result = await work(database, token),
            cancellationToken
        );
        return result!;
    }

    // From the last list, however old: what the work needs is checked when it
    // runs, and an outage does not look like a suspension.
    public bool AcceptsDispatch(TenantDatabase database)
    {
        ArgumentNullException.ThrowIfNull(database);
        return database.Index == 0
            || catalog.Last?.Of(database.Index) is { IsActive: true };
    }

    public bool HasPrincipal(TenantDatabaseAccess access) =>
        accounts.Of(access) is not null;

    public async ValueTask<TenantDatabaseSnapshot> SnapshotAsync(
        CancellationToken cancellationToken
    )
    {
        TenantCatalogSnapshot snapshot = await catalog.SnapshotAsync(
            cancellationToken
        );
        return new(snapshot.Databases, catalog.Age(snapshot.ReadAt));
    }

    public string? FaultOf(TenantDatabase database, TenantDatabaseAccess access)
    {
        ArgumentNullException.ThrowIfNull(database);
        if (database.Index == 0)
        {
            return "unreachable";
        }
        if (catalog.Last?.Of(database.Index) is not { } entry)
        {
            return "";
        }
        TenantDatabaseRole role = entry.Handle.Role(access);
        TenantDatabaseFault fault = TenantDatabaseFault.Unreachable;
        lock (role.Gate)
        {
            // A failure of an earlier instance or credential says nothing.
            if (
                role.Failed is { } failed
                && failed.InstanceId == entry.InstanceId
                && failed.Version == entry.Credential(access).Version
            )
            {
                fault = failed.Fault;
            }
        }
        return fault switch
        {
            TenantDatabaseFault.Timeout => "timeout",
            TenantDatabaseFault.Identity => "identity",
            TenantDatabaseFault.Schema => "schema",
            TenantDatabaseFault.Credential => "credential",
            _ => "unreachable",
        };
    }

    private async ValueTask<TenantCatalogEntry> RequireAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    ) =>
        await catalog.FindAsync(database.Index, cancellationToken)
        ?? throw new TenantUnknownException();
}
