using Microsoft.EntityFrameworkCore;

namespace Tasselli.Tenancy;

/// <summary>
/// Maps scopes, indexes and contexts to the databases of a host. Tasselli
/// implements it and a host cannot. A host with one database registers it with
/// AddTasselliSingleTenantDatabase, also in its tests; one with a database for
/// each tenant with AddTasselliTenantDatabases, or with
/// AddTasselliTenantDatabaseSource when it keeps its own list of tenants.
/// </summary>
public interface ITenantDatabaseRouter
{
    /// <summary>The account-level database; the only database of a single-database host.</summary>
    TenantDatabase AccountDatabase { get; }

    // Whether the list of SnapshotAsync can still be read, without reading it.
    internal TenantListState ListState { get; }

    /// <summary>The database that owns a product scope; null when unknown.</summary>
    ValueTask<TenantDatabase?> ForScopeAsync(
        string scope,
        CancellationToken cancellationToken
    );

    /// <summary>The database with this index; null when unknown.</summary>
    ValueTask<TenantDatabase?> ForIndexAsync(
        short index,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Every database, the account database included. With
    /// AddTasselliTenantDatabaseSource the databases that a row left out of the
    /// host's list names come last, and index -1 stands for rows that name
    /// none: opening them throws TenantUnavailableException. Work that must
    /// reach every database is not complete when one of them fails.
    /// </summary>
    IAsyncEnumerable<TenantDatabase> AllAsync(
        CancellationToken cancellationToken
    );

    /// <summary>
    /// The index of the database a context is connected to; null when unknown,
    /// and writers then refuse.
    /// </summary>
    ValueTask<short?> IndexOfAsync(
        DbContext context,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// A new context on the database, connected as the principal of the
    /// access role. Throws for Retention when it has no principal of its own.
    /// </summary>
    ValueTask<DbContext> OpenAsync(
        TenantDatabase database,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    );

    // The members below also keep other assemblies from implementing this.

    // The database of a tenant id, which is not a product scope: a catalog can
    // map scopes to tenants in its own way. Null when unknown.
    internal ValueTask<TenantDatabase?> ForTenantAsync(
        string tenantId,
        CancellationToken cancellationToken
    ) => ForScopeAsync(tenantId, cancellationToken);

    // Runs work in the frame of a database, which host code called from it
    // sees and which ends with it: work that goes on afterwards needs a frame
    // of its own. A router that opens no frame runs the work as it is. The
    // work gets the database, so a caller can pass a delegate it keeps.
    internal ValueTask<TResult> RunAsync<TResult>(
        TenantDatabase database,
        Func<TenantDatabase, CancellationToken, ValueTask<TResult>> work,
        CancellationToken cancellationToken
    );

    // Whether mail, notifications and webhooks may leave this database now.
    // Erasure, sealing and retention do not ask.
    internal bool AcceptsDispatch(TenantDatabase database);

    // Whether the access role has a principal of its own.
    internal bool HasPrincipal(TenantDatabaseAccess access);

    // What the last list left out, as AllAsync answers it. Reads nothing.
    internal IReadOnlyList<TenantDatabase> LeftOut => [];

    // What AllAsync answered last, without asking again and without LeftOut.
    internal ValueTask<TenantDatabaseSnapshot> SnapshotAsync(
        CancellationToken cancellationToken
    );

    // Why the last opening of a database as a role failed: a word for the
    // health check. Null when this router has no words of its own, and empty
    // when it does not list the database anymore.
    internal string? FaultOf(
        TenantDatabase database,
        TenantDatabaseAccess access
    );
}

internal enum TenantListState
{
    /// <summary>The list is not read from anywhere that can fail.</summary>
    Fixed = 0,

    /// <summary>The last read succeeded.</summary>
    Current = 1,

    /// <summary>The last read failed and the list is young enough to work with.</summary>
    Unread = 2,

    /// <summary>The list is too old to work with.</summary>
    TooOld = 3,
}

// Age is the time since the list was read; zero when it is always current.
internal sealed record TenantDatabaseSnapshot(
    IReadOnlyList<TenantDatabase> Databases,
    TimeSpan Age
);
