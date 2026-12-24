using Microsoft.EntityFrameworkCore;

namespace Tasselli.Tenancy;

/// <summary>
/// Maps scopes, indexes and contexts to the databases of a host. Tasselli
/// implements it and a host cannot: a host with one database registers it with
/// AddTasselliSingleTenantDatabase, also in its tests.
/// </summary>
public interface ITenantDatabaseRouter
{
    /// <summary>The account-level database; the only database of a single-database host.</summary>
    TenantDatabase AccountDatabase { get; }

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

    /// <summary>Every database, the account database included.</summary>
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

    // What AllAsync answered last, without asking again.
    internal ValueTask<TenantDatabaseSnapshot> SnapshotAsync(
        CancellationToken cancellationToken
    );
}

// Age is the time since the list was read; zero when it is always current.
internal sealed record TenantDatabaseSnapshot(
    IReadOnlyList<TenantDatabase> Databases,
    TimeSpan Age
);
