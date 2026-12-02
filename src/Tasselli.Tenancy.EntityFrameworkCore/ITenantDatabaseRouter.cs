using Microsoft.EntityFrameworkCore;

namespace Tasselli.Tenancy;

/// <summary>
/// Maps scopes, indexes and contexts to the databases of a host. A host with
/// one database uses AddTasselliSingleTenantDatabase; a host with a database
/// per tenant implements this once for notifications and audit.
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
    /// and writers then refuse. Answer from the host's own tenant resolution,
    /// for example a tag set on the contexts it opens.
    /// </summary>
    ValueTask<short?> IndexOfAsync(
        DbContext context,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// A new context on the database, connected as the principal of the
    /// access role. A host router connects Sealer and Retention as their own
    /// principals and throws for Retention when none is configured.
    /// </summary>
    ValueTask<DbContext> OpenAsync(
        TenantDatabase database,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    );
}
