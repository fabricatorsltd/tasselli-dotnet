using Microsoft.EntityFrameworkCore;

namespace Tasselli.Tenancy.Catalog;

/// <summary>
/// The host's part of creating and migrating the tenant databases, with an
/// administrator credential that Tasselli never sees or stores. A process can
/// stop after a method finished and before its step was recorded, so every
/// method must be safe to run again for the same tenant. An exception stops the
/// tenant: only its type is reported, never its message. A method that goes on
/// after its token is cancelled is left behind and keeps the tenant until its
/// lease ends, at most two minutes later. If it still runs then, it can
/// overwrite what the next run did, such as the password of a login: let every
/// method end with its token.
/// </summary>
/// <typeparam name="TTenant">The context of a tenant database.</typeparam>
public interface ITenantDatabaseHost<TTenant>
    where TTenant : DbContext
{
    /// <summary>
    /// Creates the empty database of a tenant, its logins and their grants, and
    /// returns their connection strings. A second call finds the database and
    /// the logins there: it sets new passwords and returns those. It creates no
    /// table: MigrateAsync does. Every login needs SELECT and nothing else on
    /// tenancy_identity.
    /// </summary>
    /// <param name="target">The tenant whose database is created.</param>
    /// <param name="cancellationToken">Cancelled when the caller stops, or when the run no longer holds the tenant.</param>
    /// <returns>The connection string of each access role.</returns>
    Task<TenantConnections> CreateAsync(
        TenantTarget target,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Applies the migrations that the database of a tenant does not have yet,
    /// as its owner. Tasselli has checked the database that OpenAsOwnerAsync
    /// opens, so both must reach the same one.
    /// </summary>
    /// <param name="target">The tenant whose database is migrated.</param>
    /// <param name="cancellationToken">Cancelled when the caller stops, or when the run no longer holds the tenant.</param>
    /// <returns>The schema version the database has reached, which RequiredSchemaVersion is compared with.</returns>
    Task<int> MigrateAsync(
        TenantTarget target,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Opens the database of a tenant as its owner, who sees every table: the
    /// role that owns them on PostgreSQL, dbo or a member of db_owner on SQL
    /// Server. SQL Server hides a table from a login without a right on it, so
    /// for a weaker login the database of another tenant looks empty and is
    /// migrated. Tasselli reads and writes the identity row with the context and
    /// disposes it.
    /// </summary>
    /// <param name="target">The tenant whose database is opened.</param>
    /// <param name="cancellationToken">Cancelled when the caller stops, or when the run no longer holds the tenant.</param>
    /// <returns>A new context, which the caller disposes.</returns>
    Task<TTenant> OpenAsOwnerAsync(
        TenantTarget target,
        CancellationToken cancellationToken
    );
}

/// <summary>The tenant a method of ITenantDatabaseHost works on. Its text names the index only.</summary>
/// <param name="TenantId">The tenant id.</param>
/// <param name="Index">The index of its database, which never changes and is never used again.</param>
public sealed record TenantTarget(string TenantId, short Index)
{
    /// <inheritdoc />
    public override string ToString() =>
        FormattableString.Invariant($"[tenant target {Index}]");
}

/// <summary>The connection strings of a tenant database, one for each access role. Its text holds none of them.</summary>
/// <param name="Application">The connection of the application.</param>
/// <param name="Sealer">The connection of the audit sealer; null when no process seals.</param>
/// <param name="Retention">The connection of the audit retention; null when no process runs it.</param>
public sealed record TenantConnections(
    string Application,
    string? Sealer,
    string? Retention
)
{
    /// <inheritdoc />
    public override string ToString() => "[tenant connections]";

    internal string? Of(TenantDatabaseAccess access) =>
        access switch
        {
            TenantDatabaseAccess.Application => Application,
            TenantDatabaseAccess.Sealer => Sealer,
            TenantDatabaseAccess.Retention => Retention,
            _ => throw new ArgumentOutOfRangeException(nameof(access)),
        };
}
