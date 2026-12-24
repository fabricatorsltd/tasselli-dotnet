using Microsoft.EntityFrameworkCore;

namespace Tasselli.Tenancy.Catalog;

/// <summary>Settings of AddTasselliTenantDatabases, checked when the host starts.</summary>
/// <typeparam name="TAccount">The context of the account database, which maps the catalog.</typeparam>
public sealed class TenantCatalogOptions<TAccount>
    where TAccount : DbContext
{
    /// <summary>
    /// The lowest schema version this code works with, 0 by default. Raise it
    /// with a migration the code needs: a tenant database below it is
    /// unavailable, one above it is accepted.
    /// </summary>
    public int RequiredSchemaVersion { get; set; }

    /// <summary>
    /// How often the catalog is read again, 30 seconds by default; 1 second to
    /// 5 minutes. A suspension or a new credential reaches every node in this
    /// time.
    /// </summary>
    public TimeSpan RefreshInterval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// How long the tenants keep working while the catalog cannot be read, 5
    /// minutes by default; twice RefreshInterval to 1 hour. A suspension can
    /// take this long to reach a node.
    /// </summary>
    public TimeSpan MaximumStaleness { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// How long the check of a tenant database is valid, 5 minutes by default;
    /// 10 seconds to 1 hour. Entering a tenant and CreateDbContextAsync renew
    /// one older than half of it. CreateDbContext accepts one up to the whole
    /// interval and then throws TenantUnavailableException.
    /// </summary>
    public TimeSpan IdentityInterval { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// The tenant id of a product scope, such as the one of a notification, a
    /// mail or a webhook; null when the scope belongs to no tenant. By default
    /// the scope is the tenant id.
    /// </summary>
    public Func<string, string?> TenantOfScope { get; set; } = scope => scope;

    /// <summary>
    /// Reads the catalog with a login of its own. By default the registered
    /// IDbContextFactory of TAccount reads it.
    /// </summary>
    public Func<
        IServiceProvider,
        IDbContextFactory<TAccount>
    >? CatalogContextFactory { get; set; }

    /// <summary>
    /// Opens the account database as the audit sealer. A process that seals
    /// does not start without it: the sealer never uses the application login.
    /// </summary>
    public Func<
        IServiceProvider,
        IDbContextFactory<TAccount>
    >? AccountSealerContextFactory { get; set; }

    /// <summary>
    /// Opens the account database as the audit retention. A process that runs
    /// the retention does not start without it.
    /// </summary>
    public Func<
        IServiceProvider,
        IDbContextFactory<TAccount>
    >? AccountRetentionContextFactory { get; set; }

    internal bool IsValid() =>
        RequiredSchemaVersion >= 0
        && RefreshInterval >= TimeSpan.FromSeconds(1)
        && RefreshInterval <= TimeSpan.FromMinutes(5)
        // A list as old as the interval would expire at every refresh.
        && MaximumStaleness >= RefreshInterval * 2
        && MaximumStaleness <= TimeSpan.FromHours(1)
        && IdentityInterval >= TimeSpan.FromSeconds(10)
        && IdentityInterval <= TimeSpan.FromHours(1)
        && TenantOfScope is not null;
}
