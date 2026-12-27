using Microsoft.EntityFrameworkCore;

namespace Tasselli.Tenancy;

/// <summary>Settings of AddTasselliTenantDatabaseSource, checked when the host starts.</summary>
/// <typeparam name="TAccount">The context of the account database.</typeparam>
public sealed class TenantDatabaseSourceOptions<TAccount>
    where TAccount : DbContext
{
    /// <summary>
    /// The access roles that ITenantDatabaseSource.OpenAsync has a principal
    /// for, Application by default; Application cannot be removed. OpenAsync
    /// is never called with another role. Sealer and Retention also need the
    /// account factory of the role below.
    /// </summary>
    public ISet<TenantDatabaseAccess> Roles { get; } =
        new HashSet<TenantDatabaseAccess> { TenantDatabaseAccess.Application };

    /// <summary>
    /// How often the list is read again, 30 seconds by default; 1 second to 5
    /// minutes. A suspension reaches every node in this time.
    /// </summary>
    public TimeSpan RefreshInterval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// How long the tenants keep working while the list cannot be read, 5
    /// minutes by default; twice RefreshInterval to 1 hour. A suspension can
    /// take this long to reach a node.
    /// </summary>
    public TimeSpan MaximumStaleness { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Opens the account database as the audit sealer; set it together with
    /// the Sealer role.
    /// </summary>
    public Func<
        IServiceProvider,
        IDbContextFactory<TAccount>
    >? AccountSealerContextFactory { get; set; }

    /// <summary>
    /// Opens the account database as the audit retention; set it together with
    /// the Retention role.
    /// </summary>
    public Func<
        IServiceProvider,
        IDbContextFactory<TAccount>
    >? AccountRetentionContextFactory { get; set; }

    internal bool IsValid() =>
        Roles.All(Enum.IsDefined)
        && Roles.Contains(TenantDatabaseAccess.Application)
        && RefreshInterval >= TimeSpan.FromSeconds(1)
        && RefreshInterval <= TimeSpan.FromMinutes(5)
        // A list as old as the interval would expire at every refresh.
        && MaximumStaleness >= RefreshInterval * 2
        && MaximumStaleness <= TimeSpan.FromHours(1);

    // A role on one side only would stop a feature at half of the databases.
    internal bool HasWholeRoles() =>
        Roles.Contains(TenantDatabaseAccess.Sealer)
            == AccountSealerContextFactory is not null
        && Roles.Contains(TenantDatabaseAccess.Retention)
            == AccountRetentionContextFactory is not null;
}
