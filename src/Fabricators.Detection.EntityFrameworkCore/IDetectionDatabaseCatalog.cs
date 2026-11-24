using Microsoft.EntityFrameworkCore;

namespace Fabricators.Detection.EntityFrameworkCore;

/// <summary>
/// Database-per-tenant identity: the tenant databases the decoy sweep
/// visits. Not needed when one identity database serves every tenant.
/// </summary>
public interface IDetectionDatabaseCatalog
{
    /// <summary>Every tenant whose identity database holds authentication_audit.</summary>
    IAsyncEnumerable<string> TenantKeysAsync(
        CancellationToken cancellationToken
    );

    /// <summary>A new identity context for the tenant; the caller disposes it.</summary>
    ValueTask<DbContext> CreateIdentityContextAsync(
        string tenantKey,
        CancellationToken cancellationToken
    );
}
