using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection.EntityFrameworkCore;

/// <summary>Registers the tenant databases of the decoy sweep.</summary>
public static class DetectionDatabasesRegistration
{
    /// <summary>Database-per-tenant identity only: the sweep visits every database the catalog lists.</summary>
    public static IServiceCollection AddFoundationDetectionDatabases(
        this IServiceCollection services,
        IDetectionDatabaseCatalog catalog
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(catalog);
        throw new NotImplementedException();
    }
}
