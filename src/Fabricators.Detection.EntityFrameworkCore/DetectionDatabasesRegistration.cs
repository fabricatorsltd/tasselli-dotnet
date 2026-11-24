using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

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
        services.RemoveAll<IDetectionDatabaseCatalog>();
        services.AddSingleton(catalog);
        return services;
    }
}
