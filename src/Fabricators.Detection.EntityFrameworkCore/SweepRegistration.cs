using Fabricators.Detection.Registry;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;

namespace Fabricators.Detection.EntityFrameworkCore;

// The decoy sweep's services, added by AddFoundationDecoys. The sweep reads
// the identity database (or, when AddFoundationDetectionDatabases was
// called, every database of the catalog) through an IDbContextFactory of
// the identity context, and the decoy catalog singleton's current snapshot.
internal static class SweepRegistration
{
    public static void Add(
        IServiceCollection services,
        DetectionRegistrationState state
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(state);
        Type detection = state.DetectionContext
            ?? throw new InvalidOperationException(
                "The detection context must be recorded before the sweep is added."
            );
        Type identity = state.IdentityContext
            ?? throw new InvalidOperationException(
                "The identity context must be recorded before the sweep is added."
            );
        Type sweep = typeof(DecoySweep<>).MakeGenericType(detection);
        if (services.Any(descriptor => descriptor.ServiceType == sweep))
        {
            return;
        }
        Type shared = typeof(SharedIdentityDatabases<>).MakeGenericType(
            identity
        );
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IIdentityDatabases>(provider =>
            provider.GetService<IDetectionDatabaseCatalog>() is { } catalog
                ? new CatalogIdentityDatabases(catalog)
                : (IIdentityDatabases)
                    ActivatorUtilities.CreateInstance(provider, shared)
        );
        services.AddSingleton(sweep, provider =>
            ActivatorUtilities.CreateInstance(
                provider,
                sweep,
                (Func<DecoySnapshot>)(
                    () => provider.GetRequiredService<DecoyCatalog>().Snapshot
                )
            )
        );
        services.AddSingleton<IHostedService>(provider =>
            (IHostedService)provider.GetRequiredService(sweep)
        );
    }
}
