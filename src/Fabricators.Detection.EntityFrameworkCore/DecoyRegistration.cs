using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Detection.EntityFrameworkCore;

/// <summary>Registers decoys.</summary>
public static class DecoyRegistration
{
    /// <summary>
    /// Registers IDecoyCatalog, IDecoyProvisioner, the decoy attempt
    /// observer, the decoy sweep over TIdentityContext (the context that maps
    /// authentication_audit) and the provisioning job. Requires the decoy
    /// key, escrow recipients, an IDecoyAccountWriter, an IDecoyPersonaSource,
    /// AddFoundationSecurityAlerts and AddFoundationDecoyRegistryTable.
    /// </summary>
    public static IServiceCollection AddFoundationDecoys<TIdentityContext>(
        this IServiceCollection services,
        Action<DecoyOptions> configure
    )
        where TIdentityContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        throw new NotImplementedException();
    }
}
