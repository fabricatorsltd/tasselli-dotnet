using Microsoft.EntityFrameworkCore;

namespace Fabricators.Infrastructure.Persistence;

public static class ModuleModelExtensions
{
    /// <summary>
    /// Applies each module model in the order supplied; this package does not sort
    /// modules, so pass them already in dependency order (for example the
    /// registered <c>IModule</c> instances, which <c>AddModules</c> keeps sorted).
    /// Call it from
    /// <c>OnModelCreating</c> with the host's ordered modules, for example
    /// <c>modules.OfType&lt;IModuleModel&gt;()</c>. When the module set can vary
    /// between contexts of the same type, the context's model cache key must
    /// include it.
    /// </summary>
    public static ModelBuilder ApplyModuleModels(
        this ModelBuilder modelBuilder,
        IEnumerable<IModuleModel> modules
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        ArgumentNullException.ThrowIfNull(modules);
        foreach (IModuleModel module in modules)
        {
            ArgumentNullException.ThrowIfNull(module);
            module.Configure(modelBuilder);
        }

        return modelBuilder;
    }
}
