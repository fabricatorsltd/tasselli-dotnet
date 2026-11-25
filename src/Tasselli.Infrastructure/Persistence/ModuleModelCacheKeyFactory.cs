using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace Fabricators.Infrastructure.Persistence;

/// <summary>Partitions EF models by context type, ordered composition and design time.</summary>
public sealed class ModuleModelCacheKeyFactory : IModelCacheKeyFactory
{
    public object Create(DbContext context, bool designTime)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context is IModuleModelContext modular
            ? (context.GetType(), modular.ModuleModels.Fingerprint, designTime)
            : (object)(context.GetType(), designTime);
    }
}
