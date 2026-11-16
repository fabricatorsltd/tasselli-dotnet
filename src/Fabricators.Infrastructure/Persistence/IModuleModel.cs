using Microsoft.EntityFrameworkCore;

namespace Fabricators.Infrastructure.Persistence;

/// <summary>
/// A module's contribution to a shared <see cref="DbContext"/> model. The
/// module states its own configurations here, typically
/// <c>modelBuilder.ApplyConfigurationsFromAssembly(typeof(MyModule).Assembly)</c>,
/// so the context never scans an assembly it was not handed.
/// </summary>
public interface IModuleModel
{
    void Configure(ModelBuilder modelBuilder);
}
