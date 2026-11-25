using Microsoft.EntityFrameworkCore;

namespace Fabricators.Infrastructure.Persistence;

/// <summary>A module-facing view of a host-owned shared context factory.</summary>
public interface IModuleDbContextFactory
{
    /// <summary>Creates a new context; the caller owns its disposal and unit of work.</summary>
    Task<DbContext> CreateDbContextAsync(
        CancellationToken cancellationToken = default
    );
}

public sealed class ModuleDbContextFactory<TContext>(
    IDbContextFactory<TContext> factory
) : IModuleDbContextFactory
    where TContext : DbContext
{
    public async Task<DbContext> CreateDbContextAsync(
        CancellationToken cancellationToken = default
    ) => await factory.CreateDbContextAsync(cancellationToken);
}
