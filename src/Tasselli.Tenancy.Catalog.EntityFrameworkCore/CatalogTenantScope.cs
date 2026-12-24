using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy.Catalog;

// The scope of a host with the catalog: the tenant is known and active and its
// database checked before the work starts (RFC 0017, The tenant scope).
internal sealed class CatalogTenantScope<TTenant>(
    TenantCatalog catalog,
    TenantDatabases<TTenant> databases
) : ITenantScope
    where TTenant : DbContext
{
    public string? Current => TenantFrame.Current?.TenantId;

    public Task RunAsync(
        string tenantId,
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(tenantId);
        ArgumentNullException.ThrowIfNull(work);
        if (!TenantIds.IsValid(tenantId))
        {
            throw new ArgumentException(
                "A tenant id has 1 to 128 characters, is not blank and has no control characters.",
                nameof(tenantId)
            );
        }
        return EnterAsync(tenantId, work, cancellationToken);
    }

    private async Task EnterAsync(
        string tenantId,
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    )
    {
        TenantFrame.RequireEnterable(tenantId);
        cancellationToken.ThrowIfCancellationRequested();
        TenantCatalogEntry entry = await RequireAsync(
            tenantId,
            cancellationToken
        );
        ValueTask<TenantDatabaseCheck> settled = databases.SettleAsync(
            entry,
            TenantDatabaseAccess.Application,
            cancellationToken
        );
        if (settled.IsCompletedSuccessfully)
        {
            _ = settled.Result;
        }
        else
        {
            _ = await settled;
            // The check can have taken seconds: a suspension that arrived
            // meanwhile counts.
            _ = await RequireAsync(tenantId, cancellationToken);
        }
        await TenantFrame.RunAsync(tenantId, work, cancellationToken);
    }

    private async ValueTask<TenantCatalogEntry> RequireAsync(
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        TenantCatalogEntry entry = await catalog.FindAsync(
            tenantId,
            cancellationToken
        ) ?? throw new TenantUnknownException();
        // Entering the open tenant again gives nothing new, so work of
        // Tasselli in a suspended tenant can do it while that one is open.
        return entry.IsActive || TenantFrame.Current is not null
            ? entry
            : throw new TenantSuspendedException();
    }
}

// The ambient factory: the database of the running tenant, or
// TenantRequiredException outside one.
internal sealed class TenantDbContextFactory<TTenant>(
    TenantDatabases<TTenant> databases
) : IDbContextFactory<TTenant>
    where TTenant : DbContext
{
    public TTenant CreateDbContext() => databases.Create();

    public Task<TTenant> CreateDbContextAsync(
        CancellationToken cancellationToken = default
    ) => databases.CreateAsync(cancellationToken);
}
