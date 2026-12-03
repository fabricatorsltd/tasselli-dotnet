using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Tenancy;

namespace Tasselli.Auditing.EntityFrameworkCore;

/// <summary>TenantDatabase overloads of export and legacy chain reach.</summary>
public static class AuditTenantDatabaseExtensions
{
    /// <summary>The source of an unprefixed legacy Records chain in that database; null when the router does not know it.</summary>
    public static ValueTask<IAuditChainSource?> ForDatabaseAsync(
        this IAuditChainSources sources,
        string chainId,
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(database);
        return sources.ForDatabaseAsync(
            chainId,
            database.Index,
            cancellationToken
        );
    }

    /// <summary>Exports an unprefixed legacy Records chain of that database.</summary>
    public static Task<AuditExportResult> ExportAsync(
        this IAuditExporter exporter,
        Stream output,
        TenantDatabase database,
        AuditExportRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(exporter);
        ArgumentNullException.ThrowIfNull(database);
        ArgumentNullException.ThrowIfNull(request);
        return exporter.ExportAsync(
            output,
            request with
            {
                Database = database.Index,
            },
            cancellationToken
        );
    }
}

// Records chains of a host with its own ITenantDatabaseRouter come from the
// database the partition prefix names, opened as the application principal.
// Without one (no router, or the built-in single database router, where
// every partition is index 0) the registered sources answer, as before.
// Access chains always live in the identity database: registered source.
internal sealed class TenantAuditChainSources(IServiceProvider services)
    : IAuditChainSources
{
    private readonly Lazy<AuditChainSources> _registered = new(() =>
        new AuditChainSources(services.GetServices<IAuditChainSource>())
    );

    public async ValueTask<IAuditChainSource?> ForChainAsync(
        string chainId,
        CancellationToken cancellationToken
    )
    {
        if (
            !AuditChains.TryParse(
                chainId,
                out AuditStream stream,
                out string partition
            )
        )
        {
            return null;
        }
        if (stream != AuditStream.Records || HostRouter() is not { } router)
        {
            return await _registered.Value.ForChainAsync(
                chainId,
                cancellationToken
            );
        }
        // An unprefixed partition names no database here: legacy reach only.
        return AuditChainSources.TryDatabaseIndex(partition, out short index)
            ? await OpenAsync(router, index, cancellationToken)
            : null;
    }

    public async ValueTask<IAuditChainSource?> ForDatabaseAsync(
        string chainId,
        short databaseIndex,
        CancellationToken cancellationToken
    )
    {
        AuditChainSources.RequireLegacy(chainId);
        if (HostRouter() is not { } router)
        {
            return await _registered.Value.ForDatabaseAsync(
                chainId,
                databaseIndex,
                cancellationToken
            );
        }
        return databaseIndex < 0
            ? null
            : await OpenAsync(router, databaseIndex, cancellationToken);
    }

    private static async ValueTask<IAuditChainSource?> OpenAsync(
        ITenantDatabaseRouter router,
        short index,
        CancellationToken cancellationToken
    ) =>
        await router.ForIndexAsync(index, cancellationToken) is { } database
            ? new EfRecordsChainSource<DbContext>(
                new RouterContextFactory(router, database)
            )
            : null;

    // Same rule as AddTasselliAuditTenantSealer: the built-in router serves a
    // single database, where unprefixed partitions are live chains.
    private ITenantDatabaseRouter? HostRouter() =>
        services.GetService<ITenantDatabaseRouter>() is { } router
        && router.GetType().Assembly != typeof(ITenantDatabaseRouter).Assembly
            ? router
            : null;

    private sealed class RouterContextFactory(
        ITenantDatabaseRouter router,
        TenantDatabase database
    ) : IDbContextFactory<DbContext>
    {
        public DbContext CreateDbContext() =>
            throw new NotSupportedException(
                "Tenant database contexts are opened asynchronously."
            );

        public async Task<DbContext> CreateDbContextAsync(
            CancellationToken cancellationToken = default
        ) =>
            await router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            );
    }
}

// Stands in for IDbContextFactory<TContext> when the host registers none
// (contexts come from a tenant database router), so resolving every
// IAuditChainSource never fails; using it names the way out.
internal sealed class MissingAuditContextFactory<TContext>
    : IDbContextFactory<TContext>
    where TContext : DbContext
{
    public TContext CreateDbContext() =>
        throw new InvalidOperationException(
            $"No IDbContextFactory<{typeof(TContext).Name}> is registered; with a database per tenant, export and verify reach Records chains through IAuditChainSources."
        );
}
