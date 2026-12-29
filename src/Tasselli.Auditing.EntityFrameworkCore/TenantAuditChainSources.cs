using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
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

// Where partitions name databases (AuditEntryWriter.IsMultiDatabase: a router
// of the host's own, or any router with the opt-in), Records chains come from
// the database the partition prefix names, opened as the application
// principal. Otherwise (no router, or the built-in one without the opt-in: one
// database, unprefixed chains live) the registered sources answer, as before.
// Access chains always live in the identity database: registered source.
internal sealed class TenantAuditChainSources(IServiceProvider services)
    : IAuditChainSources
{
    private readonly Lazy<AuditChainSources> _registered = new(() =>
        new AuditChainSources(
            services.GetServices<IAuditChainSource>(),
            services.GetService<ITenantDatabaseRouter>()?.AccountDatabase.Index
                ?? 0
        )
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
        if (stream != AuditStream.Records || Router() is not { } router)
        {
            return await _registered.Value.ForChainAsync(
                chainId,
                cancellationToken
            );
        }
        // An unprefixed partition names no database here: legacy reach only.
        return AuditPartitions.TryParse(
            partition,
            out AuditCompanyPartition company
        )
            ? await OpenAsync(router, company.Index, cancellationToken)
            : null;
    }

    public async ValueTask<IAuditChainSource?> ForDatabaseAsync(
        string chainId,
        short databaseIndex,
        CancellationToken cancellationToken
    )
    {
        AuditChainSources.RequireLegacy(chainId);
        if (Router() is not { } router)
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
            ? new EfRecordsChainSource<DbContext>(token =>
                router.OpenAsync(
                    database,
                    TenantDatabaseAccess.Application,
                    token
                )
            )
            : null;

    // The writer's rule (AuditEntryWriter.IsMultiDatabase): where it refuses
    // unprefixed writes, an unprefixed chain is legacy and the prefix routes.
    private ITenantDatabaseRouter? Router() =>
        services.GetService<ITenantDatabaseRouter>() is { } router
        && AuditEntryWriter.IsMultiDatabase(
            router,
            services.GetRequiredService<IOptions<AuditPartitionOptions>>()
        )
            ? router
            : null;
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
