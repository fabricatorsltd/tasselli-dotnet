using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Auditing;
using Tasselli.Tenancy;

namespace Tasselli.Auditing.EntityFrameworkCore;

public static class AuditChainReaderRegistration
{
    /// <summary>
    /// Registers IAuditChainReader, the list of the audit chains with their
    /// state. Records chains are read from the database of TContext, as the
    /// application principal unless contextFactory is given: under a row-level
    /// policy for one tenant it should connect as a principal that sees every
    /// chain, or the list is short and no error says so. With a database per
    /// tenant the registered ITenantDatabaseRouter opens the database of the
    /// query, and the host refuses to start with a contextFactory. Access
    /// chains come through the registered IAuditChainSource of that stream.
    /// </summary>
    public static IServiceCollection AddTasselliAuditChainReader<TContext>(
        this IServiceCollection services,
        Func<IServiceProvider, IDbContextFactory<TContext>>? contextFactory =
            null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        AuditTrailRegistration.AddPartitionOptions(services);
        if (contextFactory is not null)
        {
            services
                .AddOptions<AuditPartitionOptions>()
                .Validate<IServiceProvider>(
                    (_, provider) => Router(provider) is null,
                    "AddTasselliAuditChainReader takes no contextFactory with a database per tenant; the router opens each database."
                );
        }
        services.TryAddSingleton<IAuditChainReader>(
            provider => new EfAuditChainReader(
                Router(provider),
                new EfRecordsChainSource<TContext>(
                    contextFactory?.Invoke(provider)
                        ?? provider.GetService<IDbContextFactory<TContext>>()
                        ?? new MissingAuditContextFactory<TContext>()
                ),
                provider
                    .GetService<ITenantDatabaseRouter>()
                    ?.AccountDatabase.Index
                    ?? 0,
                provider
            )
        );
        return services;
    }

    // Null in a host with one database.
    private static ITenantDatabaseRouter? Router(IServiceProvider provider) =>
        provider.GetService<ITenantDatabaseRouter>() is { } router
        && router is not ISingleTenantDatabaseRouter
            ? router
            : null;
}

internal sealed class EfAuditChainReader(
    ITenantDatabaseRouter? router,
    IAuditChainListSource records,
    short recordsIndex,
    IServiceProvider services
) : IAuditChainReader
{
    public async Task<AuditChainPage?> ListAsync(
        AuditChainQuery query,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(query);
        if (!query.IsValid())
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        string? after = query.Cursor is null
            ? null
            : AuditChainCursor.Read(query);
        IAuditChainListSource? source = await SourceAsync(
            query,
            cancellationToken
        );
        return source is null
            ? null
            : await AuditChainList.ReadAsync(
                source,
                query,
                after,
                cancellationToken
            );
    }

    public async Task<AuditChainTotals?> TotalAsync(
        AuditStream stream,
        short databaseIndex,
        CancellationToken cancellationToken
    )
    {
        var query = new AuditChainQuery(stream)
        {
            DatabaseIndex = databaseIndex,
        };
        if (!query.IsValid())
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        IAuditChainListSource? source = await SourceAsync(
            query,
            cancellationToken
        );
        return source is null
            ? null
            : await AuditChainList.TotalAsync(source, cancellationToken);
    }

    private async ValueTask<IAuditChainListSource?> SourceAsync(
        AuditChainQuery query,
        CancellationToken cancellationToken
    ) =>
        query.Stream == AuditStream.Access
            ? Access()
            : await RecordsAsync(query.DatabaseIndex, cancellationToken);

    // The registered source, as export and verification use it; a source of
    // the host cannot list.
    private IAuditChainListSource? Access() =>
        services
            .GetServices<IAuditChainSource>()
            .FirstOrDefault(source => source.Stream == AuditStream.Access)
        as IAuditChainListSource;

    private async ValueTask<IAuditChainListSource?> RecordsAsync(
        short index,
        CancellationToken cancellationToken
    )
    {
        if (router is null)
        {
            return index == recordsIndex ? records : null;
        }
        return
            await router.ForIndexAsync(index, cancellationToken) is { } database
            ? new EfRecordsChainSource<DbContext>(token =>
                router.OpenAsync(
                    database,
                    TenantDatabaseAccess.Application,
                    token
                )
            )
            : null;
    }
}
