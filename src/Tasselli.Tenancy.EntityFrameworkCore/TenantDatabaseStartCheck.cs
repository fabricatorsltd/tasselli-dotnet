using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Tasselli.Tenancy;

internal sealed record TenantDatabaseAccessRequirement(
    TenantDatabaseAccess Access
);

// Runs before every hosted service starts, so no dispatcher or sealer pass
// runs on an ambiguous index. A misconfigured router stops the host.
internal sealed class TenantDatabaseStartCheck(IServiceProvider services)
    : IHostedLifecycleService
{
    public async Task StartingAsync(CancellationToken cancellationToken)
    {
        ITenantDatabaseRouter router =
            services.GetService<ITenantDatabaseRouter>()
            ?? throw new InvalidOperationException(
                "No ITenantDatabaseRouter is registered; call AddTasselliSingleTenantDatabase, AddTasselliTenantDatabases or AddTasselliTenantDatabaseSource."
            );
        await CheckAsync(router, cancellationToken);
        foreach (
            TenantDatabaseAccess access in services
                .GetServices<TenantDatabaseAccessRequirement>()
                .Select(requirement => requirement.Access)
                .Distinct()
        )
        {
            if (
                access == TenantDatabaseAccess.Retention
                && !router.HasPrincipal(access)
            )
            {
                throw new InvalidOperationException(
                    "Retention is registered without a retention database principal; pass a retention context factory to AddTasselliSingleTenantDatabase, or set AccountRetentionContextFactory with AddTasselliTenantDatabases, or with AddTasselliTenantDatabaseSource together with the Retention role."
                );
            }
            // The router of one database falls back to the application.
            if (
                access == TenantDatabaseAccess.Sealer
                && router is not ISingleTenantDatabaseRouter
                && !router.HasPrincipal(access)
            )
            {
                throw new InvalidOperationException(
                    "The audit sealer is registered without a sealer database principal; set AccountSealerContextFactory with AddTasselliTenantDatabases, or with AddTasselliTenantDatabaseSource together with the Sealer role."
                );
            }
        }
    }

    public static async Task CheckAsync(
        ITenantDatabaseRouter router,
        CancellationToken cancellationToken
    )
    {
        var indexes = new HashSet<short>();
        await foreach (
            TenantDatabase? database in router.AllAsync(cancellationToken)
        )
        {
            if (database is null)
            {
                throw new InvalidOperationException(
                    "The tenant database router listed a null database."
                );
            }
            // The health check and the log report it; the others can work.
            if (database.LeftOut)
            {
                continue;
            }
            if (database.Index < 0)
            {
                throw new InvalidOperationException(
                    $"Tenant database index {database.Index} is negative."
                );
            }
            if (!indexes.Add(database.Index))
            {
                throw new InvalidOperationException(
                    $"Tenant database index {database.Index} is listed twice."
                );
            }
            TenantDatabase? found = await router.ForIndexAsync(
                database.Index,
                cancellationToken
            );
            if (found?.Index != database.Index)
            {
                throw new InvalidOperationException(
                    $"ForIndexAsync({database.Index}) does not answer the database AllAsync lists."
                );
            }
        }
        TenantDatabase? account = router.AccountDatabase;
        if (account is null || !indexes.Contains(account.Index))
        {
            throw new InvalidOperationException(
                "The account database is not one of the databases AllAsync lists."
            );
        }
    }

    public Task StartAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StartedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;
}
