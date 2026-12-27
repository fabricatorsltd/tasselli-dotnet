using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Idempotency;
using Tasselli.Application.Security.Erasure;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Idempotency;

/// <summary>Registers the EF store of the Idempotency-Key header.</summary>
public static class IdempotencyRegistration
{
    /// <summary>
    /// Stores the requests of AcceptTasselliIdempotencyKey and their protected
    /// responses with EF Core, in the database of the tenant a request runs in
    /// or in the account database, and registers an hourly purge and a stage of
    /// the subject erasure named tasselli.idempotency. Registers the router of
    /// one database for TContext unless an ITenantDatabaseRouter is registered;
    /// with a router, its databases hold the table. Start fails without an
    /// IBinarySecretProtector, such as the one of AddTasselliDataProtection, or
    /// when the context of the account database does not apply
    /// ApplyTasselliIdempotency.
    /// </summary>
    /// <typeparam name="TContext">The context type.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliIdempotencyStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddTasselliSingleTenantDatabase<TContext>();
        services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Application);
        services
            .AddOptions<IdempotencyStoreGuard>()
            .Validate<ITenantDatabaseRouter>(
                (_, router) => IsMapped(router),
                "AddTasselliIdempotencyStore needs ApplyTasselliIdempotency in the context of the account database."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<EfIdempotencyStore>();
        services.TryAddSingleton<IIdempotencyStore>(provider =>
            provider.GetRequiredService<EfIdempotencyStore>()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISubjectErasureStore,
                IdempotencyErasure
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, IdempotencyPurge>()
        );
        return services;
    }

    // Reads the model only; no connection is opened.
    private static bool IsMapped(ITenantDatabaseRouter router)
    {
        ValueTask<DbContext> opening = router.OpenAsync(
            router.AccountDatabase,
            TenantDatabaseAccess.Application,
            CancellationToken.None
        );
        using DbContext context = opening.AsTask().GetAwaiter().GetResult();
        return context.Model.FindEntityType(typeof(IdempotencyRecord))
            is not null;
    }

    // Validated at start.
    private sealed class IdempotencyStoreGuard;
}
