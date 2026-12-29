using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Consents;

internal static class ConsentRegistration
{
    // The services behind the stored consents of one feature. Each is closed
    // over the records of the feature, so TryAdd keeps those of another one.
    // The feature adds its options, its start checks and its public store and
    // writer.
    public static void AddConsentGrants<TContext, TGrant, TRevocation, TWorker>(
        this IServiceCollection services,
        ConsentStorage<TGrant, TRevocation> storage
    )
        where TContext : DbContext
        where TGrant : ConsentGrantRecord, new()
        where TRevocation : ConsentRevocationRecord, new()
        where TWorker : ConsentWorker<TGrant, TRevocation>
    {
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(storage);
        services.TryAddSingleton(provider => new ConsentDatabases<
            TGrant,
            TRevocation
        >(storage, provider.GetService<ITenantDatabaseRouter>(), async token =>
            await provider
                .GetRequiredService<IDbContextFactory<TContext>>()
                .CreateDbContextAsync(token)
        ));
        services.TryAddSingleton<ConsentKey<TGrant, TRevocation>>();
        services.TryAddSingleton<ConsentPass<TGrant, TRevocation>>();
        services.TryAddSingleton<ConsentStore<TGrant, TRevocation>>();
        services.TryAddSingleton<ConsentWriter<TGrant, TRevocation>>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISubjectErasureParticipant,
                ConsentErasure<TGrant, TRevocation>
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, TWorker>()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<
                IRecoveryStep,
                ConsentKeyRecovery<TGrant, TRevocation>
            >(provider => new ConsentKeyRecovery<TGrant, TRevocation>(
                storage,
                provider.GetRequiredService<
                    ConsentDatabases<TGrant, TRevocation>
                >(),
                provider.GetRequiredService<ISecretProtector>
            ))
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<
                IRecoveryStep,
                ConsentRecovery<TGrant, TRevocation>
            >(provider => new ConsentRecovery<TGrant, TRevocation>(
                storage,
                provider.GetRequiredService<
                    ConsentDatabases<TGrant, TRevocation>
                >(),
                provider.GetRequiredService<ISecretProtector>,
                provider.GetRequiredService<TimeProvider>(),
                storage.Logger(
                    provider.GetService<ILoggerFactory>()
                        ?? NullLoggerFactory.Instance,
                    "Recovery"
                )
            ))
        );
    }
}
