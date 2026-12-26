using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security.Persistence;
using Tasselli.Kernel.Security;

namespace Tasselli.Infrastructure.Security;

public static class ApiKeyServiceCollectionExtensions
{
    /// <summary>
    /// Registers the storage-backed API-key provider and its hosted lifecycle.
    /// Initial snapshot hydration is fail-closed and completes during host startup.
    /// </summary>
    public static IServiceCollection AddTasselliApiKeys<TContext>(
        this IServiceCollection services,
        Func<TContext, DbSet<ApiConsumer>> consumerSetSelector,
        Func<TContext, DbSet<ApiKeyRecord>> keySetSelector,
        Action<ApiKeyProviderOptions>? configure = null)
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(consumerSetSelector);
        ArgumentNullException.ThrowIfNull(keySetSelector);

        ApiKeyProviderOptions options = new();
        configure?.Invoke(options);
        options.Validate();

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(options);
        services.TryAddSingleton<IApiKeyHasher, Sha256ApiKeyHasher>();
        services.TryAddSingleton<IApiKeyGenerator, ApiKeyGenerator>();
        services.TryAddSingleton<ChannelApiKeyUsageSink>();
        services.TryAddSingleton<IApiKeyUsageSink>(static provider =>
            provider.GetRequiredService<ChannelApiKeyUsageSink>());
        services.TryAddSingleton<IApiConsumerStore>(provider =>
            new EfApiConsumerStore<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>(),
                consumerSetSelector,
                keySetSelector));
        services.TryAddSingleton<ApiKeySnapshotCache>();
        services.TryAddSingleton<IApiKeyResolver>(static provider =>
            provider.GetRequiredService<ApiKeySnapshotCache>());
        services.TryAddSingleton<IApiKeyCacheInvalidator>(static provider =>
            provider.GetRequiredService<ApiKeySnapshotCache>());
        services.TryAddSingleton<IApiKeyManager, ApiKeyManager>();
        services.TryAddSingleton<ApiKeyMaintenance>();
        services.AddHostedService<ApiKeyHostedService>();
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, ApiKeyRecovery>(
                provider => new ApiKeyRecovery(
                    async token =>
                        await provider
                            .GetRequiredService<IDbContextFactory<TContext>>()
                            .CreateDbContextAsync(token),
                    provider.GetRequiredService<TimeProvider>()
                )
            )
        );

        return services;
    }
}
