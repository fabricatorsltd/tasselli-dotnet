using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Services;
using ZiggyCreatures.Caching.Fusion;

namespace Tasselli.Caching.FusionCache;

public class FusionCacheService(IFusionCache cache) : ICacheService
{
    public async Task<T?> GetOrSetAsync<T>(
        string key,
        Func<CancellationToken, Task<T>> factory,
        TimeSpan duration,
        CancellationToken token = default
    ) =>
        await cache.GetOrSetAsync(
            key,
            factory,
            options => options.SetDuration(duration),
            token
        );

    public async Task<T?> GetOrDefaultAsync<T>(
        string key,
        CancellationToken token = default
    ) => await cache.GetOrDefaultAsync<T>(key, token: token);

    public async Task SetAsync<T>(
        string key,
        T value,
        TimeSpan duration,
        CancellationToken token = default
    ) =>
        await cache.SetAsync(
            key,
            value,
            options => options.SetDuration(duration),
            token: token
        );

    public async Task RemoveAsync(
        string key,
        CancellationToken token = default
    ) => await cache.RemoveAsync(key, token: token);
}

public static class FusionCacheRegistration
{
    public static IServiceCollection AddTasselliCache(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        // A second AddFusionCache call replaces the host's own configuration.
        if (
            !services.Any(d =>
                !d.IsKeyedService && d.ServiceType == typeof(IFusionCache)
            )
        )
        {
            services.AddFusionCache();
        }
        services.TryAddSingleton<ICacheService, FusionCacheService>();
        return services;
    }
}
