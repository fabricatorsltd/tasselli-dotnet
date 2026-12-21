using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Services;
using ZiggyCreatures.Caching.Fusion;

namespace Tasselli.Caching.FusionCache;

public class FusionCacheService(IFusionCache cache) : ICacheService
{
    private FusionCacheEntryOptions? _last;

    public async Task<T?> GetOrSetAsync<T>(
        string key,
        Func<CancellationToken, Task<T>> factory,
        TimeSpan duration,
        CancellationToken token = default
    ) => await cache.GetOrSetAsync(key, factory, Options(key, duration), token);

    public async Task<T?> GetOrDefaultAsync<T>(
        string key,
        CancellationToken token = default
    ) => await cache.GetOrDefaultAsync<T>(key, token: token);

    public async Task SetAsync<T>(
        string key,
        T value,
        TimeSpan duration,
        CancellationToken token = default
    ) => await cache.SetAsync(key, value, Options(key, duration), token: token);

    public async Task RemoveAsync(
        string key,
        CancellationToken token = default
    ) => await cache.RemoveAsync(key, token: token);

    // The host's defaults with the caller's duration. FusionCache does not
    // change options it is given, so the last ones serve the next call too.
    private FusionCacheEntryOptions Options(string key, TimeSpan duration) =>
        cache.DefaultEntryOptionsProvider is not null
            ? cache.CreateEntryOptions(key, duration: duration)
        : _last is { } last && last.Duration == duration ? last
        : _last = cache.CreateEntryOptions(duration: duration);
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
