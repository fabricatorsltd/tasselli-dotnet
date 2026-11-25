using Tasselli.Application.Services;
using ZiggyCreatures.Caching.Fusion;

namespace Tasselli.Infrastructure.Caching;

// Preserve the 0.5 type and declared methods while sharing implementation.
public class FusionCacheService(IFusionCache cache) : ICacheService
{
    private readonly Tasselli.Caching.FusionCache.FusionCacheService _inner =
        new(cache);

    public Task<T?> GetOrSetAsync<T>(
        string key,
        Func<CancellationToken, Task<T>> factory,
        TimeSpan duration,
        CancellationToken token = default
    ) => _inner.GetOrSetAsync(key, factory, duration, token);

    public Task<T?> GetOrDefaultAsync<T>(
        string key,
        CancellationToken token = default
    ) => _inner.GetOrDefaultAsync<T>(key, token);

    public Task SetAsync<T>(
        string key,
        T value,
        TimeSpan duration,
        CancellationToken token = default
    ) => _inner.SetAsync(key, value, duration, token);

    public Task RemoveAsync(string key, CancellationToken token = default) =>
        _inner.RemoveAsync(key, token);
}
