using Fabricators.Application.Services;
using ZiggyCreatures.Caching.Fusion;

namespace Fabricators.Infrastructure.Caching;

public class FusionCacheService(IFusionCache cache) : ICacheService
{
    public async Task<T?> GetOrSetAsync<T>(string key, Func<CancellationToken, Task<T>> factory, TimeSpan duration, CancellationToken token = default)
    {
        return await cache.GetOrSetAsync(key, factory, options => options.SetDuration(duration), token);
    }

    public async Task<T?> GetOrDefaultAsync<T>(string key, CancellationToken token = default)
    {
        return await cache.GetOrDefaultAsync<T>(key, token: token);
    }

    public async Task SetAsync<T>(string key, T value, TimeSpan duration, CancellationToken token = default)
    {
        await cache.SetAsync(key, value, options => options.SetDuration(duration), token: token);
    }

    public async Task RemoveAsync(string key, CancellationToken token = default)
    {
        await cache.RemoveAsync(key, token: token);
    }
}
