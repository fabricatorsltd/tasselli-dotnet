namespace Fabricators.Application.Services;

public interface ICacheService
{
    Task<T?> GetOrSetAsync<T>(string key, Func<CancellationToken, Task<T>> factory, TimeSpan duration, CancellationToken token = default);
    Task<T?> GetOrDefaultAsync<T>(string key, CancellationToken token = default);
    Task SetAsync<T>(string key, T value, TimeSpan duration, CancellationToken token = default);
    Task RemoveAsync(string key, CancellationToken token = default);
}
