using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Services;
using ZiggyCreatures.Caching.Fusion;

namespace Tasselli.Caching.FusionCache;

/// <summary>The cache of the application over the FusionCache of the host.</summary>
public class FusionCacheService : ICacheService
{
    private readonly IFusionCache _cache;
    private readonly CacheSharing? _sharing;

    // The last options of each use, by the value of Use.
    private readonly FusionCacheEntryOptions?[] _last =
        new FusionCacheEntryOptions?[2];

    /// <summary>Every value goes where the cache of the host sends it.</summary>
    /// <param name="cache">The cache of the host.</param>
    public FusionCacheService(IFusionCache cache)
        : this(cache, null) { }

    /// <summary>Only the values that the rule names leave the process.</summary>
    /// <param name="cache">The cache of the host.</param>
    /// <param name="sharing">The rule; null is no rule.</param>
    public FusionCacheService(IFusionCache cache, CacheSharing? sharing)
    {
        _cache = cache;
        _sharing = sharing;
    }

    public async Task<T?> GetOrSetAsync<T>(
        string key,
        Func<CancellationToken, Task<T>> factory,
        TimeSpan duration,
        CancellationToken token = default
    ) =>
        await _cache.GetOrSetAsync(
            key,
            factory,
            Options(key, duration, IsShared<T>(key) ? Use.Shared : Use.Local),
            token
        );

    public async Task<T?> GetOrDefaultAsync<T>(
        string key,
        CancellationToken token = default
    ) =>
        IsShared<T>(key)
            ? await _cache.GetOrDefaultAsync<T>(key, token: token)
            : await _cache.GetOrDefaultAsync<T>(key, KeepHere, token: token);

    public async Task SetAsync<T>(
        string key,
        T value,
        TimeSpan duration,
        CancellationToken token = default
    )
    {
        bool shared = IsShared<T>(key);
        if (!shared)
        {
            // The notice of a set makes the others read the distributed cache,
            // where a value from before the rule can wait. The notice of a
            // remove only drops their copy, and this takes that value away too.
            await RemoveAsync(key, token);
        }
        await _cache.SetAsync(
            key,
            value,
            Options(key, duration, shared ? Use.Shared : Use.Local),
            token: token
        );
    }

    // Waits for the distributed delete: in the background, the next read here
    // could take the old value back from there and keep it.
    public async Task RemoveAsync(
        string key,
        CancellationToken token = default
    ) =>
        await _cache.RemoveAsync(
            key,
            static options =>
                options.AllowBackgroundDistributedCacheOperations = false,
            token
        );

    private static void KeepHere(FusionCacheEntryOptions options)
    {
        options.SkipDistributedCacheRead = true;
        options.SkipDistributedCacheWrite = true;
    }

    private bool IsShared<T>(string key) =>
        _sharing is null || _sharing.MayShare(key, typeof(T));

    // The host's defaults with the caller's duration. FusionCache does not
    // change options it is given, so the last ones serve the next call too.
    private FusionCacheEntryOptions Options(
        string key,
        TimeSpan duration,
        Use use
    )
    {
        bool byKey = _cache.DefaultEntryOptionsProvider is not null;
        if (!byKey && _last[(int)use] is { } last && last.Duration == duration)
        {
            return last;
        }
        FusionCacheEntryOptions options = byKey
            ? _cache.CreateEntryOptions(key, duration: duration)
            : _cache.CreateEntryOptions(duration: duration);
        if (use != Use.Shared)
        {
            KeepHere(options);
            // A load changes nothing for the other instances, and a set has
            // told them with its remove.
            options.SkipBackplaneNotifications = true;
        }
        if (!byKey)
        {
            _last[(int)use] = options;
        }
        return options;
    }

    private enum Use
    {
        Shared,
        Local,
    }
}

/// <summary>Which values may leave the memory of the process.</summary>
/// <param name="mayShare">
/// True for a key and a value type that may go to the distributed cache. The type
/// is the one of the call, compared by you.
/// </param>
public sealed class CacheSharing(Func<string, Type, bool> mayShare)
{
    internal Func<string, Type, bool> MayShare { get; } =
        mayShare ?? throw new ArgumentNullException(nameof(mayShare));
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

    /// <summary>
    /// AddTasselliCache with a rule for the distributed cache: a value that the rule
    /// does not accept stays in the memory of the process, and is never read from or
    /// written to the distributed one. A set or a remove of it still tells the other
    /// instances to drop theirs.
    /// </summary>
    /// <param name="services">The services of the host.</param>
    /// <param name="mayShare">True for a key and a value type that may leave the process.</param>
    /// <returns>The same services.</returns>
    /// <exception cref="InvalidOperationException">Another ICacheService or another rule is registered.</exception>
    public static IServiceCollection AddTasselliCache(
        this IServiceCollection services,
        Func<string, Type, bool> mayShare
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(mayShare);
        // Neither would apply this rule, and nothing would say so.
        if (
            services.Any(d =>
                !d.IsKeyedService
                && (
                    d.ServiceType == typeof(CacheSharing)
                    || d.ServiceType == typeof(ICacheService)
                        && d.ImplementationType != typeof(FusionCacheService)
                )
            )
        )
        {
            throw new InvalidOperationException(
                "Another ICacheService or another sharing rule is already registered."
            );
        }
        services.AddSingleton(new CacheSharing(mayShare));
        return services.AddTasselliCache();
    }
}
