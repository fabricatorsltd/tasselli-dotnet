using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Tasselli.Authentication.Access;

// The country results of one process: ten minutes per IPv4 address and per
// IPv6 /64, at most 100,000 entries. A no-country answer (null) is cached; a
// failed resolution never reaches the cache. Every entry lives for the same
// time, so the insertion order is the expiry order and a full cache drops
// from the front.
internal sealed class AccessCountryCache(
    TimeProvider time,
    int capacity = AccessCountryCache.DefaultCapacity
)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    public const int DefaultCapacity = 100_000;

    private readonly ConcurrentDictionary<Key, Entry> _entries = new();
    private readonly Queue<(Key Key, long Expires)> _order = new();
    private readonly Lock _gate = new();

    public int Count => _entries.Count;

    public bool TryGet(IPAddress address, out string? country)
    {
        if (
            _entries.TryGetValue(KeyOf(address), out Entry entry)
            && entry.Expires > time.GetUtcNow().UtcTicks
        )
        {
            country = entry.Country;
            return true;
        }
        country = null;
        return false;
    }

    public void Set(IPAddress address, string? country)
    {
        Key key = KeyOf(address);
        long now = time.GetUtcNow().UtcTicks;
        lock (_gate)
        {
            while (
                _order.TryPeek(out (Key Key, long Expires) head)
                && (head.Expires <= now || _entries.Count >= capacity)
            )
            {
                _ = _order.Dequeue();
                // A key stored again has a newer queue item; drop its entry
                // only when this item is the one that holds it.
                if (
                    _entries.TryGetValue(head.Key, out Entry held)
                    && held.Expires == head.Expires
                )
                {
                    _ = _entries.TryRemove(head.Key, out _);
                }
            }
            long expires = now + Lifetime.Ticks;
            _entries[key] = new Entry(country, expires);
            _order.Enqueue((key, expires));
        }
    }

    // IPv4 per address, IPv6 by its first 64 bits.
    private static Key KeyOf(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        _ = address.TryWriteBytes(bytes, out _);
        return address.AddressFamily == AddressFamily.InterNetwork
            ? new Key(false, BinaryPrimitives.ReadUInt32BigEndian(bytes))
            : new Key(true, BinaryPrimitives.ReadUInt64BigEndian(bytes));
    }

    private readonly record struct Key(bool V6, ulong Value);

    private readonly record struct Entry(string? Country, long Expires);
}

// The resolver the evaluator calls when a cache is registered. A result that
// arrives after the caller's budget ran out is not stored: a timeout is a
// failed resolution.
internal sealed class CachedCountryResolver(
    ICountryResolver inner,
    AccessCountryCache cache
) : ICountryResolver
{
    public async ValueTask<string?> ResolveAsync(
        IPAddress address,
        CancellationToken cancellationToken
    )
    {
        if (cache.TryGet(address, out string? known))
        {
            return known;
        }
        string? country = await inner.ResolveAsync(address, cancellationToken);
        if (!cancellationToken.IsCancellationRequested)
        {
            cache.Set(address, country);
        }
        return country;
    }
}
