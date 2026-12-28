using System.Collections.Frozen;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security.Persistence;
using Tasselli.Kernel.Security;

namespace Tasselli.Infrastructure.Security;

/// <summary>
/// In-memory API-key resolver. Hydration is explicit and must succeed before a
/// host starts serving requests. A failed later refresh may use the last good
/// snapshot only until <see cref="ApiKeyProviderOptions.MaximumStaleAge"/>;
/// resolution then fails closed.
/// </summary>
public sealed class ApiKeySnapshotCache : IApiKeyResolver, IApiKeyCacheInvalidator, IDisposable
{
    private readonly IApiConsumerStore _store;
    private readonly IApiKeyHasher _hasher;
    private readonly IApiKeyUsageSink _usageSink;
    private readonly ApiKeyProviderOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private Snapshot? _snapshot;
    private Exception? _lastRefreshError;

    public ApiKeySnapshotCache(
        IApiConsumerStore store,
        IApiKeyHasher hasher,
        IApiKeyUsageSink usageSink,
        ApiKeyProviderOptions options,
        TimeProvider timeProvider)
    {
        _store = store;
        _hasher = hasher;
        _usageSink = usageSink;
        _options = options;
        _timeProvider = timeProvider;
        _options.Validate();
    }

    public DateTimeOffset? LastSuccessfulRefreshUtc => Volatile.Read(ref _snapshot)?.LoadedUtc;

    public Exception? LastRefreshError => Volatile.Read(ref _lastRefreshError);

    public bool IsUsable
    {
        get
        {
            Snapshot? snapshot = Volatile.Read(ref _snapshot);
            return snapshot is not null
                && _timeProvider.GetUtcNow() - snapshot.LoadedUtc <= _options.MaximumStaleAge;
        }
    }

    public async Task InitializeAsync(CancellationToken cancellationToken = default) =>
        await RefreshAsync(cancellationToken);

    public async Task RefreshAsync(CancellationToken cancellationToken = default)
    {
        await _refreshGate.WaitAsync(cancellationToken);
        try
        {
            IReadOnlyList<ApiKeySnapshotEntry> rows = _store is IUsableApiKeySnapshotSource source
                ? await source.LoadUsableSnapshotAsync(cancellationToken)
                : await _store.LoadSnapshotAsync(cancellationToken);
            DateTimeOffset nowUtc = _timeProvider.GetUtcNow();
            var entries = new Dictionary<string, SnapshotEntry>(StringComparer.Ordinal);

            foreach (ApiKeySnapshotEntry row in rows)
            {
                if (!row.Consumer.Enabled || row.Key.RevokedUtc is not null || row.Key.ExpiresUtc <= nowUtc)
                {
                    continue;
                }

                ApiKeyIdentity identity = new(
                    row.Consumer.Id,
                    row.Consumer.Name,
                    row.Key.Id,
                    row.Consumer.Scopes)
                {
                    ExpiresAt = row.Key.ExpiresUtc,
                };
                if (!entries.TryAdd(
                        row.Key.KeyHash,
                        new SnapshotEntry(row.Key.KeyHash, row.Key.ExpiresUtc, identity)))
                {
                    throw new InvalidOperationException("Duplicate API-key hash found while hydrating the snapshot.");
                }
            }

            Volatile.Write(
                ref _snapshot,
                new Snapshot(nowUtc, entries.ToFrozenDictionary(StringComparer.Ordinal)));
            Volatile.Write(ref _lastRefreshError, null);
        }
        catch (Exception ex)
        {
            Volatile.Write(ref _lastRefreshError, ex);
            throw;
        }
        finally
        {
            _refreshGate.Release();
        }
    }

    public Task InvalidateAsync(CancellationToken cancellationToken = default) =>
        RefreshAsync(cancellationToken);

    public ApiKeyIdentity? Resolve(string presentedKey)
    {
        ArgumentNullException.ThrowIfNull(presentedKey);
        Snapshot? snapshot = Volatile.Read(ref _snapshot);
        DateTimeOffset nowUtc = _timeProvider.GetUtcNow();
        if (snapshot is null || nowUtc - snapshot.LoadedUtc > _options.MaximumStaleAge)
        {
            return null;
        }

        string hash = _hasher.Hash(presentedKey);
        if (!snapshot.Entries.TryGetValue(hash, out SnapshotEntry? entry)
            || entry.ExpiresUtc <= nowUtc
            || !_hasher.Verify(presentedKey, entry.Hash))
        {
            return null;
        }

        _usageSink.TryRecord(entry.Identity.KeyId, nowUtc);
        return entry.Identity;
    }

    public void Dispose() => _refreshGate.Dispose();

    private sealed record Snapshot(DateTimeOffset LoadedUtc, FrozenDictionary<string, SnapshotEntry> Entries);

    private sealed record SnapshotEntry(string Hash, DateTimeOffset ExpiresUtc, ApiKeyIdentity Identity);
}
