using Fabricators.Application.Security;
using Fabricators.Infrastructure.Security;
using Fabricators.Kernel.Security;
using Xunit;

namespace Fabricators.Foundation.Tests;

public sealed class ApiKeySnapshotCacheTests
{
    [Fact]
    public async Task Active_rotation_keys_resolve_with_identity_and_usage()
    {
        DateTimeOffset now = new(2026, 8, 31, 10, 0, 0, TimeSpan.Zero);
        MutableTimeProvider time = new(now);
        Sha256ApiKeyHasher hasher = new();
        ApiConsumer consumer = new(
            "sports-mirror",
            "Sports Mirror",
            ["sport:football:read"]
        );
        ApiKeyRecord first = Key("key-1", "first", now, hasher);
        ApiKeyRecord second = Key("key-2", "second", now, hasher);
        RecordingUsageSink usage = new();
        using ApiKeySnapshotCache cache = Create(
            new FakeStore([new(consumer, first), new(consumer, second)]),
            hasher,
            usage,
            time
        );

        await cache.InitializeAsync();
        ApiKeyIdentity? firstIdentity = cache.Resolve("first");
        ApiKeyIdentity? secondIdentity = cache.Resolve("second");

        Assert.Equal("key-1", firstIdentity?.KeyId);
        Assert.Equal("key-2", secondIdentity?.KeyId);
        Assert.Contains("sport:football:read", firstIdentity!.Scopes);
        Assert.Equal(["key-1", "key-2"], usage.KeyIds);
    }

    [Fact]
    public async Task Revoked_expired_disabled_and_wrong_keys_are_rejected()
    {
        DateTimeOffset now = new(2026, 8, 31, 10, 0, 0, TimeSpan.Zero);
        MutableTimeProvider time = new(now);
        Sha256ApiKeyHasher hasher = new();
        ApiConsumer enabled = new("enabled", "Enabled", ["read"]);
        ApiConsumer disabled = new(
            "disabled",
            "Disabled",
            ["read"],
            enabled: false
        );
        ApiKeyRecord revoked = Key("revoked", "revoked-secret", now, hasher);
        revoked.Revoke(now);
        ApiKeyRecord expired = new(
            "expired",
            "enabled",
            hasher.Hash("expired-secret"),
            "fab_enabled",
            now.AddHours(-2),
            now.AddHours(-1)
        );
        ApiKeyRecord disabledKey = Key(
            "disabled-key",
            "disabled-secret",
            now,
            hasher,
            "disabled"
        );
        using ApiKeySnapshotCache cache = Create(
            new FakeStore([
                new(enabled, revoked),
                new(enabled, expired),
                new(disabled, disabledKey),
            ]),
            hasher,
            new RecordingUsageSink(),
            time
        );

        await cache.InitializeAsync();

        Assert.Null(cache.Resolve("revoked-secret"));
        Assert.Null(cache.Resolve("expired-secret"));
        Assert.Null(cache.Resolve("disabled-secret"));
        Assert.Null(cache.Resolve("xxxxxx"));
    }

    [Fact]
    public async Task Snapshot_fails_closed_after_maximum_stale_age()
    {
        DateTimeOffset now = new(2026, 8, 31, 10, 0, 0, TimeSpan.Zero);
        MutableTimeProvider time = new(now);
        Sha256ApiKeyHasher hasher = new();
        ApiConsumer consumer = new("consumer", "Consumer", ["read"]);
        using ApiKeySnapshotCache cache = Create(
            new FakeStore([new(consumer, Key("key", "secret", now, hasher))]),
            hasher,
            new RecordingUsageSink(),
            time
        );

        await cache.InitializeAsync();
        time.Advance(TimeSpan.FromMinutes(5).Add(TimeSpan.FromTicks(1)));

        Assert.False(cache.IsUsable);
        Assert.Null(cache.Resolve("secret"));
    }

    [Fact]
    public async Task Failed_refresh_uses_old_snapshot_only_within_bounded_window()
    {
        DateTimeOffset now = new(2026, 8, 31, 10, 0, 0, TimeSpan.Zero);
        MutableTimeProvider time = new(now);
        Sha256ApiKeyHasher hasher = new();
        ApiConsumer consumer = new("consumer", "Consumer", ["read"]);
        FakeStore store = new([
            new(consumer, Key("key", "secret", now, hasher)),
        ]);
        using ApiKeySnapshotCache cache = Create(
            store,
            hasher,
            new RecordingUsageSink(),
            time
        );
        await cache.InitializeAsync();
        store.LoadException = new InvalidOperationException(
            "database unavailable"
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            cache.RefreshAsync()
        );

        Assert.NotNull(cache.Resolve("secret"));
        time.Advance(TimeSpan.FromMinutes(5).Add(TimeSpan.FromTicks(1)));
        Assert.Null(cache.Resolve("secret"));
    }

    [Fact]
    public async Task Refresh_removes_a_newly_revoked_key()
    {
        DateTimeOffset now = new(2026, 8, 31, 10, 0, 0, TimeSpan.Zero);
        MutableTimeProvider time = new(now);
        Sha256ApiKeyHasher hasher = new();
        ApiConsumer consumer = new("consumer", "Consumer", ["read"]);
        ApiKeyRecord key = Key("key", "secret", now, hasher);
        FakeStore store = new([new(consumer, key)]);
        using ApiKeySnapshotCache cache = Create(
            store,
            hasher,
            new RecordingUsageSink(),
            time
        );
        await cache.InitializeAsync();
        key.Revoke(now.AddMinutes(1));

        await cache.RefreshAsync();

        Assert.Null(cache.Resolve("secret"));
    }

    [Fact]
    public async Task Initial_hydration_failure_is_not_hidden()
    {
        using ApiKeySnapshotCache cache = Create(
            new FakeStore(
                [],
                new InvalidOperationException("database unavailable")
            ),
            new Sha256ApiKeyHasher(),
            new RecordingUsageSink(),
            new MutableTimeProvider(DateTimeOffset.UtcNow)
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            cache.InitializeAsync()
        );
        Assert.False(cache.IsUsable);
        Assert.NotNull(cache.LastRefreshError);
    }

    private static ApiKeyRecord Key(
        string id,
        string plaintext,
        DateTimeOffset now,
        Sha256ApiKeyHasher hasher,
        string consumerId = "sports-mirror"
    ) =>
        new(
            id,
            consumerId,
            hasher.Hash(plaintext),
            $"fab_{consumerId}",
            now,
            now.AddDays(30)
        );

    private static ApiKeySnapshotCache Create(
        IApiConsumerStore store,
        IApiKeyHasher hasher,
        IApiKeyUsageSink usage,
        TimeProvider time
    ) =>
        new(
            store,
            hasher,
            usage,
            new ApiKeyProviderOptions
            {
                RefreshInterval = TimeSpan.FromMinutes(1),
                MaximumStaleAge = TimeSpan.FromMinutes(5),
            },
            time
        );

    private sealed class MutableTimeProvider(DateTimeOffset utcNow)
        : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;

        public void Advance(TimeSpan duration) => utcNow += duration;
    }

    private sealed class RecordingUsageSink : IApiKeyUsageSink
    {
        public List<string> KeyIds { get; } = [];

        public bool TryRecord(string keyId, DateTimeOffset usedUtc)
        {
            KeyIds.Add(keyId);
            return true;
        }
    }

    private sealed class FakeStore(
        IReadOnlyList<ApiKeySnapshotEntry> rows,
        Exception? loadException = null
    ) : IApiConsumerStore
    {
        public Exception? LoadException { get; set; } = loadException;

        public Task<IReadOnlyList<ApiKeySnapshotEntry>> LoadSnapshotAsync(
            CancellationToken cancellationToken = default
        ) =>
            LoadException is null
                ? Task.FromResult(rows)
                : Task.FromException<IReadOnlyList<ApiKeySnapshotEntry>>(
                    LoadException
                );

        public Task<ApiConsumer?> GetConsumerAsync(
            string consumerId,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<IReadOnlyList<ApiKeyRecord>> GetKeysAsync(
            string consumerId,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task AddConsumerAsync(
            ApiConsumer consumer,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<bool> TryAddKeyAsync(
            ApiKeyRecord key,
            int maximumActiveKeys,
            DateTimeOffset nowUtc,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<bool> RevokeKeyAsync(
            string keyId,
            DateTimeOffset revokedUtc,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task UpdateLastUsedAsync(
            IReadOnlyDictionary<string, DateTimeOffset> observations,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();
    }
}
