using System.Data.Common;
using System.Transactions;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security;
using Tasselli.Kernel.Common;
using Xunit;

namespace Tasselli.Tests;

public sealed class ApiKeyManagerTests
{
    [Fact]
    public async Task Rotation_allows_two_active_keys_then_requires_revocation()
    {
        DateTimeOffset now = new(2026, 8, 31, 12, 0, 0, TimeSpan.Zero);
        FakeStore store = new(new ApiConsumer("mirror", "Mirror", ["read"]));
        RecordingInvalidator invalidator = new();
        ApiKeyManager manager = CreateManager(store, invalidator, now);

        Result<IssuedApiKey> first = await manager.IssueAsync(
            "mirror",
            "mirror",
            now.AddDays(30)
        );
        Result<IssuedApiKey> second = await manager.IssueAsync(
            "mirror",
            "mirror",
            now.AddDays(30)
        );
        Result<IssuedApiKey> third = await manager.IssueAsync(
            "mirror",
            "mirror",
            now.AddDays(30)
        );

        Assert.True(first.IsSuccess);
        Assert.True(second.IsSuccess);
        Assert.True(third.IsFailure);
        Assert.Equal("ApiKeys.ActiveKeyLimitReached", third.Error.Code);
        Assert.Equal(2, store.Keys.Count);
        Assert.Equal(2, invalidator.Count);
        Assert.True(first.Value.SnapshotSynchronized);
        Assert.DoesNotContain(
            first.Value.Plaintext,
            store.Keys.Select(static key => key.KeyHash)
        );
        Assert.DoesNotContain(
            first.Value.Plaintext,
            first.Value.ToString(),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[REDACTED]",
            first.Value.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task A_key_that_keeps_losing_the_race_gets_a_named_error()
    {
        DateTimeOffset now = new(2026, 8, 31, 12, 0, 0, TimeSpan.Zero);
        FakeStore store = new(new ApiConsumer("mirror", "Mirror", ["read"]))
        {
            AddFailure = new InvalidOperationException(
                "commit",
                new SerializationFailure()
            ),
        };
        RecordingInvalidator invalidator = new();
        ApiKeyManager manager = CreateManager(store, invalidator, now);

        Result<IssuedApiKey> lost = await manager.IssueAsync(
            "mirror",
            "mirror",
            now.AddDays(30)
        );

        Assert.Equal("ApiKeys.IssuedConcurrently", lost.Error.Code);
        Assert.Equal(ErrorType.Conflict, lost.Error.Type);
        Assert.Equal(0, invalidator.Count);

        // Only the host can repeat its own transaction.
        using (
            new TransactionScope(TransactionScopeAsyncFlowOption.Enabled)
        )
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                manager.IssueAsync("mirror", "mirror", now.AddDays(30))
            );
        }

        store.AddFailure = new InvalidOperationException("other");
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            manager.IssueAsync("mirror", "mirror", now.AddDays(30))
        );
    }

    [Fact]
    public async Task Issuance_returns_one_time_plaintext_when_snapshot_refresh_fails()
    {
        DateTimeOffset now = new(2026, 8, 31, 12, 0, 0, TimeSpan.Zero);
        FakeStore store = new(new ApiConsumer("mirror", "Mirror", ["read"]));
        RecordingInvalidator invalidator = new()
        {
            Exception = new InvalidOperationException("refresh failed"),
        };
        ApiKeyManager manager = CreateManager(store, invalidator, now);

        Result<IssuedApiKey> result = await manager.IssueAsync(
            "mirror",
            "mirror",
            now.AddDays(30)
        );

        Assert.True(result.IsSuccess);
        Assert.False(result.Value.SnapshotSynchronized);
        Assert.StartsWith(
            "fab_mirror_",
            result.Value.Plaintext,
            StringComparison.Ordinal
        );
        Assert.Single(store.Keys);
    }

    [Fact]
    public async Task Issuance_rejects_unbounded_lifetimes()
    {
        DateTimeOffset now = new(2026, 8, 31, 12, 0, 0, TimeSpan.Zero);
        FakeStore store = new(new ApiConsumer("mirror", "Mirror", ["read"]));
        ApiKeyManager manager = CreateManager(
            store,
            new RecordingInvalidator(),
            now
        );

        Result<IssuedApiKey> result = await manager.IssueAsync(
            "mirror",
            "mirror",
            now.AddDays(91)
        );

        Assert.True(result.IsFailure);
        Assert.Equal("ApiKeys.LifetimeTooLong", result.Error.Code);
        Assert.Empty(store.Keys);
    }

    [Fact]
    public async Task Revocation_invalidates_cache_and_is_idempotent_at_store_level()
    {
        DateTimeOffset now = new(2026, 8, 31, 12, 0, 0, TimeSpan.Zero);
        FakeStore store = new(new ApiConsumer("mirror", "Mirror", ["read"]));
        RecordingInvalidator invalidator = new();
        ApiKeyManager manager = CreateManager(store, invalidator, now);
        IssuedApiKey issued = (
            await manager.IssueAsync("mirror", "mirror", now.AddDays(30))
        ).Value;

        Result result = await manager.RevokeAsync(issued.Id);

        Assert.True(result.IsSuccess);
        Assert.NotNull(store.Keys.Single().RevokedUtc);
        Assert.Equal(2, invalidator.Count);
    }

    [Fact]
    public void Revocation_by_a_node_whose_clock_is_behind_counts_from_the_creation()
    {
        DateTimeOffset now = new(2026, 8, 31, 12, 0, 0, TimeSpan.Zero);
        var key = new ApiKeyRecord(
            "key-1",
            "mirror",
            new string('a', 64),
            "fab_mirror_",
            now,
            now.AddDays(30)
        );

        key.Revoke(now.AddSeconds(-2));

        Assert.Equal(now, key.RevokedUtc);
    }

    private static ApiKeyManager CreateManager(
        FakeStore store,
        RecordingInvalidator invalidator,
        DateTimeOffset now
    ) =>
        new(
            store,
            new ApiKeyGenerator(),
            new Sha256ApiKeyHasher(),
            invalidator,
            new ApiKeyProviderOptions { MaximumActiveKeysPerConsumer = 2 },
            new FixedTimeProvider(now),
            NullLogger<ApiKeyManager>.Instance
        );

    private sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class RecordingInvalidator : IApiKeyCacheInvalidator
    {
        public int Count { get; private set; }

        public Exception? Exception { get; init; }

        public Task InvalidateAsync(
            CancellationToken cancellationToken = default
        )
        {
            Count++;
            return Exception is null
                ? Task.CompletedTask
                : Task.FromException(Exception);
        }
    }

    private sealed class FakeStore(ApiConsumer consumer) : IApiConsumerStore
    {
        public List<ApiKeyRecord> Keys { get; } = [];

        public Exception? AddFailure { get; set; }

        public Task<ApiConsumer?> GetConsumerAsync(
            string consumerId,
            CancellationToken cancellationToken = default
        ) =>
            Task.FromResult<ApiConsumer?>(
                consumer.Id == consumerId ? consumer : null
            );

        public Task<IReadOnlyList<ApiKeyRecord>> GetKeysAsync(
            string consumerId,
            CancellationToken cancellationToken = default
        ) =>
            Task.FromResult<IReadOnlyList<ApiKeyRecord>>(
                Keys.Where(key => key.ConsumerId == consumerId).ToArray()
            );

        public Task<IReadOnlyList<ApiKeySnapshotEntry>> LoadSnapshotAsync(
            CancellationToken cancellationToken = default
        ) =>
            Task.FromResult<IReadOnlyList<ApiKeySnapshotEntry>>(
                Keys.Select(key => new ApiKeySnapshotEntry(consumer, key))
                    .ToArray()
            );

        public Task AddConsumerAsync(
            ApiConsumer newConsumer,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<bool> TryAddKeyAsync(
            ApiKeyRecord key,
            int maximumActiveKeys,
            DateTimeOffset nowUtc,
            CancellationToken cancellationToken = default
        )
        {
            if (AddFailure is not null)
            {
                return Task.FromException<bool>(AddFailure);
            }

            int active = Keys.Count(candidate =>
                candidate.RevokedUtc is null && candidate.ExpiresUtc > nowUtc
            );
            if (active >= maximumActiveKeys)
            {
                return Task.FromResult(false);
            }

            Keys.Add(key);
            return Task.FromResult(true);
        }

        public Task<bool> RevokeKeyAsync(
            string keyId,
            DateTimeOffset revokedUtc,
            CancellationToken cancellationToken = default
        )
        {
            ApiKeyRecord? key = Keys.SingleOrDefault(candidate =>
                candidate.Id == keyId
            );
            if (key is null)
            {
                return Task.FromResult(false);
            }

            if (key.RevokedUtc is null)
            {
                key.Revoke(revokedUtc);
            }

            return Task.FromResult(true);
        }

        public Task UpdateLastUsedAsync(
            IReadOnlyDictionary<string, DateTimeOffset> observations,
            CancellationToken cancellationToken = default
        ) => Task.CompletedTask;
    }

    private sealed class SerializationFailure : DbException
    {
        public override string SqlState => "40001";
    }
}
