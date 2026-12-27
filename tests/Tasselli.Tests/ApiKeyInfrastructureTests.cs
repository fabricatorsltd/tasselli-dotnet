using System.Data.Common;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Conventions;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security;
using Tasselli.Infrastructure.Security.Persistence;
using Tasselli.Kernel.Security;
using Xunit;

namespace Tasselli.Tests;

public sealed class ApiKeyInfrastructureTests
{
    [Fact]
    public void Usage_channel_coalesces_latest_observation_per_key()
    {
        ChannelApiKeyUsageSink sink = new(
            new ApiKeyProviderOptions
            {
                UsageChannelCapacity = 8,
                UsageBatchSize = 8,
            }
        );
        DateTimeOffset now = new(2026, 8, 31, 12, 0, 0, TimeSpan.Zero);

        Assert.True(sink.TryRecord("key-1", now));
        Assert.True(sink.TryRecord("key-1", now.AddMinutes(1)));
        Assert.True(sink.TryRecord("key-2", now));
        IReadOnlyDictionary<string, DateTimeOffset> drained = sink.Drain(8);

        Assert.Equal(2, drained.Count);
        Assert.Equal(now.AddMinutes(1), drained["key-1"]);
        Assert.Equal(now, drained["key-2"]);
    }

    [Fact]
    public void Full_usage_channel_rejects_without_blocking_and_counts_the_drop()
    {
        ChannelApiKeyUsageSink sink = new(
            new ApiKeyProviderOptions
            {
                UsageChannelCapacity = 1,
                UsageBatchSize = 1,
            }
        );

        Assert.True(sink.TryRecord("key-1", DateTimeOffset.UtcNow));
        Assert.False(sink.TryRecord("key-2", DateTimeOffset.UtcNow));
        Assert.Equal(1, sink.DroppedObservations);
    }

    [Fact]
    public void Ef_configurations_define_owned_tables_constraints_and_lookup_indexes()
    {
        ModelBuilder modelBuilder = new(new ConventionSet());
        modelBuilder.ApplyConfiguration(new ApiConsumerConfiguration());
        modelBuilder.ApplyConfiguration(new ApiKeyRecordConfiguration());
        IModel model = modelBuilder.FinalizeModel();
        IEntityType? consumer = model.FindEntityType(typeof(ApiConsumer));
        IEntityType? key = model.FindEntityType(typeof(ApiKeyRecord));

        Assert.NotNull(consumer);
        Assert.NotNull(key);
        Assert.Equal("ApiConsumers", consumer!["Relational:TableName"]);
        Assert.Equal("security", consumer["Relational:Schema"]);
        Assert.Equal("ApiKeys", key!["Relational:TableName"]);
        Assert.Contains(key.GetIndexes(), index =>
            index.IsUnique
            && index.Properties.Single().Name == nameof(ApiKeyRecord.KeyHash)
        );
        Assert.Contains(key.GetForeignKeys(), foreignKey =>
            foreignKey.PrincipalEntityType.ClrType == typeof(ApiConsumer)
        );
    }

    [Fact]
    public void Persisted_key_hash_is_not_exposed_by_default_json_serialization()
    {
        ApiKeyRecord key = new(
            "key",
            "consumer",
            new string('a', 64),
            "fab_consumer_abcd1234",
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow.AddDays(1)
        );

        string json = JsonSerializer.Serialize(key);

        Assert.DoesNotContain(
            "KeyHash",
            json,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.DoesNotContain(
            new string('a', 64),
            json,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Service_registration_resolves_one_shared_cache_for_every_contract()
    {
        ServiceCollection services = new();
        services.AddLogging();
        services.AddSingleton<IDbContextFactory<RegistrationContext>>(
            new UnsupportedFactory()
        );
        services.AddTasselliApiKeys<RegistrationContext>(
            static context => context.ApiConsumers,
            static context => context.ApiKeys
        );
        using ServiceProvider provider = services.BuildServiceProvider();

        ApiKeySnapshotCache cache =
            provider.GetRequiredService<ApiKeySnapshotCache>();

        Assert.Same(cache, provider.GetRequiredService<IApiKeyResolver>());
        Assert.Same(
            cache,
            provider.GetRequiredService<IApiKeyCacheInvalidator>()
        );
        Assert.NotNull(provider.GetRequiredService<IApiKeyManager>());
        Assert.NotNull(provider.GetRequiredService<ApiKeyMaintenance>());
        Assert.IsType<ApiKeyHostedService>(
            provider.GetServices<IHostedService>().Single()
        );
    }

    [Fact]
    public async Task Maintenance_requeues_usage_when_persistence_fails()
    {
        ApiKeyProviderOptions options = new()
        {
            UsageChannelCapacity = 8,
            UsageBatchSize = 8,
        };
        MaintenanceStore store = new()
        {
            UpdateException = new InvalidOperationException("write failed"),
        };
        ChannelApiKeyUsageSink sink = new(options);
        using ApiKeySnapshotCache cache = new(
            store,
            new Sha256ApiKeyHasher(),
            sink,
            options,
            TimeProvider.System
        );
        ApiKeyMaintenance maintenance = new(cache, sink, store, options);
        await maintenance.InitializeAsync();
        sink.TryRecord("key-1", DateTimeOffset.UtcNow);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            maintenance.RunOnceAsync()
        );

        Assert.Contains("key-1", sink.Drain(8));
    }

    [Fact]
    public async Task Ef_store_enforces_rotation_limit_and_persists_revocation_and_usage()
    {
        DbContextOptions<StoreContext> options =
            new DbContextOptionsBuilder<StoreContext>()
                .UseInMemoryDatabase(Guid.NewGuid().ToString("N"))
                .ConfigureWarnings(warnings =>
                    warnings.Ignore(InMemoryEventId.TransactionIgnoredWarning)
                )
                .Options;
        StoreFactory factory = new(options);
        EfApiConsumerStore<StoreContext> store = new(
            factory,
            static context => context.ApiConsumers,
            static context => context.ApiKeys
        );
        ApiConsumer consumer = new("mirror", "Mirror", ["read"]);
        DateTimeOffset now = new(2026, 8, 31, 12, 0, 0, TimeSpan.Zero);
        Sha256ApiKeyHasher hasher = new();
        ApiKeyRecord first = Key("key-1", "first", now, hasher);
        ApiKeyRecord second = Key("key-2", "second", now, hasher);
        ApiKeyRecord third = Key("key-3", "third", now, hasher);
        await store.AddConsumerAsync(consumer);

        Assert.True(await store.TryAddKeyAsync(first, 2, now));
        Assert.True(await store.TryAddKeyAsync(second, 2, now));
        Assert.False(await store.TryAddKeyAsync(third, 2, now));
        Assert.Equal(2, (await store.LoadSnapshotAsync()).Count);

        Assert.True(await store.RevokeKeyAsync(first.Id, now.AddHours(1)));
        Assert.True(await store.TryAddKeyAsync(third, 2, now.AddHours(1)));
        await store.UpdateLastUsedAsync(
            new Dictionary<string, DateTimeOffset>
            {
                [second.Id] = now.AddHours(2),
            }
        );

        IReadOnlyList<ApiKeyRecord> persisted = await store.GetKeysAsync(
            consumer.Id
        );
        Assert.Equal(3, persisted.Count);
        Assert.NotNull(persisted.Single(key => key.Id == first.Id).RevokedUtc);
        Assert.Equal(
            now.AddHours(2),
            persisted.Single(key => key.Id == second.Id).LastUsedUtc
        );
    }

    // A second connection in the same ambient transaction needs a distributed
    // transaction, which SQL Server has only on Windows.
    [Fact]
    public async Task Ef_store_adds_a_key_on_one_opened_connection()
    {
        string source =
            $"Data Source=keys-{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
        await using var keeper = new SqliteConnection(source);
        await keeper.OpenAsync();
        var opened = new OpenedConnections();
        DbContextOptions<StoreContext> options =
            new DbContextOptionsBuilder<StoreContext>()
                .UseSqlite(source)
                .ConfigureWarnings(warnings =>
                    warnings.Ignore(RelationalEventId.AmbientTransactionWarning)
                )
                .AddInterceptors(opened)
                .Options;
        await using (var context = new StoreContext(options))
        {
            await context.Database.EnsureCreatedAsync();
        }
        EfApiConsumerStore<StoreContext> store = new(
            new StoreFactory(options),
            static context => context.ApiConsumers,
            static context => context.ApiKeys
        );
        DateTimeOffset now = new(2026, 8, 31, 12, 0, 0, TimeSpan.Zero);
        await store.AddConsumerAsync(new("mirror", "Mirror", ["read"]));
        opened.Count = 0;

        Assert.True(
            await store.TryAddKeyAsync(
                Key("key-1", "first", now, new Sha256ApiKeyHasher()),
                2,
                now
            )
        );

        Assert.Equal(1, opened.Count);
    }

    [Fact]
    public async Task Ef_store_snapshot_cache_loads_only_usable_keys_and_the_public_load_is_unchanged()
    {
        DbContextOptions<StoreContext> options =
            new DbContextOptionsBuilder<StoreContext>()
                .UseInMemoryDatabase(Guid.NewGuid().ToString("N"))
                .ConfigureWarnings(warnings =>
                    warnings.Ignore(InMemoryEventId.TransactionIgnoredWarning)
                )
                .Options;
        EfApiConsumerStore<StoreContext> store = new(
            new StoreFactory(options),
            static context => context.ApiConsumers,
            static context => context.ApiKeys
        );
        DateTimeOffset now = DateTimeOffset.UtcNow;
        Sha256ApiKeyHasher hasher = new();
        await store.AddConsumerAsync(new("mirror", "Mirror", ["read"]));
        await store.AddConsumerAsync(new("off", "Off", ["read"], false));
        await store.TryAddKeyAsync(
            Key("live", "live-key", now, hasher),
            5,
            now
        );
        await store.TryAddKeyAsync(
            Key("gone", "gone-key", now, hasher),
            5,
            now
        );
        await store.RevokeKeyAsync("gone", now);
        ApiKeyRecord orphan = new(
            "orphan",
            "off",
            hasher.Hash("off-key"),
            "fab_off_orphan",
            now,
            now.AddDays(30)
        );
        await using (StoreContext context = new(options))
        {
            context.ApiKeys.Add(orphan);
            await context.SaveChangesAsync();
        }

        Assert.Equal(3, (await store.LoadSnapshotAsync()).Count);
        IUsableApiKeySnapshotSource source = store;
        ApiKeySnapshotEntry usable = Assert.Single(
            await source.LoadUsableSnapshotAsync(CancellationToken.None)
        );
        Assert.Equal("live", usable.Key.Id);
        ApiKeyProviderOptions providerOptions = new();
        using ApiKeySnapshotCache cache = new(
            store,
            hasher,
            new ChannelApiKeyUsageSink(providerOptions),
            providerOptions,
            TimeProvider.System
        );
        await cache.InitializeAsync();
        Assert.Equal("live", cache.Resolve("live-key")?.KeyId);
        Assert.Null(cache.Resolve("gone-key"));
        Assert.Null(cache.Resolve("off-key"));
    }

    [Fact]
    public async Task Snapshot_cache_reads_the_filtered_load_when_the_store_has_one()
    {
        ApiKeyProviderOptions providerOptions = new();
        UsableStore store = new()
        {
            LoadException = new InvalidOperationException("full load"),
        };
        using ApiKeySnapshotCache cache = new(
            store,
            new Sha256ApiKeyHasher(),
            new ChannelApiKeyUsageSink(providerOptions),
            providerOptions,
            TimeProvider.System
        );

        await cache.InitializeAsync();

        Assert.True(cache.IsUsable);
        Assert.Equal(0, store.LoadCount);
    }

    [Fact]
    public async Task Hosted_lifecycle_fails_startup_when_initial_hydration_fails()
    {
        MaintenanceStore store = new()
        {
            LoadException = new InvalidOperationException(
                "database unavailable"
            ),
        };
        (ApiKeyHostedService hosted, ApiKeySnapshotCache cache, _) =
            CreateHostedService(store);
        using ApiKeyHostedService service = hosted;
        using (cache)
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                service.StartAsync(CancellationToken.None)
            );
            Assert.False(cache.IsUsable);
        }
    }

    [Fact]
    public async Task Hosted_lifecycle_hydrates_before_start_and_flushes_usage_on_stop()
    {
        MaintenanceStore store = new();
        (
            ApiKeyHostedService hosted,
            ApiKeySnapshotCache cache,
            ChannelApiKeyUsageSink sink
        ) = CreateHostedService(store);
        using ApiKeyHostedService service = hosted;
        using (cache)
        {
            await service.StartAsync(CancellationToken.None);
            Assert.True(cache.IsUsable);
            Assert.Equal(1, store.LoadCount);
            sink.TryRecord("key-1", DateTimeOffset.UtcNow);

            await service.StopAsync(CancellationToken.None);

            Assert.Contains("key-1", store.LastObservations);
        }
    }

    [Fact]
    public async Task Hosted_lifecycle_refreshes_the_snapshot_periodically()
    {
        MaintenanceStore store = new();
        ApiKeyProviderOptions options = new()
        {
            RefreshInterval = TimeSpan.FromMilliseconds(20),
            MaximumStaleAge = TimeSpan.FromSeconds(1),
            UsageChannelCapacity = 8,
            UsageBatchSize = 8,
        };
        ChannelApiKeyUsageSink sink = new(options);
        using ApiKeySnapshotCache cache = new(
            store,
            new Sha256ApiKeyHasher(),
            sink,
            options,
            TimeProvider.System
        );
        using ApiKeyHostedService service = new(
            new ApiKeyMaintenance(cache, sink, store, options),
            options,
            TimeProvider.System,
            NullLogger<ApiKeyHostedService>.Instance
        );
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));

        await service.StartAsync(timeout.Token);
        while (store.LoadCount < 2)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(10), timeout.Token);
        }

        await service.StopAsync(CancellationToken.None);
        Assert.True(store.LoadCount >= 2);
    }

    [Fact]
    public async Task Hosted_lifecycle_keeps_running_after_a_refresh_failure()
    {
        MaintenanceStore store = new();
        LifecycleTimeProvider cacheTime = new(DateTimeOffset.UtcNow);
        ApiKeyProviderOptions options = new()
        {
            RefreshInterval = TimeSpan.FromMilliseconds(20),
            MaximumStaleAge = TimeSpan.FromSeconds(1),
            UsageChannelCapacity = 8,
            UsageBatchSize = 8,
        };
        ChannelApiKeyUsageSink sink = new(options);
        using ApiKeySnapshotCache cache = new(
            store,
            new Sha256ApiKeyHasher(),
            sink,
            options,
            cacheTime
        );
        using ApiKeyHostedService service = new(
            new ApiKeyMaintenance(cache, sink, store, options),
            options,
            TimeProvider.System,
            NullLogger<ApiKeyHostedService>.Instance
        );
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(30));
        await service.StartAsync(timeout.Token);
        store.LoadException = new InvalidOperationException(
            "refresh unavailable"
        );

        while (cache.LastRefreshError is null)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(10), timeout.Token);
        }

        Assert.False(service.ExecuteTask?.IsCompleted ?? true);
        Assert.True(store.LoadCount >= 2);
        Assert.True(cache.IsUsable);
        cacheTime.Advance(options.MaximumStaleAge + TimeSpan.FromTicks(1));
        Assert.False(cache.IsUsable);
        await service.StopAsync(CancellationToken.None);
    }

    private static (
        ApiKeyHostedService Service,
        ApiKeySnapshotCache Cache,
        ChannelApiKeyUsageSink Sink
    ) CreateHostedService(MaintenanceStore store)
    {
        ApiKeyProviderOptions options = new()
        {
            RefreshInterval = TimeSpan.FromHours(1),
            MaximumStaleAge = TimeSpan.FromHours(2),
            UsageChannelCapacity = 8,
            UsageBatchSize = 8,
        };
        ChannelApiKeyUsageSink sink = new(options);
        ApiKeySnapshotCache cache = new(
            store,
            new Sha256ApiKeyHasher(),
            sink,
            options,
            TimeProvider.System
        );
        ApiKeyMaintenance maintenance = new(cache, sink, store, options);
        ApiKeyHostedService service = new(
            maintenance,
            options,
            TimeProvider.System,
            NullLogger<ApiKeyHostedService>.Instance
        );
        return (service, cache, sink);
    }

    private static ApiKeyRecord Key(
        string id,
        string plaintext,
        DateTimeOffset now,
        Sha256ApiKeyHasher hasher
    ) =>
        new(
            id,
            "mirror",
            hasher.Hash(plaintext),
            $"fab_mirror_{id}",
            now,
            now.AddDays(30)
        );

    private sealed class LifecycleTimeProvider(DateTimeOffset now)
        : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;

        public void Advance(TimeSpan duration) => now += duration;
    }

    private sealed class RegistrationContext : DbContext
    {
        public DbSet<ApiConsumer> ApiConsumers => Set<ApiConsumer>();

        public DbSet<ApiKeyRecord> ApiKeys => Set<ApiKeyRecord>();
    }

    private sealed class UnsupportedFactory
        : IDbContextFactory<RegistrationContext>
    {
        public RegistrationContext CreateDbContext() =>
            throw new NotSupportedException();

        public Task<RegistrationContext> CreateDbContextAsync(
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();
    }

    private sealed class StoreContext(DbContextOptions<StoreContext> options)
        : DbContext(options)
    {
        public DbSet<ApiConsumer> ApiConsumers => Set<ApiConsumer>();

        public DbSet<ApiKeyRecord> ApiKeys => Set<ApiKeyRecord>();

        // SQLite compares no DateTimeOffset.
        protected override void ConfigureConventions(
            ModelConfigurationBuilder configurationBuilder
        ) =>
            configurationBuilder
                .Properties<DateTimeOffset>()
                .HaveConversion<DateTimeOffsetToBinaryConverter>();

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(new ApiConsumerConfiguration());
            modelBuilder.ApplyConfiguration(new ApiKeyRecordConfiguration());
        }
    }

    private sealed class OpenedConnections : DbConnectionInterceptor
    {
        public int Count { get; set; }

        public override Task ConnectionOpenedAsync(
            DbConnection connection,
            ConnectionEndEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            Count++;
            return Task.CompletedTask;
        }
    }

    private sealed class StoreFactory(DbContextOptions<StoreContext> options)
        : IDbContextFactory<StoreContext>
    {
        public StoreContext CreateDbContext() => new(options);

        public Task<StoreContext> CreateDbContextAsync(
            CancellationToken cancellationToken = default
        ) => Task.FromResult(CreateDbContext());
    }

    private sealed class UsableStore
        : MaintenanceStore,
            IUsableApiKeySnapshotSource
    {
        public Task<IReadOnlyList<ApiKeySnapshotEntry>> LoadUsableSnapshotAsync(
            CancellationToken cancellationToken
        ) => Task.FromResult<IReadOnlyList<ApiKeySnapshotEntry>>([]);
    }

    private class MaintenanceStore : IApiConsumerStore
    {
        private int _loadCount;

        public Exception? LoadException { get; set; }

        public Exception? UpdateException { get; init; }

        public int LoadCount => Volatile.Read(ref _loadCount);

        public IReadOnlyDictionary<string, DateTimeOffset> LastObservations
        {
            get;
            private set;
        } = new Dictionary<string, DateTimeOffset>();

        public Task<IReadOnlyList<ApiKeySnapshotEntry>> LoadSnapshotAsync(
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _loadCount);
            return LoadException is null
                ? Task.FromResult<IReadOnlyList<ApiKeySnapshotEntry>>([])
                : Task.FromException<IReadOnlyList<ApiKeySnapshotEntry>>(
                    LoadException
                );
        }

        public Task UpdateLastUsedAsync(
            IReadOnlyDictionary<string, DateTimeOffset> observations,
            CancellationToken cancellationToken = default
        )
        {
            LastObservations = observations;
            return UpdateException is null
                ? Task.CompletedTask
                : Task.FromException(UpdateException);
        }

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
    }
}
