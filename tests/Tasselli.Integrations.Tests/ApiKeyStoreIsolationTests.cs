using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security;
using Tasselli.Infrastructure.Security.Persistence;

namespace Tasselli.Integrations.Tests;

// The key limit is counted in a serializable transaction.
public sealed class ApiKeyStoreIsolationTests
{
    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAddingAKeyLeavesNoStricterIsolationInThePool() =>
        AddAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerARetryingStrategyLeavesNoStricterIsolationInThePool() =>
        AddAsync(true);

    // The count and the insert are still one serializable transaction.
    // The ones that lose count again and find the limit reached.
    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerConcurrentKeysNeverPassTheLimit() =>
        RaceAsync(true, 6, 1);

    // SQL Server names a deadlock only to the strategy of the host.
    // Many at once need the wait between two attempts.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerConcurrentKeysNeedNoRetryingStrategyOnPostgreSql()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }

        await RaceAsync(false, 6, 1);
        await RaceAsync(false, 12, 100);
        await RaceAsync(false, 20, 2);
    }

    private static async Task RaceAsync(bool retry, int keys, int limit)
    {
        var builder = new DbContextOptionsBuilder<KeyContext>();
        TestServer.Use(builder, "keys", retry: retry);
        var factory = new Factory(builder.Options);
        await using KeyContext database = factory.CreateDbContext();
        await database.Database.EnsureCreatedAsync();
        try
        {
            EfApiConsumerStore<KeyContext> store = Store(factory);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            for (int round = 0; round < 5; round++)
            {
                string consumer = "partner-" + round;
                await store.AddConsumerAsync(
                    new(consumer, "Partner", ["read"])
                );
                bool[] added = await Task.WhenAll(
                    Enumerable
                        .Range(0, keys)
                        .Select(index =>
                            Task.Run(() =>
                                store.TryAddKeyAsync(
                                    Key($"key-{round}-{index}", now, consumer),
                                    limit,
                                    now
                                )
                            )
                        )
                );
                int expected = Math.Min(keys, limit);
                Assert.Equal(expected, added.Count(one => one));
                Assert.Equal(
                    expected,
                    (await store.GetKeysAsync(consumer)).Count
                );
            }
        }
        finally
        {
            await database.Database.EnsureDeletedAsync();
        }
    }

    private static EfApiConsumerStore<KeyContext> Store(Factory factory) =>
        new(
            factory,
            static context => context.Set<ApiConsumer>(),
            static context => context.Set<ApiKeyRecord>()
        );

    private static async Task AddAsync(bool retry)
    {
        var builder = new DbContextOptionsBuilder<KeyContext>();
        TestServer.Use(builder, "keys", retry: retry);
        var factory = new Factory(builder.Options);
        await using KeyContext database = factory.CreateDbContext();
        await database.Database.EnsureCreatedAsync();
        try
        {
            EfApiConsumerStore<KeyContext> store = Store(factory);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            await store.AddConsumerAsync(new("partner", "Partner", ["read"]));

            Assert.True(await store.TryAddKeyAsync(Key("key-1", now), 1, now));
            await CheckAsync();
            Assert.False(await store.TryAddKeyAsync(Key("key-2", now), 1, now));
            await CheckAsync();
            Assert.Single(await store.GetKeysAsync("partner"));
        }
        finally
        {
            await database.Database.EnsureDeletedAsync();
        }

        async Task CheckAsync()
        {
            if (TestServer.UsesSqlServer)
            {
                Assert.All(
                    await PooledIsolation.LevelsAsync(factory.CreateDbContext),
                    level => Assert.Equal(PooledIsolation.ReadCommitted, level)
                );
            }
        }
    }

    private static ApiKeyRecord Key(
        string id,
        DateTimeOffset now,
        string consumer = "partner"
    ) =>
        new(
            id,
            consumer,
            new Sha256ApiKeyHasher().Hash(id),
            $"fab_partner_{id}",
            now,
            now.AddDays(30)
        );

    private sealed class Factory(DbContextOptions<KeyContext> options)
        : IDbContextFactory<KeyContext>
    {
        public KeyContext CreateDbContext() => new(options);
    }

    private sealed class KeyContext(DbContextOptions<KeyContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(new ApiConsumerConfiguration());
            modelBuilder.ApplyConfiguration(new ApiKeyRecordConfiguration());
        }
    }
}
