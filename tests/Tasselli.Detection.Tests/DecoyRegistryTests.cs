using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection;
using Tasselli.Detection.Crypto;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Registry;

namespace Tasselli.Integrations.Tests;

[Collection(DecoyRegistryCollection.Name)]
public sealed class DecoyRegistryTests
{
    [Fact]
    public async Task FirstStartCreatesSixtyFourSealedEmptyShards()
    {
        await using var fixture = new RegistryFixture();
        using DecoyCatalog catalog = fixture.Catalog();

        await catalog.InitializeAsync(default);

        await using RegistryContext context = fixture.CreateDbContext();
        List<DecoyRegistryShardRecord> rows = await context
            .Set<DecoyRegistryShardRecord>()
            .AsNoTracking()
            .OrderBy(row => row.ShardId)
            .ToListAsync();
        Assert.Equal(Enumerable.Range(0, 64), rows.Select(row => row.ShardId));
        Assert.All(rows, row =>
        {
            Assert.Equal(0, row.Version);
            Assert.Equal(fixture.Cipher.CurrentKeyId, row.KeyId);
            Assert.Equal(4 * 1024 + 28, row.Ciphertext.Length);
        });
        Assert.Empty(catalog.Snapshot.Entries);
        Assert.All(catalog.Snapshot.Shards, shard =>
            Assert.Equal(0, shard.Version)
        );
    }

    [Fact]
    public async Task ConcurrentFirstStartsCreateEachShardOnce()
    {
        await using var fixture = new RegistryFixture();

        await Task.WhenAll(
            Enumerable
                .Range(0, 4)
                .Select(_ =>
                    Task.Run(() => fixture.Store().EnsureShardsAsync(default))
                )
        );
        await fixture.Store().EnsureShardsAsync(default);

        await using RegistryContext context = fixture.CreateDbContext();
        Assert.Equal(
            64,
            await context.Set<DecoyRegistryShardRecord>().CountAsync()
        );
    }

    [Fact]
    public async Task EntriesRoundTripThroughTheStoreAndTheCipher()
    {
        await using var fixture = new RegistryFixture();
        using DecoyCatalog catalog = fixture.Catalog();
        await catalog.InitializeAsync(default);
        DecoyEntry account = RegistryFixture.Account("tenant-a", "u-1");
        DecoyEntry credential = RegistryFixture.Credential(
            "tenant-a",
            "fpat_selector",
            "planted"
        ) with
        {
            Label = "build server",
            Drill = true,
        };

        await fixture.AppendAsync("tenant-a", account, credential);
        await catalog.RefreshAsync(default);

        DecoySnapshot snapshot = catalog.Snapshot;
        Assert.Equal(2, snapshot.Entries.Length);
        Assert.Equal(account, snapshot.Find(account.Id));
        Assert.Equal(credential, snapshot.Find(credential.Id));
        Assert.Equal(
            "planted",
            catalog.FindCredential("fpat_selector")?.PlantedSecret
        );
        int shardId = fixture.Cipher.ShardOf("tenant-a");
        Assert.Equal(1, snapshot.Shards[shardId].Version);
    }

    [Fact]
    public async Task TheStoredUpdateTimeIsAnHourBucketOnInsertAndOnUpdate()
    {
        await using var fixture = new RegistryFixture();
        fixture.Clock.Advance(TimeSpan.FromMinutes(25));
        EfDecoyRegistryStore<RegistryContext> store = fixture.Store();
        await store.EnsureShardsAsync(default);
        long expected = DetectionTestTime.Start.UtcTicks;

        Assert.All(await StoredTicks(fixture), ticks =>
            Assert.Equal(expected, ticks)
        );

        fixture.Clock.Advance(TimeSpan.FromMinutes(45));
        string keyId = fixture.Cipher.CurrentKeyId;
        Assert.True(
            await store.TryUpdateAsync(
                new RegistryShard(
                    5,
                    keyId,
                    fixture.Cipher.Encrypt(
                        5,
                        keyId,
                        1,
                        RegistryPlaintext.Encode([])
                    ),
                    1
                ),
                0,
                default
            )
        );

        Dictionary<int, long> stored = await StoredTicksByShard(fixture);
        Assert.Equal(64, stored.Count);
        Assert.Equal(expected + TimeSpan.TicksPerHour, stored[5]);
        Assert.All(stored.Where(pair => pair.Key != 5), pair =>
            Assert.Equal(expected, pair.Value)
        );
    }

    [Fact]
    public async Task TheStoredVersionOpensTheShardAndTheCasWritesExpectedPlusOne()
    {
        await using var fixture = new RegistryFixture();
        EfDecoyRegistryStore<RegistryContext> store = fixture.Store();
        await store.EnsureShardsAsync(default);
        byte[] json = RegistryPlaintext.Encode([
            RegistryFixture.Account("tenant-a", "u-1"),
        ]);
        string keyId = fixture.Cipher.CurrentKeyId;

        Assert.True(
            await store.TryUpdateAsync(
                new RegistryShard(
                    5,
                    keyId,
                    fixture.Cipher.Encrypt(5, keyId, 1, json),
                    1
                ),
                0,
                default
            )
        );

        RegistryShard row = (
            await store.ReadShardsAsync([5], default)
        ).Single();
        Assert.Equal(1, row.Version);
        Assert.Equal(
            json,
            fixture.Cipher.Decrypt(
                row.ShardId,
                row.KeyId,
                row.Version,
                row.Ciphertext
            )
        );
        Assert.Equal(1, (await store.ReadVersionsAsync(default))[5]);
    }

    [Fact]
    public async Task AShardWhoseVersionIsNotExpectedPlusOneIsRefusedAndNothingIsWritten()
    {
        await using var fixture = new RegistryFixture();
        EfDecoyRegistryStore<RegistryContext> store = fixture.Store();
        await store.EnsureShardsAsync(default);
        string keyId = fixture.Cipher.CurrentKeyId;
        byte[] sealedAtZero = fixture.Cipher.Encrypt(
            5,
            keyId,
            0,
            RegistryPlaintext.Encode([])
        );

        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.TryUpdateAsync(
                new RegistryShard(5, keyId, sealedAtZero, 0),
                0,
                default
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.TryUpdateAsync(
                new RegistryShard(5, keyId, sealedAtZero, 2),
                0,
                default
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.TryUpdateAsync(
                new RegistryShard(64, keyId, sealedAtZero, 1),
                0,
                default
            )
        );

        Assert.Equal(0, (await store.ReadVersionsAsync(default))[5]);
    }

    [Fact]
    public async Task AStaleExpectedVersionLosesTheCasAndTheCallerRetries()
    {
        await using var fixture = new RegistryFixture();
        await fixture.Store().EnsureShardsAsync(default);
        DecoyEntry first = RegistryFixture.Account("tenant-a", "u-1");
        DecoyEntry second = RegistryFixture.Account("tenant-a", "u-2");
        int shardId = fixture.Cipher.ShardOf("tenant-a");
        EfDecoyRegistryStore<RegistryContext> store = fixture.Store();
        RegistryShard read = (
            await store.ReadShardsAsync([shardId], default)
        ).Single();

        await fixture.AppendAsync("tenant-a", first);

        Assert.False(
            await store.TryUpdateAsync(
                fixture.Seal(shardId, read.Version + 1, [second]),
                read.Version,
                default
            )
        );
        Assert.Equal(0, await fixture.AppendAsync("tenant-a", second));

        using DecoyCatalog catalog = fixture.Catalog();
        await catalog.InitializeAsync(default);
        Assert.Equal(2, catalog.Snapshot.EntriesOf("tenant-a").Length);
        Assert.Equal(2, catalog.Snapshot.Shards[shardId].Version);
    }

    [Fact]
    public async Task ConcurrentWritersOnOneShardEachLandExactlyOnce()
    {
        await using var fixture = new RegistryFixture();
        await fixture.Store().EnsureShardsAsync(default);

        await RaceAsync(fixture, writers: 4, entriesPerWriter: 5);
    }

    [Fact]
    public async Task RefreshPicksUpAnotherNodesWriteAndReloadsOnlyChangedShards()
    {
        await using var fixture = new RegistryFixture();
        var counting = new CountingStore(fixture.Store());
        using DecoyCatalog reader = fixture.Catalog(counting);
        await reader.InitializeAsync(default);
        long generation = reader.Snapshot.Generation;
        counting.ShardReads.Clear();

        await reader.RefreshAsync(default);
        Assert.Equal(generation, reader.Snapshot.Generation);
        Assert.Empty(counting.ShardReads);

        DecoyEntry entry = RegistryFixture.Account(
            "tenant-b",
            "u-9",
            "nine@example.test"
        );
        await fixture.AppendAsync("tenant-b", entry);
        await reader.RefreshAsync(default);

        Assert.Equal(
            [fixture.Cipher.ShardOf("tenant-b")],
            counting.ShardReads.Single()
        );
        Assert.True(reader.IsDecoyLogin("nine@example.test"));
        Assert.Equal(generation + 1, reader.Snapshot.Generation);
    }

    [Fact]
    public async Task TheRefresherLoadsAtStartAndPicksUpAChangeWithinOneInterval()
    {
        var interval = TimeSpan.FromSeconds(1);
        await using var fixture = new RegistryFixture(interval);
        using DecoyCatalog catalog = fixture.Catalog();
        var clock = new RefreshClock(fixture.Clock);
        using var refresher = new DecoyRegistryRefresher(
            catalog,
            fixture.Options,
            clock,
            NullLogger<DecoyRegistryRefresher>.Instance
        );

        await refresher.StartAsync(default);
        try
        {
            Assert.Equal(1, catalog.Snapshot.Generation);
            using var reloads = new ReloadRecorder();
            await fixture.AppendAsync(
                "tenant-c",
                RegistryFixture.Account("tenant-c", "u-3", "three@example.test")
            );
            (ITimer timer, TimeSpan due, TimeSpan period) =
                await clock.Scheduled.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(interval, due);
            Assert.Equal(interval, period);

            fixture.Clock.Advance(interval);
            Assert.True(timer.Change(TimeSpan.Zero, Timeout.InfiniteTimeSpan));
            await reloads.Reloaded.WaitAsync(TimeSpan.FromSeconds(10));
        }
        finally
        {
            await refresher.StopAsync(default);
        }
        Assert.True(catalog.IsDecoyLogin("three@example.test"));
    }

    // An interval below a second ticks every second; one above it ticks at
    // the interval.
    [Theory]
    [InlineData(500, 1000)]
    [InlineData(2000, 2000)]
    public async Task TheRefresherTicksAtTheIntervalButNeverBelowASecond(
        int configured,
        int ticks
    )
    {
        await using var fixture = new RegistryFixture(
            TimeSpan.FromMilliseconds(configured)
        );
        using DecoyCatalog catalog = fixture.Catalog();
        var clock = new RefreshClock(fixture.Clock);
        using var refresher = new DecoyRegistryRefresher(
            catalog,
            fixture.Options,
            clock,
            NullLogger<DecoyRegistryRefresher>.Instance
        );

        await refresher.StartAsync(default);
        try
        {
            (_, TimeSpan due, TimeSpan period) =
                await clock.Scheduled.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(TimeSpan.FromMilliseconds(ticks), due);
            Assert.Equal(TimeSpan.FromMilliseconds(ticks), period);
        }
        finally
        {
            await refresher.StopAsync(default);
        }
    }

    [Fact]
    public async Task ARefreshFailureIsLoggedAndTheNextTickRefreshesAgain()
    {
        var interval = TimeSpan.FromSeconds(1);
        await using var fixture = new RegistryFixture(interval);
        var counting = new CountingStore(fixture.Store());
        using DecoyCatalog catalog = fixture.Catalog(counting);
        var clock = new RefreshClock(fixture.Clock);
        var logger = new CountingLogger<DecoyRegistryRefresher>();
        using var refresher = new DecoyRegistryRefresher(
            catalog,
            fixture.Options,
            clock,
            logger
        );

        await refresher.StartAsync(default);
        try
        {
            (ITimer timer, _, _) = await clock.Scheduled.Task.WaitAsync(
                TimeSpan.FromSeconds(10)
            );
            counting.Fail = true;
            Assert.True(timer.Change(TimeSpan.Zero, Timeout.InfiniteTimeSpan));
            DateTime limit = DateTime.UtcNow.AddSeconds(10);
            while (logger.Warnings == 0 && DateTime.UtcNow < limit)
            {
                await Task.Delay(10);
            }
            Assert.Equal(1, logger.Warnings);

            // The loop survived the failure: the next tick reloads.
            counting.Fail = false;
            using var reloads = new ReloadRecorder();
            await fixture.AppendAsync(
                "tenant-c",
                RegistryFixture.Account("tenant-c", "u-3", "three@example.test")
            );
            Assert.True(timer.Change(TimeSpan.Zero, Timeout.InfiniteTimeSpan));
            await reloads.Reloaded.WaitAsync(TimeSpan.FromSeconds(10));
        }
        finally
        {
            await refresher.StopAsync(default);
        }
        Assert.True(catalog.IsDecoyLogin("three@example.test"));
    }

    [Fact]
    public async Task AStartWithAKeyThatOpensNoShardFails()
    {
        await using var fixture = new RegistryFixture();
        await fixture.Store().EnsureShardsAsync(default);
        using var other = new DecoyRegistryCipher(
            DetectionTestTime.Key(90),
            []
        );
        using DecoyCatalog catalog = fixture.Catalog(
            new EfDecoyRegistryStore<RegistryContext>(
                fixture,
                other,
                fixture.Clock
            ),
            other
        );

        InvalidOperationException failure =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                catalog.InitializeAsync(default)
            );

        Assert.DoesNotContain(
            "tenant",
            failure.Message,
            StringComparison.Ordinal
        );
        Assert.Empty(catalog.Snapshot.Entries);
    }

    [Fact]
    public void AMissingOrShortDecoyKeyFailsWithKeyMissing()
    {
        Assert.Equal(
            DetectionErrors.KeyMissing,
            Assert
                .Throws<InvalidOperationException>(() =>
                    new DecoyRegistryCipher([], [])
                )
                .Message
        );
        Assert.Equal(
            DetectionErrors.KeyMissing,
            Assert
                .Throws<InvalidOperationException>(() =>
                    new DecoyRegistryCipher([.. new byte[31]], [])
                )
                .Message
        );
    }

    [Fact]
    public async Task ATamperedShardKeepsItsPreviousEntriesAndIsCountedAsFailed()
    {
        await using var fixture = new RegistryFixture();
        using var reloads = new ReloadRecorder();
        using DecoyCatalog catalog = fixture.Catalog();
        await catalog.InitializeAsync(default);
        DecoyEntry kept = RegistryFixture.Account(
            "tenant-d",
            "u-4",
            "four@example.test"
        );
        await fixture.AppendAsync("tenant-d", kept);
        await catalog.RefreshAsync(default);
        int shardId = fixture.Cipher.ShardOf("tenant-d");
        reloads.Clear();

        await using (RegistryContext context = fixture.CreateDbContext())
        {
            DecoyRegistryShardRecord row = await context
                .Set<DecoyRegistryShardRecord>()
                .SingleAsync(row => row.ShardId == shardId);
            byte[] tampered = [.. row.Ciphertext];
            tampered[40] ^= 1;
            row.Ciphertext = tampered;
            row.Version++;
            await context.SaveChangesAsync();
        }
        await catalog.RefreshAsync(default);

        Assert.True(catalog.IsDecoyLogin("four@example.test"));
        Assert.Equal(1, catalog.Snapshot.Shards[shardId].Version);
        Assert.Equal(1, reloads.Count("failed"));
        Assert.Equal(0, reloads.Count("reloaded"));

        // The shard stays behind, so the next refresh tries it again.
        reloads.Clear();
        await catalog.RefreshAsync(default);
        Assert.Equal(1, reloads.Count("failed"));
    }

    // The erasure's lookup (design 2, N-1, N-2): never NotDecoy on a doubt.
    [Fact]
    public Task TheFreshLookupFailsClosed() => FreshLookup(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheFreshLookupFailsClosed() => FreshLookup(true);

    [Fact]
    public async Task AStoreFailureKeepsTheSnapshotAndIsCounted()
    {
        await using var fixture = new RegistryFixture();
        var failing = new CountingStore(fixture.Store());
        using var reloads = new ReloadRecorder();
        using DecoyCatalog catalog = fixture.Catalog(failing);
        await fixture.AppendAsync(
            "tenant-e",
            RegistryFixture.Account("tenant-e", "u-5", "five@example.test")
        );
        await catalog.InitializeAsync(default);
        DecoySnapshot before = catalog.Snapshot;
        reloads.Clear();
        failing.Fail = true;

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            catalog.RefreshAsync(default)
        );

        Assert.Same(before, catalog.Snapshot);
        Assert.True(catalog.IsDecoyLogin("five@example.test"));
        Assert.Equal(1, reloads.Count("failed"));
    }

    [Fact]
    public async Task AMissingRowFailsStartAndLaterKeepsTheShard()
    {
        await using var fixture = new RegistryFixture();
        using DecoyCatalog catalog = fixture.Catalog();
        await fixture.AppendAsync(
            "tenant-f",
            RegistryFixture.Account("tenant-f", "u-6", "six@example.test")
        );
        await catalog.InitializeAsync(default);
        int shardId = fixture.Cipher.ShardOf("tenant-f");

        await using (RegistryContext context = fixture.CreateDbContext())
        {
            await context
                .Set<DecoyRegistryShardRecord>()
                .Where(row => row.ShardId == shardId)
                .ExecuteDeleteAsync();
        }
        await catalog.RefreshAsync(default);
        Assert.True(catalog.IsDecoyLogin("six@example.test"));

        // The real store does not recreate one missing row.
        using DecoyCatalog fresh = fixture.Catalog();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fresh.InitializeAsync(default)
        );
        await using RegistryContext after = fixture.CreateDbContext();
        Assert.Equal(
            63,
            await after.Set<DecoyRegistryShardRecord>().CountAsync()
        );
        Assert.False(
            await after
                .Set<DecoyRegistryShardRecord>()
                .AnyAsync(row => row.ShardId == shardId)
        );
    }

    [Fact]
    public async Task ARolledBackShardKeepsTheNewerEntriesAndIsCountedAsFailed()
    {
        await using var fixture = new RegistryFixture();
        using var reloads = new ReloadRecorder();
        DecoyEntry first = RegistryFixture.Account(
            "tenant-g",
            "u-7",
            "seven@example.test"
        );
        DecoyEntry second = RegistryFixture.Account(
            "tenant-g",
            "u-8",
            "eight@example.test"
        );
        await fixture.AppendAsync("tenant-g", first);
        int shardId = fixture.Cipher.ShardOf("tenant-g");
        DecoyRegistryShardRecord older;
        await using (RegistryContext context = fixture.CreateDbContext())
        {
            older = await context
                .Set<DecoyRegistryShardRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.ShardId == shardId);
        }
        await fixture.AppendAsync("tenant-g", second);
        using DecoyCatalog catalog = fixture.Catalog();
        await catalog.InitializeAsync(default);
        Assert.Equal(2, catalog.Snapshot.Shards[shardId].Version);
        reloads.Clear();

        // Restore the older genuine row: it still decrypts under its Version.
        await using (RegistryContext context = fixture.CreateDbContext())
        {
            await context
                .Set<DecoyRegistryShardRecord>()
                .Where(row => row.ShardId == shardId)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.KeyId, older.KeyId)
                        .SetProperty(row => row.Ciphertext, older.Ciphertext)
                        .SetProperty(row => row.Version, older.Version)
                );
        }
        Assert.Equal(
            1,
            (await fixture.Store().ReadVersionsAsync(default))[shardId]
        );
        await catalog.RefreshAsync(default);

        Assert.True(catalog.IsDecoyLogin("eight@example.test"));
        Assert.Equal(2, catalog.Snapshot.Shards[shardId].Version);
        Assert.Equal(1, reloads.Count("failed"));
        Assert.Equal(0, reloads.Count("reloaded"));
    }

    [Fact]
    public async Task AShortVersionListFailsStartOnTheShardItLeavesOut()
    {
        await using var fixture = new RegistryFixture();
        var store = new RewritingStore(fixture.Store())
        {
            Versions = versions => versions.RemoveAt(versions.Length - 1),
        };
        using DecoyCatalog catalog = fixture.Catalog(store);

        InvalidOperationException failure =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                catalog.InitializeAsync(default)
            );

        Assert.Equal(
            "The decoy registry shard 63 could not be read with the configured decoy keys.",
            failure.Message
        );
    }

    [Fact]
    public async Task AShardTheReadLeavesOutFailsStart()
    {
        await using var fixture = new RegistryFixture();
        var store = new RewritingStore(fixture.Store())
        {
            Rows = rows => [.. rows.Where(row => row.ShardId != 5)],
        };
        using DecoyCatalog catalog = fixture.Catalog(store);

        InvalidOperationException failure =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                catalog.InitializeAsync(default)
            );

        Assert.Equal(
            "The decoy registry shard 5 could not be read with the configured decoy keys.",
            failure.Message
        );
    }

    [Fact]
    public async Task AShardReadFailureKeepsTheSnapshotAndIsCounted()
    {
        await using var fixture = new RegistryFixture();
        var store = new RewritingStore(fixture.Store());
        using var reloads = new ReloadRecorder();
        using DecoyCatalog catalog = fixture.Catalog(store);
        await catalog.InitializeAsync(default);
        DecoySnapshot before = catalog.Snapshot;
        await fixture.AppendAsync(
            "tenant-h",
            RegistryFixture.Account("tenant-h", "u-10", "ten@example.test")
        );
        reloads.Clear();
        store.FailShards = true;

        InvalidOperationException failure =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                catalog.RefreshAsync(default)
            );

        Assert.Equal("Shard read failure.", failure.Message);
        Assert.Same(before, catalog.Snapshot);
        Assert.Equal(1, reloads.Count("failed"));
    }

    // Rows of a shard the refresh did not ask for, outside the 64 shards or
    // read twice are passed over.
    [Fact]
    public async Task RowsTheRefreshDidNotAskForAreIgnored()
    {
        await using var fixture = new RegistryFixture();
        var store = new RewritingStore(fixture.Store());
        using var reloads = new ReloadRecorder();
        using DecoyCatalog catalog = fixture.Catalog(store);
        await catalog.InitializeAsync(default);
        await fixture.AppendAsync(
            "tenant-i",
            RegistryFixture.Account("tenant-i", "u-11", "eleven@example.test")
        );
        int other = (fixture.Cipher.ShardOf("tenant-i") + 1) % 64;
        RegistryShard stray = fixture.Seal(
            other,
            1,
            [RegistryFixture.Account("tenant-j", "u-12", "stray@example.test")]
        );
        store.Rows = rows =>
            [
                stray,
                .. rows,
                .. rows,
                stray with
                {
                    ShardId = 64,
                },
                stray with
                {
                    ShardId = -1,
                },
            ];
        reloads.Clear();

        await catalog.RefreshAsync(default);

        Assert.True(catalog.IsDecoyLogin("eleven@example.test"));
        Assert.False(catalog.IsDecoyLogin("stray@example.test"));
        Assert.Equal(0, catalog.Snapshot.Shards[other].Version);
        Assert.Equal(1, reloads.Count("reloaded"));
        Assert.Equal(0, reloads.Count("failed"));
    }

    // The version list says newer but the row read is older than what this
    // node holds: the fresh lookup answers Unavailable, not from that row.
    [Fact]
    public async Task ARowOlderThanTheSnapshotFailsTheFreshLookup()
    {
        await using var fixture = new RegistryFixture();
        var store = new RewritingStore(fixture.Store());
        await fixture.AppendAsync(
            "tenant-k",
            RegistryFixture.Account("tenant-k", "u-13")
        );
        int shardId = fixture.Cipher.ShardOf("tenant-k");
        RegistryShard older = (
            await fixture.Store().ReadShardsAsync([shardId], default)
        ).Single();
        await fixture.AppendAsync(
            "tenant-k",
            RegistryFixture.Account("tenant-k", "u-14")
        );
        using DecoyCatalog catalog = fixture.Catalog(store);
        await catalog.InitializeAsync(default);
        store.Versions = versions => versions.SetItem(shardId, 3);
        store.Rows = rows =>
            [.. rows.Select(row => row.ShardId == shardId ? older : row)];

        DecoyLookup lookup = await catalog.FindAccountFreshAsync(
            new(RegistryFixture.Authority, TestUserIds.Of("u-13")),
            default
        );

        Assert.Equal(DecoyLookupResult.Unavailable, lookup.Result);
        Assert.Equal(2, catalog.Snapshot.Shards[shardId].Version);
    }

    // The version list says newer but the row read is the one this node
    // holds: it is read again, not taken for a rollback.
    [Fact]
    public async Task ARowAtTheSnapshotVersionIsReadAgainNotFailed()
    {
        await using var fixture = new RegistryFixture();
        var store = new RewritingStore(fixture.Store());
        await fixture.AppendAsync(
            "tenant-k",
            RegistryFixture.Account("tenant-k", "u-13")
        );
        int shardId = fixture.Cipher.ShardOf("tenant-k");
        using DecoyCatalog catalog = fixture.Catalog(store);
        await catalog.InitializeAsync(default);
        store.Versions = versions => versions.SetItem(shardId, 2);

        DecoyLookup lookup = await catalog.FindAccountFreshAsync(
            new(RegistryFixture.Authority, TestUserIds.Of("u-13")),
            default
        );

        Assert.Equal(DecoyLookupResult.Decoy, lookup.Result);
        Assert.Equal(1, catalog.Snapshot.Shards[shardId].Version);
    }

    [Fact]
    public async Task EnsureShardsInsertsOnlyIntoAnEmptyTable()
    {
        await using var fixture = new RegistryFixture();
        EfDecoyRegistryStore<RegistryContext> store = fixture.Store();
        await store.EnsureShardsAsync(default);
        await using (RegistryContext context = fixture.CreateDbContext())
        {
            await context
                .Set<DecoyRegistryShardRecord>()
                .Where(row => row.ShardId == 7)
                .ExecuteDeleteAsync();
        }

        await store.EnsureShardsAsync(default);

        Assert.Equal(-1, (await store.ReadVersionsAsync(default))[7]);
    }

    [Fact]
    public async Task EnsureShardsGivesUpAfterFiveFailedInserts()
    {
        using var database = new FailingSavesDatabase();
        using var cipher = new DecoyRegistryCipher(
            DetectionTestTime.Key(40),
            []
        );
        var store = new EfDecoyRegistryStore<RegistryContext>(
            database,
            cipher,
            DetectionTestTime.Clock()
        );

        await Assert.ThrowsAsync<DbUpdateException>(() =>
            store.EnsureShardsAsync(default)
        );

        Assert.Equal(5, database.Saves);
    }

    [Fact]
    public async Task VersionsIgnoreARowOutsideTheSixtyFourShards()
    {
        await using var fixture = new RegistryFixture();
        EfDecoyRegistryStore<RegistryContext> store = fixture.Store();
        await store.EnsureShardsAsync(default);
        await using (RegistryContext context = fixture.CreateDbContext())
        {
            DecoyRegistryShardRecord first = await context
                .Set<DecoyRegistryShardRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.ShardId == 0);
            context.Add(
                new DecoyRegistryShardRecord
                {
                    ShardId = 64,
                    KeyId = first.KeyId,
                    Ciphertext = first.Ciphertext,
                    Version = 9,
                    UpdatedUtcTicks = first.UpdatedUtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }

        ImmutableArray<long> versions = await store.ReadVersionsAsync(default);

        Assert.Equal(64, versions.Length);
        Assert.All(versions, version => Assert.Equal(0, version));
    }

    [Fact]
    public async Task StartFailsWithoutAnyConfiguredAuthority()
    {
        await using var fixture = new RegistryFixture();
        using DecoyCatalog catalog = fixture.Catalog(authority: " ");

        InvalidOperationException failure =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                catalog.InitializeAsync(default)
            );

        Assert.Contains("Authority", failure.Message, StringComparison.Ordinal);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresWritersRacingOneShardCasEachLandExactlyOnce()
    {
        await using var fixture = new RegistryFixture(postgres: true);
        await Task.WhenAll(
            Enumerable
                .Range(0, 4)
                .Select(_ =>
                    Task.Run(() => fixture.Store().EnsureShardsAsync(default))
                )
        );
        await using (RegistryContext context = fixture.CreateDbContext())
        {
            Assert.Equal(
                64,
                await context.Set<DecoyRegistryShardRecord>().CountAsync()
            );
        }

        await RaceAsync(fixture, writers: 6, entriesPerWriter: 5);
    }

    [Fact]
    public async Task AnEmptyShardListIsAnsweredWithoutOpeningTheDatabase()
    {
        await using var fixture = new RegistryFixture();
        var store = new EfDecoyRegistryStore<RegistryContext>(
            new NoDatabase(),
            fixture.Cipher,
            fixture.Clock
        );

        Assert.Empty(await store.ReadShardsAsync([], default));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            store.ReadShardsAsync([1], default)
        );
    }

    private static async Task FreshLookup(bool postgres)
    {
        await using var fixture = new RegistryFixture(postgres: postgres);
        using DecoyCatalog catalog = fixture.Catalog();
        DecoyEntry entry = RegistryFixture.Account("tenant-f", "u-9");
        var subject = new AuthenticationSubject(
            RegistryFixture.Authority,
            TestUserIds.Of("u-9")
        );
        string key = AuthenticationRules.SubjectKey(subject);

        // Before the first load nothing is confirmed.
        Assert.Equal(
            DecoyLookupResult.Unavailable,
            (await catalog.FindAccountFreshAsync(subject, default)).Result
        );
        Assert.Equal(
            DecoyLookupResult.Unavailable,
            (await catalog.FindAccountKeyFreshAsync(key, default)).Result
        );

        await catalog.InitializeAsync(default);
        Assert.Equal(
            DecoyLookupResult.NotDecoy,
            (await catalog.FindAccountFreshAsync(subject, default)).Result
        );

        // Provisioned elsewhere after this node's load, found without an
        // explicit refresh.
        await fixture.AppendAsync("tenant-f", entry);
        DecoyLookup found = await catalog.FindAccountFreshAsync(
            subject,
            default
        );
        Assert.Equal(DecoyLookupResult.Decoy, found.Result);
        Assert.Equal(entry.Id, found.EntryId);
        Assert.Equal(
            DecoyLookupResult.Decoy,
            (await catalog.FindAccountKeyFreshAsync(key, default)).Result
        );

        // A shard that no longer opens answers Unavailable, for any subject.
        int shardId = fixture.Cipher.ShardOf("tenant-f");
        await using (RegistryContext context = fixture.CreateDbContext())
        {
            DecoyRegistryShardRecord row = await context
                .Set<DecoyRegistryShardRecord>()
                .SingleAsync(row => row.ShardId == shardId);
            byte[] tampered = [.. row.Ciphertext];
            tampered[40] ^= 1;
            row.Ciphertext = tampered;
            row.Version++;
            await context.SaveChangesAsync();
        }
        var other = new AuthenticationSubject(
            RegistryFixture.Authority,
            TestUserIds.Of("u-10")
        );
        Assert.Equal(
            DecoyLookupResult.Unavailable,
            (await catalog.FindAccountFreshAsync(other, default)).Result
        );
        Assert.Equal(
            DecoyLookupResult.Unavailable,
            (
                await catalog.FindAccountKeyFreshAsync(
                    AuthenticationRules.SubjectKey(other),
                    default
                )
            ).Result
        );

        // A rollback to an older genuine version answers Unavailable too.
        await using (RegistryContext context = fixture.CreateDbContext())
        {
            await context
                .Set<DecoyRegistryShardRecord>()
                .Where(row => row.ShardId == shardId)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Version, 0)
                );
        }
        Assert.Equal(
            DecoyLookupResult.Unavailable,
            (await catalog.FindAccountFreshAsync(subject, default)).Result
        );
    }

    private static async Task RaceAsync(
        RegistryFixture fixture,
        int writers,
        int entriesPerWriter
    )
    {
        await Task.WhenAll(
            Enumerable
                .Range(0, writers)
                .Select(writer =>
                    Task.Run(async () =>
                    {
                        int lost = 0;
                        for (int index = 0; index < entriesPerWriter; index++)
                        {
                            lost += await fixture.AppendAsync(
                                "tenant-race",
                                RegistryFixture.Account(
                                    "tenant-race",
                                    $"u-{writer}-{index}"
                                )
                            );
                        }
                        return lost;
                    })
                )
        );

        using DecoyCatalog catalog = fixture.Catalog();
        await catalog.InitializeAsync(default);
        int shardId = fixture.Cipher.ShardOf("tenant-race");
        Assert.Equal(
            writers * entriesPerWriter,
            catalog.Snapshot.EntriesOf("tenant-race").Length
        );
        Assert.Equal(
            writers * entriesPerWriter,
            catalog.Snapshot.Shards[shardId].Version
        );
    }

    private static async Task<List<long>> StoredTicks(RegistryFixture fixture)
    {
        using RegistryContext context = fixture.CreateDbContext();
        return await context
            .Set<DecoyRegistryShardRecord>()
            .Select(row => row.UpdatedUtcTicks)
            .ToListAsync();
    }

    private static async Task<Dictionary<int, long>> StoredTicksByShard(
        RegistryFixture fixture
    )
    {
        using RegistryContext context = fixture.CreateDbContext();
        return await context
            .Set<DecoyRegistryShardRecord>()
            .ToDictionaryAsync(row => row.ShardId, row => row.UpdatedUtcTicks);
    }

    // A store that records shard reads and can be made to fail.
    internal sealed class CountingStore(IDecoyRegistryStore inner)
        : IDecoyRegistryStore
    {
        public ConcurrentQueue<int[]> ShardReads { get; } = new();

        public bool Fail { get; set; }

        public Task EnsureShardsAsync(CancellationToken cancellationToken) =>
            inner.EnsureShardsAsync(cancellationToken);

        public Task<ImmutableArray<long>> ReadVersionsAsync(
            CancellationToken cancellationToken
        ) =>
            Fail
                ? throw new InvalidOperationException("Store failure.")
                : inner.ReadVersionsAsync(cancellationToken);

        public Task<ImmutableArray<RegistryShard>> ReadShardsAsync(
            IReadOnlyCollection<int> shardIds,
            CancellationToken cancellationToken
        )
        {
            ShardReads.Enqueue([.. shardIds]);
            return inner.ReadShardsAsync(shardIds, cancellationToken);
        }

        public Task<bool> TryUpdateAsync(
            RegistryShard shard,
            long expectedVersion,
            CancellationToken cancellationToken
        ) => inner.TryUpdateAsync(shard, expectedVersion, cancellationToken);
    }

    // A factory for a database that must not be opened.
    private sealed class NoDatabase : IDbContextFactory<RegistryContext>
    {
        public RegistryContext CreateDbContext() =>
            throw new InvalidOperationException("No database.");
    }

    // An empty in-memory registry whose every save fails, counted.
    private sealed class FailingSavesDatabase
        : SaveChangesInterceptor,
            IDbContextFactory<RegistryContext>,
            IDisposable
    {
        private readonly SqliteConnection _connection = new(
            "Data Source=:memory:"
        );
        private readonly DbContextOptions<RegistryContext> _options;
        private int _saves;

        public FailingSavesDatabase()
        {
            _connection.Open();
            _options = new DbContextOptionsBuilder<RegistryContext>()
                .UseSqlite(_connection)
                .AddInterceptors(this)
                .Options;
            using RegistryContext context = CreateDbContext();
            context.Database.EnsureCreated();
        }

        public int Saves => Volatile.Read(ref _saves);

        public RegistryContext CreateDbContext() => new(_options);

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _saves);
            throw new DbUpdateException("Simulated insert race.");
        }

        public void Dispose() => _connection.Dispose();
    }

    // A store whose version list and shard rows the test rewrites, and
    // whose shard read can be made to fail.
    private sealed class RewritingStore(IDecoyRegistryStore inner)
        : IDecoyRegistryStore
    {
        public Func<
            ImmutableArray<long>,
            ImmutableArray<long>
        >? Versions { get; set; }

        public Func<
            ImmutableArray<RegistryShard>,
            ImmutableArray<RegistryShard>
        >? Rows { get; set; }

        public bool FailShards { get; set; }

        public Task EnsureShardsAsync(CancellationToken cancellationToken) =>
            inner.EnsureShardsAsync(cancellationToken);

        public async Task<ImmutableArray<long>> ReadVersionsAsync(
            CancellationToken cancellationToken
        )
        {
            ImmutableArray<long> versions = await inner.ReadVersionsAsync(
                cancellationToken
            );
            return Versions is null ? versions : Versions(versions);
        }

        public async Task<ImmutableArray<RegistryShard>> ReadShardsAsync(
            IReadOnlyCollection<int> shardIds,
            CancellationToken cancellationToken
        )
        {
            if (FailShards)
            {
                throw new InvalidOperationException("Shard read failure.");
            }
            ImmutableArray<RegistryShard> rows = await inner.ReadShardsAsync(
                shardIds,
                cancellationToken
            );
            return Rows is null ? rows : Rows(rows);
        }

        public Task<bool> TryUpdateAsync(
            RegistryShard shard,
            long expectedVersion,
            CancellationToken cancellationToken
        ) => inner.TryUpdateAsync(shard, expectedVersion, cancellationToken);
    }

    private sealed class RefreshClock(TestClock clock) : TimeProvider
    {
        public TaskCompletionSource<(
            ITimer Timer,
            TimeSpan Due,
            TimeSpan Period
        )> Scheduled { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            ITimer timer = clock.CreateTimer(
                callback,
                state,
                Timeout.InfiniteTimeSpan,
                Timeout.InfiniteTimeSpan
            );
            Scheduled.TrySetResult((timer, dueTime, period));
            return timer;
        }
    }

    // registry_reloads measurements by outcome; the registry test classes
    // run in a collection without parallelization, so no other catalog
    // emits meanwhile.
    private sealed class ReloadRecorder : IDisposable
    {
        private readonly MeterListener _listener = new();
        private readonly ConcurrentQueue<string> _outcomes = new();
        private readonly TaskCompletionSource _reloaded = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        public Task Reloaded => _reloaded.Task;

        public ReloadRecorder()
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                // By name: comparing with the static field would read it while
                // DetectionTelemetry is still initializing.
                if (
                    instrument.Meter.Name == "Tasselli.Detection"
                    && instrument.Name == "tasselli.detection.registry_reloads"
                )
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>(
                (_, value, tags, _) =>
                {
                    foreach (KeyValuePair<string, object?> tag in tags)
                    {
                        if (tag.Key == "outcome")
                        {
                            for (int i = 0; i < value; i++)
                            {
                                _outcomes.Enqueue((string)tag.Value!);
                            }
                            if (tag.Value is "reloaded")
                            {
                                _reloaded.TrySetResult();
                            }
                        }
                    }
                }
            );
            _listener.Start();
        }

        public int Count(string outcome) =>
            _outcomes.Count(value => value == outcome);

        public void Clear() => _outcomes.Clear();

        public void Dispose() => _listener.Dispose();
    }
}

// The registry and catalog tests read the process-wide registry_reloads
// counter, so nothing else runs beside them.
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class DecoyRegistryCollection
{
    public const string Name = "Decoy registry";
}

internal sealed class RegistryContext(DbContextOptions<RegistryContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.AddTasselliDecoyRegistryTable();
}

// One registry database (SQLite file or disposable PostgreSQL database), the
// decoy cipher and options shared by every catalog the test creates.
internal sealed class RegistryFixture
    : IDbContextFactory<RegistryContext>,
        IAsyncDisposable
{
    public const string Authority = "registry-tests";

    private readonly DbContextOptions<RegistryContext> _options;
    private readonly bool _postgres;
    private readonly string _path = Path.Combine(
        Path.GetTempPath(),
        "tasselli-registry-" + Guid.NewGuid().ToString("N") + ".db"
    );

    public IOptions<DecoyOptions> Options { get; }

    public DecoyRegistryCipher Cipher { get; }

    public TestClock Clock { get; } = DetectionTestTime.Clock();

    public RegistryFixture(
        TimeSpan? refreshInterval = null,
        bool postgres = false
    )
    {
        _postgres = postgres;
        var builder = new DbContextOptionsBuilder<RegistryContext>();
        if (postgres)
        {
            TestServer.UseConnection(
                builder,
                TestServer.ConnectionString(
                    "tasselli_registry_" + Guid.NewGuid().ToString("N"),
                    pooling: true
                )
            );
        }
        else
        {
            builder.UseSqlite(
                "Data Source=" + _path + ";Pooling=False;Default Timeout=30"
            );
        }
        _options = builder.Options;
        Options = Microsoft.Extensions.Options.Options.Create(
            new DecoyOptions
            {
                Key = DetectionTestTime.Key(40),
                RefreshInterval = refreshInterval ?? TimeSpan.FromSeconds(60),
            }
        );
        Cipher = new DecoyRegistryCipher(Options.Value.Key, []);
        using RegistryContext context = CreateDbContext();
        context.Database.EnsureCreated();
    }

    public RegistryContext CreateDbContext() => new(_options);

    public EfDecoyRegistryStore<RegistryContext> Store() =>
        new(this, Cipher, Clock);

    public DecoyCatalog Catalog(
        IDecoyRegistryStore? store = null,
        IDecoyRegistryCipher? cipher = null,
        IOptions<DecoyOptions>? options = null,
        string authority = Authority
    ) =>
        new(
            store ?? Store(),
            cipher ?? Cipher,
            options ?? Options,
            Microsoft.Extensions.Options.Options.Create(
                new StrongAuthenticationOptions { Authority = authority }
            ),
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions { Authority = authority }
            ),
            NullLogger<DecoyCatalog>.Instance
        );

    public static DecoyEntry Account(
        string placementKey,
        string userId,
        string? login = null
    ) =>
        new(
            Guid.NewGuid(),
            DecoyKind.Account,
            placementKey,
            1,
            DetectionTestTime.Start
        )
        {
            UserId = TestUserIds.Of(userId),
            Login = login ?? userId + "@example.test",
        };

    public static DecoyEntry Credential(
        string placementKey,
        string selector,
        string secret
    ) =>
        new(
            Guid.NewGuid(),
            DecoyKind.Credential,
            placementKey,
            1,
            DetectionTestTime.Start
        )
        {
            CredentialSelector = selector,
            PlantedSecret = secret,
        };

    public RegistryShard Seal(
        int shardId,
        long version,
        IEnumerable<DecoyEntry> entries
    ) =>
        new(
            shardId,
            Cipher.CurrentKeyId,
            Cipher.Encrypt(
                shardId,
                Cipher.CurrentKeyId,
                version,
                RegistryPlaintext.Encode(entries)
            ),
            version
        );

    // The read, decrypt, append, seal at version + 1 and CAS loop a
    // provisioner runs; returns the number of lost races.
    public async Task<int> AppendAsync(
        string placementKey,
        params DecoyEntry[] entries
    )
    {
        EfDecoyRegistryStore<RegistryContext> store = Store();
        await store.EnsureShardsAsync(default);
        int shardId = Cipher.ShardOf(placementKey);
        for (int lost = 0; lost < 1000; lost++)
        {
            RegistryShard row = (
                await store.ReadShardsAsync([shardId], default)
            ).Single();
            ImmutableArray<DecoyEntry> current = RegistryPlaintext.Decode(
                Cipher.Decrypt(
                    row.ShardId,
                    row.KeyId,
                    row.Version,
                    row.Ciphertext
                )
            );
            if (
                await store.TryUpdateAsync(
                    Seal(shardId, row.Version + 1, [.. current, .. entries]),
                    row.Version,
                    default
                )
            )
            {
                return lost;
            }
        }
        throw new InvalidOperationException(DetectionErrors.RegistryConflict);
    }

    public async ValueTask DisposeAsync()
    {
        Cipher.Dispose();
        if (_postgres)
        {
            await using RegistryContext context = CreateDbContext();
            await context.Database.EnsureDeletedAsync();
            return;
        }
        foreach (string file in new[] { _path, _path + "-wal", _path + "-shm" })
        {
            try
            {
                File.Delete(file);
            }
            catch (IOException) { }
        }
    }
}
