using System.Collections.Concurrent;
using System.Data.Common;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

public sealed class ActionLimiterTests
{
    private static readonly DateTimeOffset Start = new(
        2026,
        11,
        19,
        8,
        0,
        0,
        TimeSpan.Zero
    );

    private static readonly ActionLimiterOptions Options = new()
    {
        PartitionKey = [.. Enumerable.Range(1, 32).Select(i => (byte)i)],
    };

    [Fact]
    public async Task ADeadlockVictimsInsertErrorIsNotMaskedByTheSavepointRollback()
    {
        var victim = new DeadlockVictim("action_limits");
        await using var f = new PrimitivesFixture(false, victim.Interceptors);
        await f.InitializeAsync();
        await using PrimitivesContext db = f.CreateDbContext();
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();

        DbUpdateException error = await Assert.ThrowsAsync<DbUpdateException>(
            () =>
                new EfActionLimiter<PrimitivesContext>(
                    db,
                    Options
                ).TryAcquireAsync(
                    [new("recovery.address", "ada", TimeSpan.FromHours(1), 3)],
                    Start
                )
        );

        Assert.IsType<DeadlockVictim.Error>(error.InnerException);
        Assert.Equal(1, victim.Inserts);
    }

    [Fact]
    public async Task RowKeyIsAnHmacOfThePartitionUnderTheHostKey()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        ActionLimitKey key = new(
            "recovery.address",
            "ada@example.com",
            TimeSpan.FromHours(1),
            3
        );
        var other = new ActionLimiterOptions
        {
            PartitionKey = [.. Enumerable.Repeat((byte)7, 32)],
        };

        await AcquireAsync(f, Start, key);
        await using (PrimitivesContext db = f.CreateDbContext())
        {
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            await new EfActionLimiter<PrimitivesContext>(
                db,
                other
            ).TryAcquireAsync([key], Start);
            await transaction.CommitAsync();
        }

        await using PrimitivesContext read = f.CreateDbContext();
        string[] hashes = await read.Set<ActionLimitRecord>()
            .Select(row => row.KeyHash)
            .ToArrayAsync();
        string canonical = string.Join(
            '\0',
            "action-limit",
            key.Name,
            key.Window.Ticks.ToString(CultureInfo.InvariantCulture),
            key.Partition
        );
        Assert.Equal(2, hashes.Distinct().Count());
        Assert.Contains(
            Convert.ToHexStringLower(
                HMACSHA256.HashData(
                    Options.PartitionKey.ToArray(),
                    Encoding.UTF8.GetBytes(canonical)
                )
            ),
            hashes
        );
        Assert.DoesNotContain(
            Tasselli.Authentication.AuthenticationRules.Hash(canonical),
            hashes
        );
        string[] stored = await read.Set<ActionLimitRecord>()
            .Select(row => row.KeyHash + row.Name + row.Events)
            .ToArrayAsync();
        Assert.DoesNotContain(stored, value =>
            value.Contains("ada@example.com", StringComparison.Ordinal)
        );
        Assert.Equal("[action limiter options]", Options.ToString());
        Assert.Equal("[action limit recovery.address]", key.ToString());
    }

    [Fact]
    public async Task PartitionKeyIsRequiredAndValidatedOnStart()
    {
        await using var f = new PrimitivesFixture();
        await using PrimitivesContext db = f.CreateDbContext();
        foreach (
            ActionLimiterOptions invalid in new ActionLimiterOptions[]
            {
                new(),
                new() { PartitionKey = [.. new byte[31]] },
                new() { PartitionKey = default },
            }
        )
        {
            Assert.Throws<OptionsValidationException>(() =>
                new EfActionLimiter<PrimitivesContext>(db, invalid)
            );
        }

        var services = new ServiceCollection();
        services.AddDbContext<PrimitivesContext>(options =>
            options.UseSqlite("Data Source=" + f.Path + ";Pooling=False")
        );
        services.AddTasselliActionLimiter<PrimitivesContext>(options =>
            options.PartitionKey = [.. new byte[16]]
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IOptions<ActionLimiterOptions>>().Value
        );

        var valid = new ServiceCollection();
        valid.AddDbContext<PrimitivesContext>(options =>
            options.UseSqlite("Data Source=" + f.Path + ";Pooling=False")
        );
        valid.AddTasselliActionLimiter<PrimitivesContext>(options =>
            options.PartitionKey = Options.PartitionKey
        );
        await using ServiceProvider ready = valid.BuildServiceProvider();
        await using AsyncServiceScope scope = ready.CreateAsyncScope();
        EfActionLimiter<PrimitivesContext> concrete =
            scope.ServiceProvider.GetRequiredService<
                EfActionLimiter<PrimitivesContext>
            >();
        Assert.Same(
            concrete,
            scope.ServiceProvider.GetRequiredService<IActionLimiter>()
        );
        await f.InitializeAsync();
        Assert.Equal(0, await concrete.PurgeAsync(Start));
    }

    [Fact]
    public async Task SlidingWindowComputesRetryAfterFromTheOldestCountedAcquisition()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        ActionLimitKey key = new(
            "recovery.address",
            "ada@example.com",
            TimeSpan.FromHours(1),
            3
        );

        foreach (int minute in new[] { 0, 10, 20 })
        {
            Assert.True(
                (await AcquireAsync(f, Start.AddMinutes(minute), key)).IsSuccess
            );
        }
        Result denied = await AcquireAsync(f, Start.AddMinutes(30), key);
        RetryAfterError error = Assert.IsType<RetryAfterError>(denied.Error);
        Assert.Equal(ActionLimits.ErrorCode, error.Code);
        Assert.Equal(1800, error.RetryAfterSeconds);
        Assert.DoesNotContain(
            "ada",
            error.Description,
            StringComparison.Ordinal
        );

        Result early = await AcquireAsync(
            f,
            Start.AddMinutes(60).AddTicks(-1),
            key
        );
        Assert.Equal(
            1,
            Assert.IsType<RetryAfterError>(early.Error).RetryAfterSeconds
        );
        Assert.True(
            (await AcquireAsync(f, Start.AddMinutes(60), key)).IsSuccess
        );
        Result next = await AcquireAsync(
            f,
            Start.AddMinutes(61).AddMilliseconds(500),
            key
        );
        Assert.Equal(
            540,
            Assert.IsType<RetryAfterError>(next.Error).RetryAfterSeconds
        );
    }

    [Fact]
    public async Task AnyDeniedKeyRecordsNothingAndReportsTheLongestWait()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        ActionLimitKey actor = new(
            "reset.actor",
            "actor-1",
            TimeSpan.FromDays(1),
            20
        );
        ActionLimitKey hour = new(
            "reset.target",
            "target-1",
            TimeSpan.FromHours(1),
            1
        );
        ActionLimitKey day = new(
            "reset.target",
            "target-1",
            TimeSpan.FromDays(1),
            2
        );

        Assert.True((await AcquireAsync(f, Start, actor, hour, day)).IsSuccess);
        Assert.True(
            (
                await AcquireAsync(f, Start.AddHours(2), actor, hour, day)
            ).IsSuccess
        );
        Result denied = await AcquireAsync(
            f,
            Start.AddHours(2.5),
            actor,
            hour,
            day
        );

        Assert.Equal(
            (int)TimeSpan.FromHours(21.5).TotalSeconds,
            Assert.IsType<RetryAfterError>(denied.Error).RetryAfterSeconds
        );
        Assert.Equal(2, await CountAsync(f, actor, Start.AddHours(2.5)));
        Result single = await AcquireAsync(f, Start.AddHours(2.5), actor);
        Assert.True(single.IsSuccess);
        Assert.Equal(3, await CountAsync(f, actor, Start.AddHours(2.5)));
    }

    // Two denied keys with the same wait: the first in digest order is named.
    [Fact]
    public async Task AnEqualWaitNamesTheFirstDeniedKeyInDigestOrder()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        ActionLimitKey left = new("limit.left", "p", TimeSpan.FromHours(1), 1);
        ActionLimitKey right = new(
            "limit.right",
            "p",
            TimeSpan.FromHours(1),
            1
        );
        string first = new[] { left, right }
            .OrderBy(
                key =>
                    ActionLimitDigest.KeyHash(
                        Options.PartitionKey.AsSpan(),
                        key.Name,
                        key.Window.Ticks,
                        key.Partition
                    ),
                StringComparer.Ordinal
            )
            .First()
            .Name;

        Assert.True((await AcquireAsync(f, Start, left, right)).IsSuccess);
        Result denied = await AcquireAsync(
            f,
            Start.AddMinutes(30),
            right,
            left
        );

        RetryAfterError error = Assert.IsType<RetryAfterError>(denied.Error);
        Assert.Equal(1800, error.RetryAfterSeconds);
        Assert.Equal(
            "Too many attempts for '" + first + "'.",
            error.Description
        );
    }

    [Fact]
    public Task SqliteConcurrentAcquisitionsAdmitExactlyTheLimit() =>
        ConcurrentAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentAcquisitionsAdmitExactlyTheLimit() =>
        ConcurrentAsync(postgres: true);

    [Fact]
    public Task SqliteAPurgeRacingAcquisitionsOfExpiredKeysLosesNone() =>
        PurgeRaceAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAPurgeRacingAcquisitionsOfExpiredKeysLosesNone() =>
        PurgeRaceAsync(postgres: true);

    [Fact]
    public async Task RowsAreLockedInDigestOrderWhateverTheInputOrder()
    {
        var recorder = new LockRecorder();
        await using var f = new PrimitivesFixture(false, recorder);
        await f.InitializeAsync();
        ActionLimitKey[] keys =
        [
            new("a", "p1", TimeSpan.FromHours(1), 10),
            new("b", "p2", TimeSpan.FromHours(1), 10),
            new("c", "p3", TimeSpan.FromHours(1), 10),
            new("c", "p3", TimeSpan.FromDays(1), 10),
        ];

        await AcquireAsync(f, Start, keys);
        string[] first = [.. recorder.Statements];
        recorder.Statements.Clear();
        await AcquireAsync(f, Start.AddMinutes(1), [.. keys.Reverse()]);

        string[] second = [.. recorder.Statements];

        // The first call misses each row and inserts it, which holds it, so
        // every key's lock finishes before the next key's starts.
        Assert.Equal(4, first.Length);
        Assert.Equal(first.Order(StringComparer.Ordinal), first);
        Assert.Equal(4, second.Length);
        Assert.Equal(second.Order(StringComparer.Ordinal), second);
        Assert.Equal(first.Distinct(), second);
    }

    [Fact]
    public async Task LockedRowsAreReadInOneQueryAndWrittenInOneSave()
    {
        var commands = new CommandRecorder();
        var savepoints = new SavepointRecorder();
        await using var f = new PrimitivesFixture(false, commands, savepoints);
        await f.InitializeAsync();
        ActionLimitKey[] keys =
        [
            new("a", "p1", TimeSpan.FromHours(1), 10),
            new("b", "p2", TimeSpan.FromHours(1), 10),
        ];

        // A first acquisition inserts both rows, each under the limiter's
        // own savepoint, and reads nothing back.
        Assert.True((await AcquireAsync(f, Start, keys)).IsSuccess);
        Assert.Equal(0, commands.Selects);
        Assert.Equal(2, savepoints.Created);
        Assert.Equal(0, savepoints.Released);
        commands.Clear();
        savepoints.Clear();

        Assert.True(
            (await AcquireAsync(f, Start.AddMinutes(1), keys)).IsSuccess
        );
        Assert.Equal(1, commands.Selects);
        Assert.Equal(0, savepoints.Created);
        commands.Clear();

        await ReleaseAsync(f, Start.AddMinutes(1), keys);
        Assert.Equal(1, commands.Selects);
        Assert.Equal(0, savepoints.Created);
        Assert.Equal(1, await CountAsync(f, keys[0], Start.AddMinutes(1)));
        Assert.Equal(1, await CountAsync(f, keys[1], Start.AddMinutes(1)));
    }

    [Fact]
    public async Task TheReadOfLockedRowsIgnoresTheHostsCollectionMode()
    {
        var commands = new CommandRecorder();
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        ActionLimitKey[] keys =
        [
            new("a", "p", TimeSpan.FromHours(1), 10),
            new("b", "p", TimeSpan.FromHours(1), 10),
        ];
        await AcquireAsync(f, Start, keys);
        await using var db = new PrimitivesContext(
            new DbContextOptionsBuilder<PrimitivesContext>()
                .UseSqlite("Data Source=" + f.Path + ";Pooling=False", sqlite =>
                    sqlite.UseParameterizedCollectionMode(
                        ParameterTranslationMode.Parameter
                    )
                )
                .AddInterceptors(commands)
                .Options
        );
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();

        Assert.True(
            (
                await new EfActionLimiter<PrimitivesContext>(
                    db,
                    Options
                ).TryAcquireAsync(keys, Start.AddMinutes(1))
            ).IsSuccess
        );

        Assert.Equal(1, commands.Selects);
        Assert.Contains(
            " IN (@",
            commands.LastSelect,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "json_each",
            commands.LastSelect,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task TheCallersContextIsLeftWithoutTrackedLimitRows()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        ActionLimitKey key = new("a", "p", TimeSpan.FromHours(1), 10);
        await AcquireAsync(f, Start, key);
        await using PrimitivesContext db = f.CreateDbContext();
        // A row the caller already tracks is written by its own statement.
        ActionLimitRecord tracked = await db.Set<ActionLimitRecord>()
            .SingleAsync();
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();
        var limiter = new EfActionLimiter<PrimitivesContext>(db, Options);

        Assert.True(
            (
                await limiter.TryAcquireAsync([key], Start.AddMinutes(1))
            ).IsSuccess
        );
        await limiter.ReleaseAsync([key], Start.AddMinutes(1), default);
        Assert.True(
            (
                await limiter.TryAcquireAsync(
                    [key, new("b", "p", TimeSpan.FromHours(1), 10)],
                    Start.AddMinutes(2)
                )
            ).IsSuccess
        );
        await transaction.CommitAsync();

        Assert.False(db.ChangeTracker.HasChanges());
        Assert.Same(tracked, Assert.Single(db.ChangeTracker.Entries()).Entity);
        Assert.Equal(2, await CountAsync(f, key, Start.AddMinutes(2)));
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresOppositeKeyOrdersDoNotDeadlock()
    {
        await using var f = new PrimitivesFixture(postgres: true);
        await f.InitializeAsync();
        ActionLimitKey a = new("a", "p", TimeSpan.FromHours(1), 1000);
        ActionLimitKey b = new("b", "p", TimeSpan.FromHours(1), 1000);

        Result[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 24)
                .Select(i =>
                    Task.Run(() =>
                        i % 2 == 0
                            ? AcquireAsync(f, Start, a, b)
                            : AcquireAsync(f, Start, b, a)
                    )
                )
        );

        Assert.All(results, value => Assert.True(value.IsSuccess));
        Assert.Equal(24, await CountAsync(f, a, Start));
        Assert.Equal(24, await CountAsync(f, b, Start));
    }

    // Concurrent acquisitions of separate and of shared rows, every row
    // existing beforehand: all succeed and none is lost.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresConcurrentAcquisitionsOfExistingRowsAllCount()
    {
        await using var f = new PrimitivesFixture(postgres: true);
        await f.InitializeAsync();
        ActionLimitKey[][] pairs =
        [
            .. Enumerable
                .Range(0, 24)
                .Select(i =>
                    new ActionLimitKey[]
                    {
                        new("a", "p" + i, TimeSpan.FromHours(1), 1000),
                        new("b", "p" + i, TimeSpan.FromHours(1), 1000),
                    }
                ),
        ];
        foreach (ActionLimitKey[] pair in pairs)
        {
            Assert.True((await AcquireAsync(f, Start, pair)).IsSuccess);
        }

        // Bounded: the other tests of the run share the server's connections.
        var results = new ConcurrentBag<Result>();
        await Parallel.ForEachAsync(
            Enumerable.Range(0, 4).SelectMany(_ => pairs),
            new ParallelOptions { MaxDegreeOfParallelism = 32 },
            async (pair, _) => results.Add(await AcquireAsync(f, Start, pair))
        );

        Assert.Equal(96, results.Count);
        Assert.All(results, value => Assert.True(value.IsSuccess));
        // Five acquisitions of each of the 24 partitions, per name.
        Assert.Equal(120, await CountAsync(f, pairs[0][0], Start));
        Assert.Equal(120, await CountAsync(f, pairs[0][1], Start));
    }

    [Fact]
    public async Task KeysAndTransactionAreBounded()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        ActionLimitKey valid = new("intent", "p", TimeSpan.FromHours(1), 3);
        ActionLimitKey[] invalid =
        [
            valid with
            {
                Name = "",
            },
            valid with
            {
                Name = "Upper",
            },
            valid with
            {
                Name = "intent\n",
            },
            valid with
            {
                Name = new string('n', 65),
            },
            valid with
            {
                Partition = "",
            },
            valid with
            {
                Partition = new string('p', 257),
            },
            valid with
            {
                Partition = "line\nbreak",
            },
            valid with
            {
                Window = TimeSpan.FromMilliseconds(999),
            },
            valid with
            {
                Window = TimeSpan.FromDays(367),
            },
            valid with
            {
                Max = 0,
            },
            valid with
            {
                Max = 1001,
            },
        ];

        foreach (ActionLimitKey key in invalid)
        {
            await Assert.ThrowsAsync<ArgumentException>(() =>
                AcquireAsync(f, Start, key)
            );
        }
        await Assert.ThrowsAsync<ArgumentException>(() =>
            AcquireAsync(f, Start, valid, valid)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            AcquireAsync(
                f,
                Start,
                [
                    .. Enumerable
                        .Range(0, 9)
                        .Select(i => valid with { Partition = "p" + i }),
                ]
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            AcquireAsync(f, Start)
        );
        Assert.True(
            (
                await AcquireAsync(
                    f,
                    Start,
                    valid with
                    {
                        Name = new string('n', 64),
                    },
                    valid with
                    {
                        Partition = new string('p', 256),
                    }
                )
            ).IsSuccess
        );
        await using PrimitivesContext db = f.CreateDbContext();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new EfActionLimiter<PrimitivesContext>(db, Options).TryAcquireAsync(
                [valid],
                Start
            )
        );
        string[] stored = await db.Set<ActionLimitRecord>()
            .Select(row => row.KeyHash + row.Name + row.Events)
            .ToArrayAsync();
        Assert.DoesNotContain(stored, value =>
            value.Contains(new string('p', 256), StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task PendingChangesOnTheContextAreRejected()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        await using PrimitivesContext db = f.CreateDbContext();
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();
        db.Add(
            new ActionLimitRecord
            {
                KeyHash = new string('0', 64),
                Name = "other",
            }
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new EfActionLimiter<PrimitivesContext>(db, Options).TryAcquireAsync(
                [new("a", "p", TimeSpan.FromHours(1), 3)],
                Start
            )
        );
    }

    [Fact]
    public async Task PurgeDeletesOnlyRowsOutsideTheirWindow()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        ActionLimitKey hour = new("a", "p", TimeSpan.FromHours(1), 3);
        ActionLimitKey day = new("b", "p", TimeSpan.FromDays(1), 3);
        await AcquireAsync(f, Start, hour, day);

        await using PrimitivesContext db = f.CreateDbContext();
        var limiter = new EfActionLimiter<PrimitivesContext>(db, Options);
        Assert.Equal(0, await limiter.PurgeAsync(Start.AddMinutes(59)));
        Assert.Equal(1, await limiter.PurgeAsync(Start.AddHours(1)));
        Assert.Equal(1, await db.Set<ActionLimitRecord>().CountAsync());
    }

    [Fact]
    public async Task APurgeRunsInBatchesAndACancellationKeepsThoseDone()
    {
        var commands = new StoreCommands();
        await using var f = new PrimitivesFixture(interceptors: [commands]);
        await f.InitializeAsync();
        await AcquireAsync(
            f,
            Start,
            [
                .. Enumerable
                    .Range(0, 6)
                    .Select(i => new ActionLimitKey(
                        "a",
                        "p" + i,
                        TimeSpan.FromHours(1),
                        3
                    )),
                new("b", "p", TimeSpan.FromDays(1), 3),
            ]
        );
        await using PrimitivesContext db = f.CreateDbContext();
        var limiter = new EfActionLimiter<PrimitivesContext>(db, Options)
        {
            PurgeBatchSize = 2,
        };
        commands.Clear();
        using var stop = new CancellationTokenSource();
        commands.After = text =>
        {
            if (text.StartsWith("DELETE", StringComparison.Ordinal))
            {
                stop.Cancel();
            }
        };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            limiter.PurgeAsync(Start.AddHours(1), stop.Token)
        );
        commands.After = null;
        Assert.Equal(6, await db.Set<ActionLimitRecord>().CountAsync());

        // Two full batches and a partial one, one statement per row.
        commands.Clear();
        Assert.Equal(5, await limiter.PurgeAsync(Start.AddHours(1)));
        Assert.Equal(3, commands.Of("SELECT", "action_limits"));
        Assert.Equal(5, commands.Of("DELETE", "action_limits"));
        Assert.Equal(1, await db.Set<ActionLimitRecord>().CountAsync());

        // Nothing left to delete, so nothing is deleted.
        commands.Clear();
        Assert.Equal(0, await limiter.PurgeAsync(Start.AddHours(1)));
        Assert.Equal(1, commands.Count);
    }

    [Fact]
    public async Task AReleaseValidatesItsKeysAndSkipsAKeyWithoutARow()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        await using PrimitivesContext db = f.CreateDbContext();
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();
        var limiter = new EfActionLimiter<PrimitivesContext>(db, Options);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            limiter.ReleaseAsync([], Start, default)
        );
        await limiter.ReleaseAsync(
            [new("a", "p", TimeSpan.FromHours(1), 3)],
            Start,
            default
        );
        Assert.Equal(0, await db.Set<ActionLimitRecord>().CountAsync());
    }

    // A release of an acquisition the row no longer holds leaves the row,
    // and its expiry, as they are.
    [Fact]
    public async Task AReleaseOfAnAcquisitionNotHeldChangesNothing()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        ActionLimitKey key = new("a", "p", TimeSpan.FromHours(1), 3);
        await AcquireAsync(f, Start, key);
        await ReleaseAsync(f, Start, key);
        await using (PrimitivesContext db = f.CreateDbContext())
        {
            ActionLimitRecord released = await db.Set<ActionLimitRecord>()
                .AsNoTracking()
                .SingleAsync();
            Assert.Equal("", released.Events);
            Assert.Equal(Start.UtcTicks, released.ExpiresUtcTicks);
        }

        await ReleaseAsync(f, Start.AddMinutes(5), key);

        await using PrimitivesContext read = f.CreateDbContext();
        Assert.Equal(
            Start.UtcTicks,
            (
                await read.Set<ActionLimitRecord>().AsNoTracking().SingleAsync()
            ).ExpiresUtcTicks
        );
    }

    [Fact]
    public async Task ARowThatCannotBeWrittenEndsTheAcquisition()
    {
        await using var f = new PrimitivesFixture();
        await f.InitializeAsync();
        await using PrimitivesContext db = f.CreateDbContext();
        await db.Database.ExecuteSqlRawAsync(
            "CREATE TRIGGER no_limit BEFORE INSERT ON action_limits "
                + "BEGIN SELECT RAISE(ABORT, 'no row'); END"
        );
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                new EfActionLimiter<PrimitivesContext>(
                    db,
                    Options
                ).TryAcquireAsync(
                    [new("a", "p", TimeSpan.FromHours(1), 3)],
                    Start
                )
            );

        Assert.Equal("Action limit row is unavailable.", error.Message);
    }

    [Fact]
    public async Task ARowThatCannotBeWrittenIsLockedExactlyThreeTimes()
    {
        var recorder = new LockRecorder();
        await using var f = new PrimitivesFixture(false, recorder);
        await f.InitializeAsync();
        await using PrimitivesContext db = f.CreateDbContext();
        await db.Database.ExecuteSqlRawAsync(
            "CREATE TRIGGER no_limit BEFORE INSERT ON action_limits "
                + "BEGIN SELECT RAISE(ABORT, 'no row'); END"
        );
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new EfActionLimiter<PrimitivesContext>(db, Options).TryAcquireAsync(
                [new("a", "p", TimeSpan.FromHours(1), 3)],
                Start
            )
        );

        Assert.Equal(3, recorder.Statements.Count);
    }

    // The attempt limiter refuses invalid keys before it opens a context or
    // a transaction for them.
    [Fact]
    public async Task TheAttemptLimiterRefusesInvalidKeysBeforeOpeningAContext()
    {
        var limiter = new EfAuthenticationAttemptLimiter<PrimitivesContext>(
            new NoContexts(),
            Options
        );
        ActionLimitKey key = new("a", "p", TimeSpan.FromHours(1), 3);
        ActionLimitKey[][] invalid =
        [
            [],
            [key, key],
        ];

        foreach (ActionLimitKey[] keys in invalid)
        {
            await Assert.ThrowsAsync<ArgumentException>("keys", () =>
                limiter.TryAcquireAsync(keys, Start, default)
            );
            await Assert.ThrowsAsync<ArgumentException>("keys", () =>
                limiter.ReleaseAsync(keys, Start, default)
            );
        }
    }

    [Fact]
    public async Task ACommittedLimitCountsAnActionThatFailsLater()
    {
        await using var f = new PrimitivesFixture(false);
        await f.InitializeAsync();
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<PrimitivesContext>>(f);
        services.AddTasselliActionLimiter<PrimitivesContext>(options =>
            options.PartitionKey = Options.PartitionKey
        );
        services.AddTasselliCommittedActionLimiter<PrimitivesContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        ICommittedActionLimiter limiter =
            scope.ServiceProvider.GetRequiredService<ICommittedActionLimiter>();
        ActionLimitKey key = new("coupon", "p", TimeSpan.FromHours(1), 1);

        // No transaction of the caller: nothing it does takes this back.
        Assert.True((await limiter.TryAcquireAsync([key], Start)).IsSuccess);
        Assert.Equal(1, await CountAsync(f, key, Start));
        Assert.Equal(
            ActionLimits.ErrorCode,
            (await limiter.TryAcquireAsync([key], Start)).Error.Code
        );

        await limiter.ReleaseAsync([key], Start);

        Assert.Equal(0, await CountAsync(f, key, Start));
    }

    [Fact]
    public async Task ACommittedLimiterWithoutAPartitionKeyStopsTheStart()
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            null
        );
        builder.Services.AddTasselliCommittedActionLimiter<PrimitivesContext>();
        using IHost host = builder.Build();

        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync()
            );

        Assert.Contains(
            "AddTasselliActionLimiter",
            error.Message,
            StringComparison.Ordinal
        );
    }

    private static async Task ConcurrentAsync(bool postgres)
    {
        await using var f = new PrimitivesFixture(postgres);
        await f.InitializeAsync();
        ActionLimitKey key = new(
            "intent.address",
            "user@example.com",
            TimeSpan.FromHours(1),
            5
        );

        Result[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 16)
                .Select(_ => Task.Run(() => AcquireAsync(f, Start, key)))
        );

        Assert.Equal(5, results.Count(value => value.IsSuccess));
        Assert.All(results.Where(value => value.IsFailure), value =>
            Assert.Equal(
                3600,
                Assert.IsType<RetryAfterError>(value.Error).RetryAfterSeconds
            )
        );
        Assert.Equal(5, await CountAsync(f, key, Start));
    }

    // Every key has an expired row. An acquisition renews it before the purge
    // deletes it, or inserts it again after: either way it counts.
    private static async Task PurgeRaceAsync(bool postgres)
    {
        await using var f = new PrimitivesFixture(postgres);
        await f.InitializeAsync();
        ActionLimitKey[] keys =
        [
            .. Enumerable
                .Range(0, 8)
                .Select(i => new ActionLimitKey(
                    "a",
                    "p" + i,
                    TimeSpan.FromHours(1),
                    3
                )),
        ];
        await AcquireAsync(f, Start, keys);
        DateTimeOffset later = Start.AddHours(2);

        Task<int> purge = Task.Run(async () =>
        {
            int deleted = 0;
            for (int pass = 0; pass < 5; pass++)
            {
                await using PrimitivesContext db = f.CreateDbContext();
                deleted += await new EfActionLimiter<PrimitivesContext>(
                    db,
                    Options
                ).PurgeAsync(later);
            }
            return deleted;
        });
        // Bounded: the other tests of the run share the server's connections.
        var admitted = new ConcurrentBag<ActionLimitKey>();
        await Parallel.ForEachAsync(
            Enumerable.Range(0, 6).SelectMany(_ => keys),
            new ParallelOptions { MaxDegreeOfParallelism = 32 },
            async (key, _) =>
            {
                if ((await AcquireAsync(f, later, key)).IsSuccess)
                {
                    admitted.Add(key);
                }
            }
        );

        Assert.InRange(await purge, 0, keys.Length);
        Assert.All(keys, key =>
            Assert.Equal(3, admitted.Count(value => value == key))
        );
        Assert.Equal(24, await CountAsync(f, keys[0], later));
    }

    private static async Task<Result> AcquireAsync(
        PrimitivesFixture fixture,
        DateTimeOffset now,
        params ActionLimitKey[] keys
    )
    {
        await using PrimitivesContext db = fixture.CreateDbContext();
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();
        Result result = await new EfActionLimiter<PrimitivesContext>(
            db,
            Options
        ).TryAcquireAsync(keys, now);
        await transaction.CommitAsync();
        return result;
    }

    private static async Task ReleaseAsync(
        PrimitivesFixture fixture,
        DateTimeOffset acquiredAt,
        params ActionLimitKey[] keys
    )
    {
        await using PrimitivesContext db = fixture.CreateDbContext();
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();
        await new EfActionLimiter<PrimitivesContext>(db, Options).ReleaseAsync(
            keys,
            acquiredAt,
            default
        );
        await transaction.CommitAsync();
    }

    private static async Task<int> CountAsync(
        PrimitivesFixture fixture,
        ActionLimitKey key,
        DateTimeOffset now
    )
    {
        await using PrimitivesContext db = fixture.CreateDbContext();
        string[] rows = await db.Set<ActionLimitRecord>()
            .Where(row =>
                row.Name == key.Name && row.WindowTicks == key.Window.Ticks
            )
            .Select(row => row.Events)
            .ToArrayAsync();
        long start = (now - key.Window).UtcTicks;
        return rows.Sum(events =>
            events.Length == 0
                ? 0
                : events
                    .Split(',')
                    .Count(value =>
                        long.Parse(value, CultureInfo.InvariantCulture) > start
                    )
        );
    }

    private sealed class LockRecorder : DbCommandInterceptor
    {
        public List<string> Statements { get; } = [];

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            string text = command.CommandText.TrimStart();
            if (
                text.Contains("action_limits", StringComparison.Ordinal)
                && text.StartsWith("UPDATE", StringComparison.Ordinal)
                && !text.Contains("Events", StringComparison.Ordinal)
            )
            {
                Statements.Add((string)command.Parameters[0].Value!);
            }
            return base.NonQueryExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }
    }

    private sealed class CommandRecorder : DbCommandInterceptor
    {
        private int _selects;

        public int Selects => _selects;

        public string LastSelect { get; private set; } = "";

        public void Clear() => _selects = 0;

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            string text = command.CommandText.TrimStart();
            if (
                text.StartsWith("SELECT", StringComparison.Ordinal)
                && text.Contains("action_limits", StringComparison.Ordinal)
            )
            {
                Interlocked.Increment(ref _selects);
                LastSelect = text;
            }
            return base.ReaderExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }
    }

    private sealed class SavepointRecorder : DbTransactionInterceptor
    {
        private int _created;
        private int _released;

        public int Created => _created;

        public int Released => _released;

        public void Clear()
        {
            _created = 0;
            _released = 0;
        }

        public override ValueTask<InterceptionResult> CreatingSavepointAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _created);
            return base.CreatingSavepointAsync(
                transaction,
                eventData,
                result,
                cancellationToken
            );
        }

        public override ValueTask<InterceptionResult> ReleasingSavepointAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _released);
            return base.ReleasingSavepointAsync(
                transaction,
                eventData,
                result,
                cancellationToken
            );
        }
    }

    private sealed class NoContexts : IDbContextFactory<PrimitivesContext>
    {
        public PrimitivesContext CreateDbContext() =>
            throw new InvalidOperationException("No context was expected.");
    }
}
