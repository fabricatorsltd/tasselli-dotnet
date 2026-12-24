using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// What a pass still does when a chain fails, when pending rows have no entry
// and when a head is gone.
public sealed partial class AuditChainTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AChainThatFailsDoesNotStopTheOthers(bool headToo)
    {
        await using AuditFixture f = await WaitingAsync(3);
        var source = new ScanCountingSource(f.Source)
        {
            Breaks = chain => chain == "Records:t0",
            BreaksHeads = headToo,
        };
        using AuditSealer sealer = Manual(f, source);

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                sealer.SealPendingAsync()
            );

        Assert.Equal("Records:t0", error.Message);
        Assert.Equal(["Records:t0"], await WaitingIdsAsync(f));
    }

    [Fact]
    public async Task AChainListedTwiceIsSealedWithTheOthers()
    {
        await using AuditFixture f = await WaitingAsync(2);
        var source = new ScanCountingSource(f.Source) { ListsTwice = true };
        using AuditSealer sealer = Manual(f, source);

        Assert.Equal(2, await sealer.SealPendingAsync());

        Assert.Empty(await WaitingIdsAsync(f));
    }

    [Fact]
    public async Task AFailedChainIsNamedInTheLogOncePerScanInterval()
    {
        await using AuditFixture f = await WaitingAsync(3);
        var source = new ScanCountingSource(f.Source)
        {
            Breaks = chain => chain != "Records:t2",
            Reason = " v-secret",
        };
        var log = new WarningLogger<AuditSealer>();
        var options = new AuditSealerOptions();
        using AuditSealer sealer = Sealer(f, options, [source], log);
        Task FailAsync() =>
            Assert.ThrowsAsync<InvalidOperationException>(() =>
                sealer.SealPendingAsync()
            );

        await FailAsync();
        await FailAsync();

        // The text of an exception that is not ours can hold a value.
        string[] named =
        [
            "The audit chain Records:t0 failed: InvalidOperationException",
            "The audit chain Records:t1 failed: InvalidOperationException",
        ];
        Assert.Equal(named, log.Errors);

        f.Clock.Advance(options.CheckpointScanInterval);
        await FailAsync();
        Assert.Equal([.. named, .. named], log.Errors);

        // A chain that goes on and fails again is a new failure.
        source.Breaks = _ => false;
        Assert.Equal(2, await sealer.SealPendingAsync());
        await WaitAsync(f, "t0");
        source.Breaks = _ => true;
        await FailAsync();
        Assert.Equal([.. named, .. named, named[0]], log.Errors);
    }

    [Fact]
    public async Task TheHostedSealerLogsWhichChainLostItsHeadAndWhatToDo()
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        await f.AddBatchesAsync("late");
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditChainHeadRecord>().ExecuteDeleteAsync();
        }
        var log = new WarningLogger<AuditSealer>();
        using AuditSealer hosted = Sealer(
            f,
            new AuditSealerOptions
            {
                PollInterval = TimeSpan.FromMilliseconds(10),
                IdleInterval = TimeSpan.FromMilliseconds(10),
            },
            [f.Source],
            log
        );

        await RunAsync(hosted, async timeout =>
        {
            while (log.Errors.Count < 3)
            {
                await Task.Delay(10, timeout);
            }
        });

        string named = Assert.Single(log.Errors, line =>
            line.Contains(Chain, StringComparison.Ordinal)
        );
        Assert.Contains(
            "restore the head row",
            named,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ChainsThatKeepFailingLeaveTheirPlacesToTheOthers()
    {
        await using AuditFixture f = await WaitingAsync(7);
        string[] broken = ["Records:t0", "Records:t1", "Records:t2"];
        var source = new ScanCountingSource(f.Source)
        {
            Breaks = broken.Contains,
        };
        using AuditSealer sealer = Hosted(f, 2, source);

        for (int pass = 0; pass < 4; pass++)
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                sealer.SealPendingAsync()
            );
        }
        Assert.Equal(broken, await WaitingIdsAsync(f));

        // Tried again at every pass, so they go on once they can.
        source.Breaks = _ => false;
        Assert.Equal(2, await sealer.SealPendingAsync());
        Assert.Equal(1, await sealer.SealPendingAsync());
        Assert.Equal(0, await sealer.SealPendingAsync());
    }

    [Fact]
    public async Task APassEndsWhenTheDatabaseNoLongerAnswers()
    {
        await using AuditFixture f = await WaitingAsync(3);
        var source = new ScanCountingSource(f.Source)
        {
            Breaks = _ => true,
            Unreachable = true,
        };
        using AuditSealer sealer = Manual(f, source);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            sealer.SealPendingAsync()
        );

        Assert.Equal((1, 0), (source.Leases, source.Lists));
    }

    [Fact]
    public async Task AFailedChainHoldsUpNeitherTheCheckpointsNorTheMaintenance()
    {
        await using AuditFixture f = await QuietAsync(1);
        await WaitAsync(f, "late");
        var source = new ScanCountingSource(f.Source)
        {
            Breaks = chain => chain == "Records:late",
        };
        var failing = new CountedMaintenance(fails: true);
        var maintenance = new CountedMaintenance(fails: false);
        using var hosted = new AuditSealer(
            [new AuditSealingTarget(source)],
            [failing, maintenance],
            Microsoft.Extensions.Options.Options.Create(
                new AuditSealerOptions
                {
                    PollInterval = TimeSpan.FromMilliseconds(10),
                    IdleInterval = TimeSpan.FromMilliseconds(10),
                }
            ),
            f.Signer,
            [],
            f.Clock,
            NullLogger<AuditSealer>.Instance
        );

        await RunAsync(hosted, async timeout =>
        {
            await PassesAsync(source, 2, timeout);
            Assert.Equal(0, maintenance.Runs);
            f.Clock.Advance(TimeSpan.FromHours(2));
            while (maintenance.Runs == 0)
            {
                await Task.Delay(10, timeout);
            }
        });
        Assert.True(failing.Runs > 0);
        Assert.Equal(["Records:late"], await WaitingIdsAsync(f));
        Assert.Equal(0, await UnsignedAsync(f));
    }

    [Fact]
    public async Task ChainsThatCannotBeSignedDoNotHoldUpTheScan()
    {
        await using AuditFixture f = await QuietAsync(7);
        string[] broken =
        [
            .. Enumerable.Range(0, 4).Select(n => "Records:t" + n),
        ];
        var source = new ScanCountingSource(f.Source)
        {
            Breaks = broken.Contains,
        };
        using AuditSealer sealer = Manual(f, source);

        // Three failures in a row end a page; the next one starts with the
        // chains that did not fail.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            sealer.SealPendingAsync()
        );
        Assert.Equal(3, source.LastCheckpoints);
        Assert.Equal(7, await UnsignedAsync(f));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            sealer.SealPendingAsync()
        );
        Assert.Equal(broken, await UnsignedIdsAsync(f));

        source.Breaks = _ => false;
        await sealer.SealPendingAsync();
        Assert.Equal(0, await UnsignedAsync(f));
    }

    [Fact]
    public async Task PendingRowsWithoutAnEntryTakeNoPlaceOfAPass()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a");
        await f.SealAsync();
        await f.AddBatchesAsync("b");
        Guid settled = (await f.EntriesAsync())[0].Id;
        await using (AuditTestContext db = f.CreateDbContext())
        {
            db.AddRange(
                Enumerable
                    .Range(0, 3)
                    .Select(index => new AuditPendingRecord
                    {
                        // No entry, an entry of another chain, a sealed one.
                        EntryId = index == 0 ? settled : Guid.NewGuid(),
                        ChainId = index == 1 ? Chain : "Records:x" + index,
                        RecordedUtcTicks = index,
                    })
            );
            await db.SaveChangesAsync();
        }
        using AuditSealer sealer = Hosted(f, 1, f.Source);

        Assert.Equal([Chain], await WaitingIdsAsync(f));
        Assert.Equal(1, await sealer.SealPendingAsync());
        Assert.Empty(await WaitingIdsAsync(f));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AHeadIsNotCreatedAgainForAChainWithSealsOrCheckpoints(
        bool retired
    )
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        await f.AddBatchesAsync("late");
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditChainHeadRecord>().ExecuteDeleteAsync();
            Assert.True(await db.Set<AuditCheckpointRecord>().AnyAsync());
            // The seals of a chain retired to its end are gone too.
            _ = retired
                ? await db.Set<AuditSealRecord>().ExecuteDeleteAsync()
                : await db.Set<AuditCheckpointRecord>().ExecuteDeleteAsync();
        }

        InvalidOperationException error =
            await Assert.ThrowsAnyAsync<InvalidOperationException>(() =>
                f.SealAsync()
            );

        Assert.Contains(Chain, error.Message, StringComparison.Ordinal);
        await using AuditTestContext left = f.CreateDbContext();
        Assert.False(await left.Set<AuditChainHeadRecord>().AnyAsync());
        Assert.Equal(
            retired ? 0 : 3,
            await left.Set<AuditSealRecord>().CountAsync()
        );
    }

    [Fact]
    public async Task RejectedPendingRowsAreRemovedPageByPage()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a");
        await using (AuditTestContext db = f.CreateDbContext())
        {
            db.AddRange(
                Enumerable
                    .Range(0, 1001)
                    .Select(_ => new AuditPendingRecord
                    {
                        EntryId = Guid.NewGuid(),
                        ChainId = Chain,
                    })
            );
            await db.SaveChangesAsync();
        }

        Assert.Equal(1001, await Maintenance(f).CleanupPendingAsync());
        Assert.Equal(1, await f.SealAsync());
    }

    [Fact]
    public Task APendingRowOfAnOpenTransactionIsNeverRemoved() =>
        OpenTransactionAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAPendingRowOfAnOpenTransactionIsNeverRemoved() =>
        OpenTransactionAsync(true);

    // The removal waits for the open transaction where readers take locks: a
    // SQL Server database without row versioning, which this one is turned to.
    // It then ends after the commit and has removed the row without an entry
    // only. A removal that never ends fails the test at the limit.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresARemovalThatWaitsForAnOpenTransactionKeepsItsPendingRow()
    {
        await using var f = new AuditFixture(postgres: true);
        await f.InitializeAsync();
        await using (AuditTestContext db = f.CreateDbContext())
        {
            if (TestServer.UsesSqlServer)
            {
                await db.Database.ExecuteSqlRawAsync(
                    "ALTER DATABASE CURRENT SET READ_COMMITTED_SNAPSHOT OFF WITH ROLLBACK IMMEDIATE"
                );
                Microsoft.Data.SqlClient.SqlConnection.ClearAllPools();
            }
        }
        await using (AuditTestContext db = f.CreateDbContext())
        {
            if (TestServer.UsesSqlServer)
            {
                Assert.False(
                    await db
                        .Database.SqlQueryRaw<bool>(
                            "SELECT is_read_committed_snapshot_on AS [Value] FROM sys.databases WHERE name = DB_NAME()"
                        )
                        .SingleAsync()
                );
            }
            db.Add(
                new AuditPendingRecord
                {
                    EntryId = Guid.NewGuid(),
                    ChainId = Chain,
                    RecordedUtcTicks = f.Clock.GetUtcNow().UtcTicks,
                }
            );
            await db.SaveChangesAsync();
        }
        using (f.Scope.RunAs(new AuditActor("job-1", AuditActorKind.Service)))
        {
            await using AuditTestContext slow = f.CreateDbContext();
            await using IDbContextTransaction transaction =
                await slow.Database.BeginTransactionAsync();
            slow.Add(new AuditBatch { Name = "slow" });
            await slow.SaveChangesAsync();
            f.Clock.Advance(TimeSpan.FromDays(30));

            Task<int> removal = Maintenance(f).CleanupPendingAsync();
            await Task.WhenAny(removal, Task.Delay(TimeSpan.FromSeconds(2)));
            await transaction.CommitAsync();
            Assert.Equal(1, await removal.WaitAsync(TimeSpan.FromMinutes(1)));
        }
        Assert.Equal(1, await f.SealAsync());
        Assert.Empty(await WaitingIdsAsync(f));
    }

    private static async Task OpenTransactionAsync(bool postgres)
    {
        await using var f = new AuditFixture(postgres);
        await f.InitializeAsync();
        AuditTrailMaintenance<AuditTestContext> maintenance = Maintenance(f);
        using (f.Scope.RunAs(new AuditActor("job-1", AuditActorKind.Service)))
        {
            await using AuditTestContext slow = f.CreateDbContext();
            await using IDbContextTransaction transaction =
                await slow.Database.BeginTransactionAsync();
            slow.Add(new AuditBatch { Name = "slow" });
            await slow.SaveChangesAsync();
            f.Clock.Advance(TimeSpan.FromDays(30));

            Assert.Equal(0, await maintenance.CleanupPendingAsync());
            await transaction.CommitAsync();
        }
        Assert.Equal(0, await maintenance.CleanupPendingAsync());
        Assert.Equal(1, await f.SealAsync());
    }

    // Chains t0, t1, ... with one pending entry each, the oldest first.
    private static async Task<AuditFixture> WaitingAsync(int chains)
    {
        var f = new AuditFixture(tenants: true);
        await f.InitializeAsync();
        for (int index = 0; index < chains; index++)
        {
            await WaitAsync(f, "t" + index);
        }
        return f;
    }

    private static async Task WaitAsync(AuditFixture f, string tenant)
    {
        f.Clock.Advance(TimeSpan.FromSeconds(1));
        using (f.Scope.RunAs(new AuditActor("job-1", AuditActorKind.Service)))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Add(new AuditBatch { Tenant = tenant, Name = "a" });
            await db.SaveChangesAsync();
        }
    }

    private static Task<IReadOnlyList<string>> WaitingIdsAsync(
        AuditFixture f
    ) => f.Source.ListPendingChainsAsync(100, default);

    private sealed class CountedMaintenance(bool fails) : IAuditMaintenance
    {
        private int _runs;

        public int Runs => Volatile.Read(ref _runs);

        public Task MaintainAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _runs);
            return fails
                ? throw new InvalidOperationException("maintenance")
                : Task.CompletedTask;
        }
    }
}
