using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

public sealed partial class AuditChainTests
{
    private const string Chain = "Records:default";

    private static readonly string Genesis = AuditHashes.Genesis(Chain);

    private static readonly AsyncLocal<bool> CountsFailures = new();

    [Fact]
    [Trait("Platform", "true")]
    public Task SealedChainVerifiesWithCheckpoints() =>
        SealedChainVerifies(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresSealedChainVerifiesWithCheckpoints() =>
        SealedChainVerifies(true);

    [Fact]
    public Task EveryTamperingIsDetected() => TamperingIsDetected(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresEveryTamperingIsDetected() => TamperingIsDetected(true);

    [Fact]
    public async Task EditBeforeSealingIsSealedAsContentMismatchAndTheChainContinues()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        List<Guid> ids = await f.AddBatchesAsync("a", "b", "c");
        Guid edited = (await f.EntriesAsync())[1].Id;
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditEntryRecord>()
                .Where(row => row.Id == edited)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.DisplayName, "Mallory")
                );
        }
        Assert.Equal(3, await f.SealAsync());
        await using (AuditTestContext db = f.CreateDbContext())
        {
            AuditSealRecord seal = await db.Set<AuditSealRecord>()
                .SingleAsync(row => row.EntryId == edited);
            AuditEntryRecord entry = await db.Set<AuditEntryRecord>()
                .SingleAsync(row => row.Id == edited);
            Assert.Equal(AuditSealStatus.ContentMismatch, seal.Status);
            Assert.NotEqual(entry.ContentHash, seal.ContentHash);
            Assert.Equal(entry.ToContent().ComputeHash(), seal.ContentHash);
        }
        AuditVerificationReport report = await f.VerifyAsync();
        AuditVerificationIssue issue = Assert.Single(report.Issues);
        Assert.Equal(AuditVerificationIssueKind.ContentMismatch, issue.Kind);
        Assert.Equal(2, issue.Sequence);
        Assert.Equal(3, report.LastSequence);
        Assert.Single(ids.Skip(1).Take(1));
    }

    [Fact]
    public async Task BogusPendingRowsNeverStallTheSealerAndAreCleanedUp()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a");
        Assert.Equal(1, await f.SealAsync());
        await f.AddBatchesAsync("b", "c");
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        long early = AuditFixture.Start.UtcTicks - 1;
        await using (AuditTestContext db = f.CreateDbContext())
        {
            Guid moved = entries[1].Id;
            await db.Set<AuditPendingRecord>()
                .Where(row => row.EntryId == moved)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ChainId, "Records:other")
                );
            db.AddRange(
                new AuditPendingRecord
                {
                    EntryId = Guid.NewGuid(),
                    ChainId = "Records:default",
                    RecordedUtcTicks = early,
                },
                new AuditPendingRecord
                {
                    EntryId = entries[0].Id,
                    ChainId = "Records:default",
                    RecordedUtcTicks = early,
                }
            );
            await db.SaveChangesAsync();
        }
        Assert.Equal(1, await f.SealAsync());
        Assert.Equal(0, await f.SealAsync("Records:other"));
        AuditVerificationReport report = await f.VerifyAsync();
        AuditFixture.Consistent(report);
        Assert.Equal(2, report.LastSequence);

        f.Clock.Advance(TimeSpan.FromHours(2));
        AuditTrailMaintenance<AuditTestContext> maintenance = Maintenance(f);
        // The commit already dropped the duplicate row of the sealed entry.
        Assert.Equal(2, await maintenance.CleanupPendingAsync());
        Assert.Equal(1, await maintenance.RequeueOrphansAsync());
        Assert.Equal(1, await f.SealAsync());
        await using (AuditTestContext db = f.CreateDbContext())
        {
            Assert.False(await db.Set<AuditPendingRecord>().AnyAsync());
        }
        // Signed at the head, by the seal or now: nothing was refused.
        await f.SignHeadAsync();
        AuditVerificationReport signed = await f.VerifyAsync();
        Assert.True(signed.IsValid, string.Join(",", signed.Issues));
        Assert.Equal(0, signed.UnsignedTail);
    }

    [Fact]
    public async Task LateCommittedEntryWithAnEarlierTimeIsSealedOnceAfterwards()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("later");
        Assert.Equal(1, await f.SealAsync());
        f.Clock.Advance(TimeSpan.FromSeconds(-30));
        await f.AddBatchesAsync("earlier");
        Assert.Equal(1, await f.SealAsync());
        Assert.Equal(0, await f.SealAsync());
        await using (AuditTestContext db = f.CreateDbContext())
        {
            Assert.Equal(
                [1L, 2L],
                await db.Set<AuditSealRecord>()
                    .OrderBy(row => row.Sequence)
                    .Select(row => row.Sequence)
                    .ToListAsync()
            );
        }
        AuditFixture.Consistent(await f.VerifyAsync());
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresLongTransactionCommittingAfterLaterOnesIsSealedOnce()
    {
        await using var f = new AuditFixture(postgres: true);
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext slow = f.CreateDbContext();
            await using IDbContextTransaction transaction =
                await slow.Database.BeginTransactionAsync();
            slow.Add(new AuditBatch { Name = "slow" });
            await slow.SaveChangesAsync();
            f.Clock.Advance(TimeSpan.FromSeconds(1));
            await f.AddBatchesAsync("fast-1", "fast-2");
            Assert.Equal(2, await f.SealAsync());
            await transaction.CommitAsync();
        }
        Assert.Equal(1, await f.SealAsync());
        await f.SignHeadAsync();
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.True(report.IsValid, string.Join(",", report.Issues));
        Assert.Equal(3, report.EntriesChecked);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresRacingSealersKeepTheChainDense()
    {
        await using var f = new AuditFixture(
            postgres: true,
            checkpointEvery: 7
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync([
            .. Enumerable.Range(0, 60).Select(i => "b" + i),
        ]);
        var settings = new AuditSealerSettings
        {
            BatchSize = 5,
            CheckpointEvery = 7,
        };
        long[] sealedCounts = await Task.WhenAll(
            Enumerable
                .Range(0, 4)
                .Select(i =>
                    Task.Run(async () =>
                    {
                        long total = 0;
                        var sealer = new AuditChainSealer(
                            settings,
                            f.Signer,
                            [],
                            f.Clock
                        );
                        var source = new EfRecordsChainSource<AuditTestContext>(
                            f
                        );
                        for (int pass = 0; pass < 40; pass++)
                        {
                            total += await sealer.SealAsync(
                                source,
                                "Records:default",
                                "owner-" + i,
                                CancellationToken.None
                            );
                        }
                        return total;
                    })
                )
        );
        while (await f.SealAsync() > 0) { }
        await using (AuditTestContext db = f.CreateDbContext())
        {
            List<long> sequences = await db.Set<AuditSealRecord>()
                .OrderBy(row => row.Sequence)
                .Select(row => row.Sequence)
                .ToListAsync();
            Assert.Equal(
                Enumerable.Range(1, 60).Select(i => (long)i),
                sequences
            );
            Assert.False(await db.Set<AuditPendingRecord>().AnyAsync());
        }
        Assert.True(sealedCounts.Sum() <= 60);
        await f.SignHeadAsync();
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.True(report.IsValid, string.Join(",", report.Issues));
        Assert.True(report.CheckpointsVerified >= 1);
    }

    [Fact]
    public async Task OrphanedEntriesAreCountedAndRequeued()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b");
        await using (AuditTestContext db = f.CreateDbContext())
        {
            Guid first = (await f.EntriesAsync())[0].Id;
            await db.Set<AuditPendingRecord>()
                .Where(row => row.EntryId == first)
                .ExecuteDeleteAsync();
        }
        Assert.Equal(1, await f.SealAsync());
        AuditTrailMaintenance<AuditTestContext> maintenance = Maintenance(f);
        Assert.Equal(0, await maintenance.CountOrphansAsync(default));
        f.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(1, await maintenance.CountOrphansAsync(default));
        Assert.Equal(1, await maintenance.RequeueOrphansAsync());
        Assert.Equal(1, await f.SealAsync());
        Assert.Equal(0, await maintenance.CountOrphansAsync(default));
        Assert.True((await f.VerifyAsync()).IsValid);
    }

    [Fact]
    public async Task MaintenanceReportsOrphansAndRejectedPendingRows()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c");
        var logger =
            new WarningLogger<AuditTrailMaintenance<AuditTestContext>>();
        var maintenance = new AuditTrailMaintenance<AuditTestContext>(
            new AuditSealerContextFactory<AuditTestContext>(f, true),
            f,
            Microsoft.Extensions.Options.Options.Create(
                new AuditSealerOptions()
            ),
            f.Clock,
            logger
        );
        // Nothing is old enough yet.
        await maintenance.MaintainAsync(default);
        Assert.Empty(logger.Warnings);

        List<AuditEntryRecord> entries = await f.EntriesAsync();
        await using (AuditTestContext db = f.CreateDbContext())
        {
            Guid[] lost = [entries[0].Id, entries[1].Id];
            await db.Set<AuditPendingRecord>()
                .Where(row => lost.Contains(row.EntryId))
                .ExecuteDeleteAsync();
            long now = f.Clock.GetUtcNow().UtcTicks;
            db.AddRange(
                Enumerable
                    .Range(0, 3)
                    .Select(_ => new AuditPendingRecord
                    {
                        EntryId = Guid.NewGuid(),
                        ChainId = "Records:default",
                        RecordedUtcTicks = now,
                    })
            );
            await db.SaveChangesAsync();
        }
        var measured = new ConcurrentQueue<(string Name, long Value)>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (
                instrument.Name
                is "tasselli.audit.orphan_entries"
                    or "tasselli.audit.pending_rejected"
            )
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, value, tags, state) =>
                measured.Enqueue((instrument.Name, value))
        );
        listener.Start();

        f.Clock.Advance(TimeSpan.FromHours(2));
        await maintenance.MaintainAsync(default);
        Assert.Equal(
            [
                "2 audit entries have neither a seal nor a pending row.",
                "3 audit pending rows matched no entry and were removed.",
            ],
            logger.Warnings
        );
        // Tests run in parallel: other measurements may show up too.
        Assert.Contains(("tasselli.audit.orphan_entries", 2L), measured);
        Assert.Contains(("tasselli.audit.pending_rejected", 3L), measured);
    }

    [Fact]
    public async Task ARequeueThatLosesTheRaceOnAFullPageReadsTheOrphansAgain()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.AddRange(
                Enumerable
                    .Range(0, 500)
                    .Select(i => new AuditBatch { Name = "b" + i })
            );
            await db.SaveChangesAsync();
        }
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditPendingRecord>().ExecuteDeleteAsync();
        }
        f.Clock.Advance(TimeSpan.FromHours(2));
        var maintenance = new AuditTrailMaintenance<AuditTestContext>(
            new AuditSealerContextFactory<AuditTestContext>(f, true),
            new PooledDbContextFactory<AuditTestContext>(
                new DbContextOptionsBuilder<AuditTestContext>()
                    .UseSqlite(
                        "Data Source="
                            + f.Path
                            + ";Pooling=False;Default Timeout=30"
                    )
                    .UseTasselliAuditTrail(f.Services)
                    .AddInterceptors(new LostRace())
                    .Options
            ),
            Microsoft.Extensions.Options.Options.Create(
                new AuditSealerOptions()
            ),
            f.Clock,
            Microsoft
                .Extensions
                .Logging
                .Abstractions
                .NullLogger<AuditTrailMaintenance<AuditTestContext>>
                .Instance
        );
        Assert.Equal(500, await maintenance.RequeueOrphansAsync());
        Assert.Equal(0, await maintenance.CountOrphansAsync(default));
    }

    [Fact]
    public async Task TheHostedSealerMaintainsOrphanAgeAfterItsStartThenPerInterval()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var opened = new CountingFactory(f);
        var maintenance = new ScriptedMaintenance();
        using var hosted = new AuditSealer(
            [
                new AuditSealingTarget(
                    new EfRecordsChainSource<AuditTestContext>(opened)
                ),
            ],
            [maintenance],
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
            Microsoft
                .Extensions
                .Logging
                .Abstractions
                .NullLogger<AuditSealer>
                .Instance
        );
        await hosted.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(2)
            );
            // A pass without work opens one context once the first scan ran:
            // three more opens mean whole passes, maintenance check included,
            // ran in between.
            while (opened.Opened < 3)
            {
                await Task.Delay(10, timeout.Token);
            }
            Assert.Equal(0, maintenance.Calls);
            f.Clock.Advance(new AuditSealerOptions().OrphanAge);
            while (maintenance.Calls < 1)
            {
                await Task.Delay(10, timeout.Token);
            }
            int seen = opened.Opened;
            while (opened.Opened < seen + 3)
            {
                await Task.Delay(10, timeout.Token);
            }
            Assert.Equal(1, maintenance.Calls);
        }
        finally
        {
            await hosted.StopAsync(default);
        }
    }

    [Fact]
    public async Task ASealerReadsTheCheckpointOnlyWhenOneIsDue()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var counting = new ScanCountingSource(f.Source);
        AuditChainSealer sealer = f.Sealer();
        const string chain = "Records:default";

        // The first seal signs the first checkpoint: it reads both.
        await f.AddBatchesAsync("a");
        Assert.Equal(
            1,
            await sealer.SealAsync(counting, chain, "sealer-a", 0, default)
        );
        Assert.Equal(1, counting.Heads);
        Assert.Equal(1, counting.LastCheckpoints);
        Assert.Equal(
            1,
            (await f.Source.LastCheckpointAsync(chain, default))!.Sequence
        );

        // Two more entries stay under CheckpointEvery (3): nothing is read.
        await f.AddBatchesAsync("b");
        Assert.Equal(
            1,
            await sealer.SealAsync(counting, chain, "sealer-a", 0, default)
        );
        Assert.Equal(1, counting.Heads);
        Assert.Equal(1, counting.LastCheckpoints);

        // The count is reached: due, so both are read and a checkpoint signed.
        await f.AddBatchesAsync("c", "d");
        Assert.Equal(
            2,
            await sealer.SealAsync(counting, chain, "sealer-a", 0, default)
        );
        Assert.Equal(
            4,
            (await f.Source.LastCheckpointAsync(chain, default))!.Sequence
        );

        // An idle scan reads both: it finds a checkpoint deleted since.
        int heads = counting.Heads;
        int checkpoints = counting.LastCheckpoints;
        Assert.Null(await sealer.CheckpointAsync(counting, chain, 0, default));
        Assert.Equal(heads + 1, counting.Heads);
        Assert.Equal(checkpoints + 1, counting.LastCheckpoints);

        // Another sealer seals and signs the head at 5 and this one still
        // remembers 4. At 7 it takes one as due, reads the newer checkpoint
        // and signs nothing.
        await f.AddBatchesAsync("e");
        await f.SealAsync();
        Assert.Equal(5, (await f.SignHeadAsync())!.Sequence);
        await f.AddBatchesAsync("f", "g");
        checkpoints = counting.LastCheckpoints;
        Assert.Equal(
            2,
            await sealer.SealAsync(counting, chain, "sealer-a", 0, default)
        );
        Assert.Equal(checkpoints + 1, counting.LastCheckpoints);
        Assert.Equal(
            5,
            (await f.Source.LastCheckpointAsync(chain, default))!.Sequence
        );

        // It only postponed: one interval later the head is signed.
        f.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(
            7,
            (
                await sealer.CheckpointAsync(counting, chain, 0, default)
            )!.Sequence
        );
    }

    [Fact]
    public async Task TheHostedSealerScansForIdleChainsOncePerScanInterval()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a");
        var counting = new ScanCountingSource(f.Source);
        using var hosted = new AuditSealer(
            [new AuditSealingTarget(counting)],
            [],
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
            Microsoft
                .Extensions
                .Logging
                .Abstractions
                .NullLogger<AuditSealer>
                .Instance
        );
        await hosted.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(5)
            );
            while (counting.Passes < 5)
            {
                await Task.Delay(10, timeout.Token);
            }
            // The first pass scans at once, so a restart signs a quiet chain.
            Assert.Equal(1, counting.Lists);
            Assert.NotNull(
                await f.Source.LastCheckpointAsync("Records:default", default)
            );

            f.Clock.Advance(new AuditSealerOptions().CheckpointScanInterval);
            while (counting.Lists < 2)
            {
                await Task.Delay(10, timeout.Token);
            }
            int passes = counting.Passes;
            while (counting.Passes < passes + 5)
            {
                await Task.Delay(10, timeout.Token);
            }
            Assert.Equal(2, counting.Lists);
        }
        finally
        {
            await hosted.StopAsync(default);
        }

        // The public pass is never gated.
        var direct = new ScanCountingSource(f.Source);
        using var manual = new AuditSealer(
            [new AuditSealingTarget(direct)],
            [],
            Microsoft.Extensions.Options.Options.Create(
                new AuditSealerOptions()
            ),
            f.Signer,
            [],
            f.Clock,
            Microsoft
                .Extensions
                .Logging
                .Abstractions
                .NullLogger<AuditSealer>
                .Instance
        );
        await manual.SealPendingAsync();
        await manual.SealPendingAsync();
        Assert.Equal(2, direct.Lists);
    }

    [Fact]
    public async Task ASealerThatLosesItsCommitSealsNothingAndReleasesTheChain()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b");

        Assert.Equal(
            0,
            await f.Sealer()
                .SealAsync(
                    new RacingSource(f.Source, losesCommit: true),
                    "Records:default",
                    "sealer-a",
                    default
                )
        );
        Assert.Equal(2, await f.SealAsync());
    }

    [Fact]
    public async Task ASealerWithoutASignerSealsButSignsNothing()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b");
        var sealer = new AuditChainSealer(f.Settings, null, [], f.Clock);

        Assert.Equal(
            2,
            await sealer.SealAsync(
                f.Source,
                "Records:default",
                "sealer-a",
                default
            )
        );
        Assert.Null(
            await sealer.CheckpointAsync(f.Source, "Records:default", default)
        );
        Assert.Null(
            await f.Source.LastCheckpointAsync("Records:default", default)
        );
    }

    [Fact]
    public async Task AFinalCheckpointReusesTheLastOneOnlyWhenItsKeysVerifyIt()
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        using var current = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k2", AuditFixture.Pem())],
            }
        );

        Assert.Null(
            await new AuditChainSealer(
                f.Settings,
                current,
                [],
                f.Clock
            ).FinalCheckpointAsync(f.Source, "Records:default", 0, default)
        );
        AuditCheckpoint? last = await f.Source.LastCheckpointAsync(
            "Records:default",
            default
        );
        AuditCheckpoint? reused = await new AuditChainSealer(
            f.Settings,
            current,
            [],
            f.Clock,
            f.Signer.PublicKeys
        ).FinalCheckpointAsync(f.Source, "Records:default", 0, default);
        Assert.Equal(3, last?.Sequence);
        Assert.Equal(last?.Id, reused?.Id);
    }

    [Fact]
    public async Task ACheckpointThatLosesTheRaceToAnotherSealerIsDropped()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b");
        Assert.Equal(2, await UnsignedSealAsync(f));
        AuditCheckpoint? rival = null;
        var anchor = new RecordingAnchor();

        Assert.Null(
            await f.Sealer([anchor])
                .CheckpointAsync(
                    new RacingSource(f.Source, rival: async () =>
                        rival = await f.SignHeadAsync()
                    ),
                    "Records:default",
                    default
                )
        );
        Assert.Equal(2, rival?.Sequence);
        Assert.Empty(anchor.Anchored);
    }

    [Fact]
    public async Task AFinalCheckpointThatLosesTheRaceReusesAndAnchorsTheWinner()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b");
        Assert.Equal(2, await UnsignedSealAsync(f));
        AuditCheckpoint? rival = null;
        var anchor = new RecordingAnchor();

        AuditCheckpoint? final = await f.Sealer([anchor])
            .FinalCheckpointAsync(
                new RacingSource(f.Source, rival: async () =>
                    rival = await f.SignHeadAsync()
                ),
                "Records:default",
                0,
                default
            );

        Assert.NotNull(rival);
        Assert.Equal(rival.Id, final?.Id);
        Assert.Equal("receipt:" + rival.Id, final?.ExternalReceipt);
        Assert.Equal([rival.Id], anchor.Anchored.Select(item => item.Id));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task AFailingAnchorIsCountedUnlessTheCallerCancelled(
        bool canceledError,
        bool cancelsCaller
    )
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b");
        Assert.Equal(2, await UnsignedSealAsync(f));
        using var run = new CancellationTokenSource();
        var failing = new ThrowingAnchor(() =>
        {
            if (cancelsCaller)
            {
                run.Cancel();
            }
            return canceledError
                ? new OperationCanceledException()
                : new InvalidOperationException("Anchor down.");
        });
        var receipts = new RecordingAnchor();
        long failures = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Auditing"
                && instrument.Name == "tasselli.audit.observer_failures"
            )
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) =>
            {
                if (CountsFailures.Value)
                {
                    Interlocked.Add(ref failures, value);
                }
            }
        );
        listener.Start();
        CountsFailures.Value = true;

        // A receipt stored after the caller cancelled would fail on its own.
        Task<AuditCheckpoint?> signing = f.Sealer(
                cancelsCaller ? [failing] : [failing, receipts]
            )
            .CheckpointAsync(f.Source, "Records:default", run.Token);

        if (canceledError && cancelsCaller)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                signing
            );
            Assert.Equal(0, Interlocked.Read(ref failures));
        }
        else
        {
            AuditCheckpoint? signed = await signing;
            Assert.Equal(2, signed?.Sequence);
            Assert.Equal(
                cancelsCaller ? null : "receipt:" + signed?.Id,
                signed?.ExternalReceipt
            );
            Assert.Equal(1, Interlocked.Read(ref failures));
        }
        // The checkpoint stands whatever the anchors did.
        Assert.Equal(
            2,
            (
                await f.Source.LastCheckpointAsync("Records:default", default)
            )?.Sequence
        );
    }

    [Fact]
    public async Task AnchorReceiptsAreStoredOnceOnTheCheckpoint()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c");
        var anchor = new RecordingAnchor();
        await f.Sealer([anchor])
            .SealAsync(f.Source, "Records:default", "sealer-a", default);
        AuditCheckpoint checkpoint = Assert.Single(anchor.Anchored);
        Assert.Equal(3, checkpoint.Sequence);
        Assert.Equal(
            "receipt:" + checkpoint.Id,
            (
                await f.Source.LastCheckpointAsync("Records:default", default)
            )!.ExternalReceipt
        );
    }

    [Fact]
    public async Task IdleChainGetsItsIntervalCheckpoint()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(f.Clock);
        services.AddSingleton<IDbContextFactory<AuditTestContext>>(f);
        services.AddTasselliAuditSealer<AuditTestContext>(options =>
            options.Signing = new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        AuditSealer sealer = provider.GetRequiredService<AuditSealer>();
        await f.AddBatchesAsync("a", "b", "c");
        Assert.Equal(3, await sealer.SealPendingAsync());
        await f.AddBatchesAsync("d");
        Assert.Equal(1, await sealer.SealPendingAsync());
        Assert.Equal(
            3,
            (
                await f.Source.LastCheckpointAsync("Records:default", default)
            )!.Sequence
        );
        f.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(0, await sealer.SealPendingAsync());
        Assert.Equal(
            4,
            (
                await f.Source.LastCheckpointAsync("Records:default", default)
            )!.Sequence
        );
    }

    [Fact]
    public async Task SealerStartRequiresItsOwnFactoryOnlyWhenAsked()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();

        // Off: the sealer shares the application factory with a warning.
        var warnings = new WarningLogger<AuditSealer>();
        await using (
            ServiceProvider shared = SealerServices(f, false, null, warnings)
        )
        {
            Assert.False(
                shared
                    .GetRequiredService<IOptions<AuditSealerOptions>>()
                    .Value.RequireSealerContextFactory
            );
            Assert.True(
                shared
                    .GetRequiredService<
                        AuditSealerContextFactory<AuditTestContext>
                    >()
                    .Shared
            );
            Assert.Contains(warnings.Warnings, warning =>
                warning.Contains(
                    "shares the application context factory",
                    StringComparison.Ordinal
                )
            );
        }

        // On without a factory, or with one that returns none: start fails.
        foreach (
            Func<
                IServiceProvider,
                IDbContextFactory<AuditTestContext>
            >? missing in new Func<
                IServiceProvider,
                IDbContextFactory<AuditTestContext>
            >?[]
            {
                null,
                _ => null!,
            }
        )
        {
            await using ServiceProvider refused = SealerServices(
                f,
                true,
                missing,
                new WarningLogger<AuditSealer>()
            );
            OptionsValidationException error =
                Assert.Throws<OptionsValidationException>(() =>
                    refused
                        .GetRequiredService<IOptions<AuditSealerOptions>>()
                        .Value
                );
            Assert.Contains("RequireSealerContextFactory", error.Message);
        }

        // On with its own factory: start succeeds.
        await using ServiceProvider own = SealerServices(
            f,
            true,
            _ => new CountingFactory(f),
            new WarningLogger<AuditSealer>()
        );
        Assert.True(
            own.GetRequiredService<
                IOptions<AuditSealerOptions>
            >().Value.RequireSealerContextFactory
        );
        Assert.False(
            own.GetRequiredService<
                AuditSealerContextFactory<AuditTestContext>
            >().Shared
        );
    }

    [Fact]
    public async Task MaintenanceRunsOnItsOwnFactoryWhenOneIsGiven()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a");
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditPendingRecord>().ExecuteDeleteAsync();
        }
        f.Clock.Advance(TimeSpan.FromHours(2));

        var application = new CountingFactory(f);
        var sealer = new CountingFactory(f);
        var maintenance = new CountingFactory(f);
        await using (
            ServiceProvider provider = SealerServices(
                f,
                false,
                _ => sealer,
                new WarningLogger<AuditSealer>(),
                application,
                _ => maintenance
            )
        )
        {
            AuditTrailMaintenance<AuditTestContext> trail =
                provider.GetRequiredService<
                    AuditTrailMaintenance<AuditTestContext>
                >();
            Assert.Equal(1, await trail.CountOrphansAsync(default));
            Assert.Equal(1, await trail.RequeueOrphansAsync());
            Assert.Equal(0, application.Opened);
            Assert.Equal(0, sealer.Opened);
            Assert.Equal(2, maintenance.Opened);

            // The pending cleanup stays on the sealer factory, also inside
            // MaintainAsync, whose orphan count uses the maintenance one.
            Assert.Equal(0, await trail.CleanupPendingAsync());
            Assert.Equal(1, sealer.Opened);
            await trail.MaintainAsync(default);
            Assert.Equal(2, sealer.Opened);
            Assert.Equal(3, maintenance.Opened);
            Assert.Equal(0, application.Opened);
        }

        // Without it the application factory counts, as before.
        var fallback = new CountingFactory(f);
        await using ServiceProvider before = SealerServices(
            f,
            false,
            null,
            new WarningLogger<AuditSealer>(),
            fallback
        );
        Assert.Equal(
            0,
            await before
                .GetRequiredService<AuditTrailMaintenance<AuditTestContext>>()
                .CountOrphansAsync(default)
        );
        Assert.Equal(1, fallback.Opened);
    }

    [Fact]
    public async Task RegisteredServicesSealExportAndVerifyTogether()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using var signing = System.Security.Cryptography.ECDsa.Create(
            System.Security.Cryptography.ECCurve.NamedCurves.nistP256
        );
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(f.Clock);
        services.AddSingleton<IDbContextFactory<AuditTestContext>>(f);
        services.AddTasselliAuditTrail<AuditTestContext>();
        services.AddTasselliAuditSealer<AuditTestContext>(
            options =>
                options.Signing = new AuditCheckpointSigningOptions
                {
                    Keys = [new("k1", signing.ExportECPrivateKeyPem())],
                },
            provider =>
                provider.GetRequiredService<
                    IDbContextFactory<AuditTestContext>
                >()
        );
        services.AddTasselliAuditExport();
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );
        Assert.Single(
            provider.GetServices<IHostedService>().OfType<AuditSealer>()
        );
        Assert.False(
            provider
                .GetRequiredService<
                    AuditSealerContextFactory<AuditTestContext>
                >()
                .Shared
        );
        await f.AddBatchesAsync("a", "b", "c", "d");
        Assert.Equal(
            4,
            await provider.GetRequiredService<AuditSealer>().SealPendingAsync()
        );
        using var bundle = new MemoryStream();
        await provider
            .GetRequiredService<IAuditExporter>()
            .ExportAsync(
                bundle,
                new AuditExportRequest(
                    "Records:default",
                    AuditExportFormat.JsonLines
                ),
                default
            );
        bundle.Position = 0;
        AuditVerificationReport report = await provider
            .GetRequiredService<AuditChainVerifier>()
            .VerifyBundleAsync(
                bundle,
                provider.GetRequiredService<AuditVerificationKeys>().Keys
            );
        Assert.True(report.IsValid);
        Assert.Equal(1, report.CheckpointsVerified);

        // A node that exports without sealing publishes the configured keys.
        var exportOnly = new ServiceCollection();
        exportOnly.AddSingleton<TimeProvider>(f.Clock);
        exportOnly.AddSingleton<IDbContextFactory<AuditTestContext>>(f);
        exportOnly.AddTasselliAuditTrail<AuditTestContext>();
        exportOnly.AddTasselliAuditExport(options =>
            options.PublicKeys = [
                new(
                    "k1",
                    "ES256",
                    Convert.ToBase64String(signing.ExportSubjectPublicKeyInfo())
                ),
            ]
        );
        await using ServiceProvider reader = exportOnly.BuildServiceProvider(
            validateScopes: true
        );
        using var copy = new MemoryStream();
        await reader
            .GetRequiredService<IAuditExporter>()
            .ExportAsync(
                copy,
                new AuditExportRequest(
                    "Records:default",
                    AuditExportFormat.JsonLines
                ),
                default
            );
        copy.Position = 0;
        AuditVerificationReport offline = await reader
            .GetRequiredService<AuditChainVerifier>()
            .VerifyBundleAsync(
                copy,
                reader.GetRequiredService<AuditVerificationKeys>().Keys
            );
        Assert.True(offline.IsValid);

        // With the bundle's own keys only, it proves consistency, not origin.
        copy.Position = 0;
        AuditVerificationIssue unauthenticated = Assert.Single(
            (
                await reader
                    .GetRequiredService<AuditChainVerifier>()
                    .VerifyBundleAsync(copy)
            ).Issues
        );
        Assert.Equal(
            AuditVerificationIssueKind.Unauthenticated,
            unauthenticated.Kind
        );
        Assert.Equal(1, offline.CheckpointsVerified);
    }

    [Fact]
    public async Task ExportBundleVerifiesOfflineAndKeepsThePayloadExact()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Add(
                new AuditBatch
                {
                    Name = "Zoë \U0001F600 \"q\"",
                    Note = "secret-note",
                }
            );
            await db.SaveChangesAsync();
        }
        await f.AddBatchesAsync("b", "c", "d");
        Assert.Equal(4, await f.SealAsync());
        var recorder = new RecordingInspections();
        var exporter = new AuditExporter(
            [f.Source],
            [recorder],
            f.Clock,
            f.Signer,
            protector: AuditFixture.Protector
        );

        using var bundle = new MemoryStream();
        AuditExportResult result = await exporter.ExportAsync(
            bundle,
            new AuditExportRequest(
                "Records:default",
                AuditExportFormat.JsonLines
            )
            {
                IncludeProtectedValues = true,
                ExporterSubject = "inspector-1",
            },
            default
        );
        Assert.Equal(4, result.Entries);
        AuditInspection inspection = Assert.Single(recorder.Recorded);
        Assert.Equal(AuditInspection.Exported, inspection.EventCode);
        Assert.True(inspection.IncludesProtectedValues);
        string text = Encoding.UTF8.GetString(bundle.ToArray());
        Assert.Contains(
            "\"revealed\":{\"Note\":{\"new\":\"secret-note\"}}",
            text,
            StringComparison.Ordinal
        );
        Assert.EndsWith("\n", text, StringComparison.Ordinal);

        var verifier = new AuditChainVerifier([]);
        bundle.Position = 0;
        AuditVerificationReport report = await verifier.VerifyBundleAsync(
            bundle,
            f.Signer.PublicKeys
        );
        // Entry 4 lies after the last checkpoint (3): consistent, but no
        // trusted signature covers it.
        AuditVerificationIssue tail = Assert.Single(report.Issues);
        Assert.Equal(AuditVerificationIssueKind.Unauthenticated, tail.Kind);
        Assert.Equal(4, tail.Sequence);
        Assert.Equal(4, report.EntriesChecked);
        Assert.Equal(1, report.CheckpointsVerified);
        using var signed = new MemoryStream();
        await exporter.ExportAsync(
            signed,
            new AuditExportRequest(
                "Records:default",
                AuditExportFormat.JsonLines
            )
            {
                ToSequence = 3,
            },
            default
        );
        signed.Position = 0;
        Assert.True(
            (
                await verifier.VerifyBundleAsync(signed, f.Signer.PublicKeys)
            ).IsValid
        );

        string[] lines = text.Split('\n');
        lines[2] = lines[2]
            .Replace(
                "\"displayName\":\"Ada Staff\"",
                "\"displayName\":\"Ada Stuff\"",
                StringComparison.Ordinal
            );
        string tampered = string.Join('\n', lines);
        Assert.NotEqual(text, tampered);
        using var forged = new MemoryStream(Encoding.UTF8.GetBytes(tampered));
        AuditVerificationReport broken = await verifier.VerifyBundleAsync(
            forged,
            f.Signer.PublicKeys
        );
        Assert.Contains(broken.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.ContentAltered
            && issue.Sequence == 2
        );

        using var part = new MemoryStream();
        await exporter.ExportAsync(
            part,
            new AuditExportRequest(
                "Records:default",
                AuditExportFormat.JsonLines
            )
            {
                FromSequence = 4,
            },
            default
        );
        part.Position = 0;
        Assert.Equal(
            [AuditVerificationIssueKind.Unauthenticated],
            (
                await verifier.VerifyBundleAsync(part, f.Signer.PublicKeys)
            ).Issues.Select(issue => issue.Kind)
        );
    }

    [Fact]
    public async Task ABundleWithItsTailRemovedIsNeverValid()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c", "d", "e", "f");
        Assert.Equal(6, await f.SealAsync());
        var checkpoints = new List<AuditCheckpoint>();
        await foreach (
            AuditCheckpoint checkpoint in f.Source.ReadCheckpointsAsync(
                "Records:default",
                default
            )
        )
        {
            checkpoints.Add(checkpoint);
        }
        Assert.Equal([3L, 6L], checkpoints.Select(item => item.Sequence));
        AuditCheckpoint anchor = checkpoints[1];
        using var output = new MemoryStream();
        await new AuditExporter([f.Source], [], f.Clock, f.Signer).ExportAsync(
            output,
            new AuditExportRequest(
                "Records:default",
                AuditExportFormat.JsonLines
            ),
            default
        );
        string bundle = Encoding.UTF8.GetString(output.ToArray());
        IReadOnlyList<AuditPublicKey> keys = f.Signer.PublicKeys;
        var truncated = new AuditVerificationIssue(
            AuditVerificationIssueKind.Truncated,
            6
        );
        Assert.Empty((await VerifyTextAsync(bundle, keys)).Issues);

        // The tail is cut at a checkpoint and the manifest still declares 6.
        AuditVerificationReport shortened = await VerifyTextAsync(
            AuditFixture.CutBundle(bundle, 3, 6),
            keys
        );
        Assert.Equal(3, shortened.LastSequence);
        Assert.Contains(truncated, shortened.Issues);

        // The manifest is cut too, so the bundle alone looks like an export
        // of 1 to 3; an anchor kept outside shows the removed tail even
        // beyond the declared range.
        string cut = AuditFixture.CutBundle(bundle, 3, 3);
        Assert.Empty((await VerifyTextAsync(cut, keys)).Issues);
        Assert.Contains(
            truncated,
            (await VerifyTextAsync(cut, keys, anchor)).Issues
        );

        // A cut between checkpoints is a removed tail, not only an unsigned
        // one.
        Assert.Contains(
            truncated,
            (
                await VerifyTextAsync(
                    AuditFixture.CutBundle(bundle, 4, 4),
                    keys,
                    anchor
                )
            ).Issues
        );

        // A bad anchor inside the range, past the last entry, is reported
        // once.
        AuditVerificationReport forged = await VerifyTextAsync(
            AuditFixture.CutBundle(bundle, 3, 6),
            keys,
            anchor with
            {
                Sequence = 5,
            }
        );
        Assert.Single(forged.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.CheckpointSignatureInvalid
        );
        // So is a bad anchor at the end of the range.
        AuditVerificationReport forgedAtEnd = await VerifyTextAsync(
            AuditFixture.CutBundle(bundle, 3, 6),
            keys,
            anchor with
            {
                CreatedUtcTicks = anchor.CreatedUtcTicks + 1,
            }
        );
        Assert.Single(forgedAtEnd.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.CheckpointSignatureInvalid
        );

        // No entries is never valid, with or without trusted keys.
        foreach (
            (long from, long to) in new[]
            {
                (5L, 9L),
                (4L, 4L),
                (1L, 6L),
                (1L, 0L),
            }
        )
        {
            string empty = AuditFixture.CutBundle(bundle, 0, to, from);
            foreach (
                IReadOnlyList<AuditPublicKey>? trusted in new[] { keys, null }
            )
            {
                AuditVerificationReport report = await VerifyTextAsync(
                    empty,
                    trusted
                );
                Assert.Equal(0, report.EntriesChecked);
                Assert.False(report.IsValid);
                if (to >= from)
                {
                    Assert.Contains(
                        new AuditVerificationIssue(
                            AuditVerificationIssueKind.Truncated,
                            to
                        ),
                        report.Issues
                    );
                }
            }
        }
    }

    [Fact]
    public async Task AnExportOfAnInvalidChainOrProtectedValuesWithoutAProtectorIsRefused()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a");
        await f.SealAsync();
        var recorder = new RecordingInspections();
        var exporter = new AuditExporter(
            [f.Source],
            [recorder],
            f.Clock,
            f.Signer
        );
        using var output = new MemoryStream();
        foreach (
            string chainId in new[]
            {
                "Records",
                "Ledger:default",
                "Records:Bad",
            }
        )
        {
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        exporter.ExportAsync(
                            output,
                            new AuditExportRequest(
                                chainId,
                                AuditExportFormat.JsonLines
                            ),
                            default
                        )
                    )
                ).Code
            );
        }
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                exporter.ExportAsync(
                    output,
                    new AuditExportRequest(
                        "Records:default",
                        AuditExportFormat.JsonLines
                    )
                    {
                        IncludeProtectedValues = true,
                    },
                    default
                )
            );
        Assert.Equal(
            "Protected values need an ISecretProtector.",
            error.Message
        );
        Assert.Empty(recorder.Recorded);
        Assert.Equal(0, output.Length);
    }

    [Fact]
    public async Task ATimeWindowExportsTheSequencesRecordedInsideIt()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        // One second apart from Start: sequences 1 to 4.
        await f.AddBatchesAsync("a", "b", "c", "d");
        Assert.Equal(4, await f.SealAsync());
        var exporter = new AuditExporter([f.Source], [], f.Clock, f.Signer);
        async Task<AuditExportResult> ExportAsync(
            DateTimeOffset? from,
            DateTimeOffset? to
        )
        {
            using var output = new MemoryStream();
            return await exporter.ExportAsync(
                output,
                new AuditExportRequest(
                    "Records:default",
                    AuditExportFormat.JsonLines
                )
                {
                    FromUtc = from,
                    ToUtc = to,
                },
                default
            );
        }
        DateTimeOffset start = AuditFixture.Start;

        Assert.Equal(
            new AuditExportResult("Records:default", 2, 3, 2),
            await ExportAsync(start.AddSeconds(1), start.AddSeconds(3))
        );
        Assert.Equal(
            new AuditExportResult("Records:default", 1, 2, 2),
            await ExportAsync(null, start.AddSeconds(2))
        );
        Assert.Equal(
            new AuditExportResult("Records:default", 3, 4, 2),
            await ExportAsync(start.AddSeconds(2), null)
        );
        Assert.Equal(
            new AuditExportResult("Records:default", 1, 0, 0),
            await ExportAsync(start.AddSeconds(10), null)
        );
    }

    [Fact]
    public async Task ACheckpointSealedAfterTheHeadWasReadIsNoTruncation()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c", "d", "e", "f");
        Assert.Equal(6, await f.SealAsync());
        AuditChainHead head = (
            await f.Source.ReadHeadAsync("Records:default", default)
        )!;
        AuditCheckpoint anchor = (
            await f.Source.LastCheckpointAsync("Records:default", default)
        )!;
        Assert.Equal(6, anchor.Sequence);
        // The head as a verification that started at sequence 3 read it; the
        // sealer has since signed 6.
        AuditChainHead stale = head with { Sequence = 3 };

        AuditVerificationReport report =
            await new AuditChainVerifier([]).VerifySourceAsync(
                f.Source,
                "Records:default",
                f.Signer.PublicKeys,
                new AuditVerificationOptions { ToSequence = 2, Head = stale }
            );
        Assert.DoesNotContain(report.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.Truncated
        );

        // An anchor still counts beyond the range. Live, an anchor implies a
        // head at least as far; the stale head only isolates the rule.
        AuditVerificationReport anchored =
            await new AuditChainVerifier([]).VerifySourceAsync(
                f.Source,
                "Records:default",
                f.Signer.PublicKeys,
                new AuditVerificationOptions
                {
                    ToSequence = 2,
                    Head = stale,
                    TrustedCheckpoints = [anchor],
                }
            );
        Assert.Contains(
            new AuditVerificationIssue(AuditVerificationIssueKind.Truncated, 6),
            anchored.Issues
        );
    }

    [Fact]
    [Trait("Platform", "true")]
    public async Task CsvRendersThePresentationZoneAndKeepsUtc()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b");
        await f.SealAsync();
        var exporter = new AuditExporter(
            [f.Source],
            [],
            f.Clock,
            f.Signer,
            zone: new ZonedClock(
                f.Clock,
                TimeZoneInfo.FindSystemTimeZoneById("Europe/Rome")
            )
        );
        using var csv = new MemoryStream();
        await exporter.ExportAsync(
            csv,
            new AuditExportRequest("Records:default", AuditExportFormat.Csv),
            default
        );
        string[] lines = Encoding
            .UTF8.GetString(csv.ToArray())
            .Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(3, lines.Length);
        Assert.StartsWith(
            "sequence,status,entry_id,recorded_utc,recorded_local,time_zone",
            lines[0],
            StringComparison.Ordinal
        );
        Assert.Contains(
            "2026-11-23T09:00:00.0000000+00:00,2026-11-23 10:00:00 +01:00,Europe/Rome,Created,batch",
            lines[1],
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task CsvNeutralizesAFormulaAndQuotesALeadingComma()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        foreach (
            string name in new[]
            {
                "=Ada",
                ",Ada",
                "x;=1",
                "x; \"@1\"",
                "x;y -1",
            }
        )
        {
            using (
                f.Scope.RunAs(AuditFixture.Staff with { DisplayName = name })
            )
            {
                await using AuditTestContext context = f.CreateDbContext();
                context.Add(new AuditBatch { Name = "b" });
                await context.SaveChangesAsync();
            }
            f.Clock.Advance(TimeSpan.FromSeconds(1));
        }
        await f.SealAsync();
        using var csv = new MemoryStream();
        await new AuditExporter([f.Source], [], f.Clock, f.Signer).ExportAsync(
            csv,
            new AuditExportRequest("Records:default", AuditExportFormat.Csv),
            default
        );
        string[] lines = Encoding
            .UTF8.GetString(csv.ToArray())
            .Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(6, lines.Length);
        Assert.Contains(",'=Ada,", lines[1], StringComparison.Ordinal);
        Assert.Contains(",\",Ada\",", lines[2], StringComparison.Ordinal);
        // A spreadsheet whose separator is ';' starts a cell after it.
        Assert.Contains(",\"x;'=1\",", lines[3], StringComparison.Ordinal);
        Assert.Contains(
            ",\"x; \"\"'@1\"\"\",",
            lines[4],
            StringComparison.Ordinal
        );
        Assert.Contains(",\"x;y -1\",", lines[5], StringComparison.Ordinal);
    }

    [Fact]
    public async Task ACsvOfOneSequenceHoldsItsRow()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c");
        await f.SealAsync();
        using var csv = new MemoryStream();
        await new AuditExporter([f.Source], [], f.Clock, f.Signer).ExportAsync(
            csv,
            new AuditExportRequest("Records:default", AuditExportFormat.Csv)
            {
                FromSequence = 2,
                ToSequence = 2,
            },
            default
        );
        string[] lines = Encoding
            .UTF8.GetString(csv.ToArray())
            .Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, lines.Length);
        Assert.StartsWith("2,", lines[1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task ABundleFromASequenceKeepsTheCheckpointJustBeforeIt()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c", "d", "e", "f");
        Assert.Equal(6, await f.SealAsync());
        using var output = new MemoryStream();
        await new AuditExporter([f.Source], [], f.Clock, f.Signer).ExportAsync(
            output,
            new AuditExportRequest(
                "Records:default",
                AuditExportFormat.JsonLines
            )
            {
                FromSequence = 4,
            },
            default
        );
        Assert.Equal(
            [3L, 6L],
            Encoding
                .UTF8.GetString(output.ToArray())
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(line => JsonNode.Parse(line)!.AsObject())
                .Where(root => root["type"]!.GetValue<string>() == "checkpoint")
                .Select(root => root["sequence"]!.GetValue<long>())
        );
    }

    [Fact]
    public void SqlServerDdlMapsTheAuditTables()
    {
        using var context = new AuditSqlServerContext();
        string sql = SqlServerDdl(context);
        Assert.Contains(
            "CREATE TABLE [audit].[audit_retirements]",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "CREATE UNIQUE INDEX [IX_audit_retirements_ChainId_ThroughSequence] ON [audit].[audit_retirements] ([ChainId], [ThroughSequence]);",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[ThroughChainHash] nvarchar(64) NOT NULL",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "CREATE TABLE [audit].[audit_entries]",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[Payload] nvarchar(max) NOT NULL",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[ChainId] nvarchar(160) NOT NULL",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[ContentHash] nvarchar(64) NOT NULL",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "CREATE TABLE [audit].[audit_seals]",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "CREATE UNIQUE INDEX [IX_audit_seals_ChainId_Sequence] ON [audit].[audit_seals] ([ChainId], [Sequence]);",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "CREATE UNIQUE INDEX [IX_audit_checkpoints_ChainId_Sequence] ON [audit].[audit_checkpoints] ([ChainId], [Sequence]);",
            sql,
            StringComparison.Ordinal
        );
        // The read API's keyset indexes.
        Assert.Contains(
            "CREATE INDEX [IX_audit_entries_ChainId_RecordedUtcTicks_Id] ON [audit].[audit_entries] ([ChainId], [RecordedUtcTicks], [Id]);",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "CREATE INDEX [IX_audit_entries_ChainId_EntityType_EntityKey_RecordedUtcTicks_Id] ON [audit].[audit_entries] ([ChainId], [EntityType], [EntityKey], [RecordedUtcTicks], [Id]);",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "REFERENCES [audit].[audit_entries] ([Id]) ON DELETE NO ACTION",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "CREATE TABLE [audit].[audit_chain_heads]",
            sql,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[ExternalReceipt] nvarchar(max) NULL",
            sql,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("WHERE", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("DEFAULT", sql, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ASignerThatListsOnlyItsCurrentKeyContinuesWithTheVerificationKeys()
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        await f.AddBatchesAsync("b3", "b4", "b5");
        using var current = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k2", AuditFixture.Pem())],
            }
        );

        // The last checkpoint was signed with k1, which this signer does not
        // list: without the verification keys the head is refused.
        Assert.Equal(
            3,
            await new AuditChainSealer(
                new AuditSealerSettings { CheckpointEvery = 10 },
                current,
                [],
                f.Clock
            ).SealAsync(f.Source, "Records:default", "sealer-a", default)
        );
        Assert.Null(
            await new AuditChainSealer(
                new AuditSealerSettings { CheckpointEvery = 1 },
                current,
                [],
                f.Clock
            ).CheckpointAsync(f.Source, "Records:default", default)
        );
        AuditCheckpoint? signed = await new AuditChainSealer(
            new AuditSealerSettings { CheckpointEvery = 1 },
            current,
            [],
            f.Clock,
            f.Signer.PublicKeys
        ).CheckpointAsync(f.Source, "Records:default", default);
        Assert.Equal("k2", signed?.KeyId);
        Assert.Equal(6, signed?.Sequence);
    }

    [Fact]
    public async Task DeletedCheckpointsLeaveTheTailUnauthenticatedAndTheSealerRefusesAForgedHead()
    {
        // Edit entry 5, recompute from there and delete the checkpoint at 6:
        // the database alone cannot tell, so the tail is reported unsigned.
        await using (AuditFixture f = await SealedAsync(false, 6))
        {
            await RewriteFromAsync(f, 5);
            await using (AuditTestContext db = f.CreateDbContext())
            {
                await db.Set<AuditCheckpointRecord>()
                    .Where(row => row.Sequence > 3)
                    .ExecuteDeleteAsync();
            }
            AuditVerificationReport report = await f.VerifyAsync();
            Assert.False(report.IsValid);
            Assert.Equal(
                [AuditVerificationIssueKind.Unauthenticated],
                report.Issues.Select(issue => issue.Kind)
            );
            Assert.Equal(3, report.UnsignedTail);
        }

        // Edit entry 2 and recompute everything: the surviving checkpoint at
        // 3 no longer links, so the sealer refuses to sign the forged head.
        await using (AuditFixture f = await SealedAsync(false, 6))
        {
            await RewriteFromAsync(f, 2);
            await using (AuditTestContext db = f.CreateDbContext())
            {
                await db.Set<AuditCheckpointRecord>()
                    .Where(row => row.Sequence > 3)
                    .ExecuteDeleteAsync();
            }
            long refused = 0;
            using (
                var listener = new System.Diagnostics.Metrics.MeterListener()
            )
            {
                listener.InstrumentPublished = (instrument, meter) =>
                {
                    if (
                        instrument.Meter.Name == "Tasselli.Auditing"
                        && instrument.Name
                            == "tasselli.audit.checkpoints_refused"
                    )
                    {
                        meter.EnableMeasurementEvents(instrument);
                    }
                };
                listener.SetMeasurementEventCallback<long>(
                    (_, value, _, _) => Interlocked.Add(ref refused, value)
                );
                listener.Start();
                Assert.Null(
                    await f.Sealer()
                        .CheckpointAsync(f.Source, "Records:default", default)
                );
            }
            Assert.True(refused >= 1);

            // A refused chain is not rescanned on every pass, only after the
            // checkpoint interval.
            var counting = new ScanCountingSource(f.Source);
            AuditChainSealer sealer = f.Sealer();
            Assert.Null(
                await sealer.CheckpointAsync(
                    counting,
                    "Records:default",
                    0,
                    default
                )
            );
            Assert.Equal(1, counting.Scans);
            Assert.Null(
                await sealer.CheckpointAsync(
                    counting,
                    "Records:default",
                    0,
                    default
                )
            );
            Assert.Equal(1, counting.Scans);
            f.Clock.Advance(f.Settings.CheckpointInterval);
            Assert.Null(
                await sealer.CheckpointAsync(
                    counting,
                    "Records:default",
                    0,
                    default
                )
            );
            Assert.Equal(2, counting.Scans);
            Assert.Equal(
                3,
                (
                    await f.Source.LastCheckpointAsync(
                        "Records:default",
                        default
                    )
                )!.Sequence
            );
            Assert.Contains((await f.VerifyAsync()).Issues, issue =>
                issue.Kind == AuditVerificationIssueKind.CheckpointMismatch
                && issue.Sequence == 3
            );
        }
    }

    [Fact]
    public async Task AReservedOwnerNeverLeasesOrCommitsAndAnotherOwnerLeavesTheHead()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        long now = f.Clock.GetUtcNow().UtcTicks;
        await Assert.ThrowsAsync<ArgumentException>(() =>
            f.Source.TryLeaseAsync(
                "Records:default",
                "tasselli:closed",
                now,
                now + TimeSpan.TicksPerMinute,
                default
            )
        );
        AuditChainHead lease = (
            await f.Source.TryLeaseAsync(
                "Records:default",
                "sealer-a",
                now,
                now + TimeSpan.TicksPerMinute,
                default
            )
        )!;
        Assert.True(await f.Source.CommitAsync(lease, "sealer-a", [], default));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            f.Source.CommitAsync(lease, "tasselli:closed", [], default)
        );
        AuditSeal seal = new(
            Guid.NewGuid(),
            "Records:default",
            1,
            lease.ChainHash,
            new string('0', 64),
            new string('0', 64),
            AuditSealStatus.Sealed,
            now
        );
        Assert.False(
            await f.Source.CommitAsync(lease, "sealer-b", [seal], default)
        );
        Assert.Equal(
            lease,
            await f.Source.ReadHeadAsync("Records:default", default)
        );
    }

    [Fact]
    public async Task ACheckpointAtATakenSequenceIsRefusedAndAnyOtherConflictThrows()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        AuditCheckpoint first = Checkpoint(1);
        Assert.True(await f.Source.AddCheckpointAsync(first, default));
        Assert.False(await f.Source.AddCheckpointAsync(Checkpoint(1), default));
        await Assert.ThrowsAsync<DbUpdateException>(() =>
            f.Source.AddCheckpointAsync(first with { Sequence = 2 }, default)
        );
        foreach (string invalid in new[] { new string('r', 16385), "r\0r" })
        {
            AuditException error = await Assert.ThrowsAsync<AuditException>(
                () =>
                    f.Source.SetCheckpointReceiptAsync(
                        first.Id,
                        invalid,
                        default
                    )
            );
            Assert.Equal(AuditErrorCodes.InvalidValue, error.Code);
        }
        string receipt = new('r', 16384);
        await f.Source.SetCheckpointReceiptAsync(first.Id, receipt, default);
        Assert.Equal(
            receipt,
            (
                await f.Source.LastCheckpointAsync(Chain, default)
            )!.ExternalReceipt
        );
    }

    [Fact]
    public async Task SealsWithoutEntriesAndCheckpointsAreReadPastAFullPage()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await using (AuditTestContext db = f.CreateDbContext())
        {
            // No entry: every item is read as the bare seal.
            await db.Database.OpenConnectionAsync();
            await db.Database.ExecuteSqlRawAsync("PRAGMA foreign_keys = OFF");
            for (long sequence = 1; sequence <= 501; sequence++)
            {
                db.AddRange(
                    new AuditSealRecord
                    {
                        EntryId = Guid.NewGuid(),
                        ChainId = "Records:default",
                        Sequence = sequence,
                        PreviousHash = new string('0', 64),
                        ContentHash = new string('0', 64),
                        ChainHash = new string('0', 64),
                        Status = AuditSealStatus.Sealed,
                        SealedUtcTicks = sequence,
                    },
                    new AuditCheckpointRecord
                    {
                        Id = Guid.NewGuid(),
                        ChainId = "Records:default",
                        Sequence = sequence,
                        ChainHash = new string('0', 64),
                        KeyId = "k1",
                        Algorithm = "ES256",
                        Signature = "signature",
                    }
                );
            }
            await db.SaveChangesAsync();
        }
        List<AuditChainItem> items = [];
        await foreach (
            AuditChainItem item in f.Source.ReadSealedAsync(
                "Records:default",
                1,
                501,
                default
            )
        )
        {
            items.Add(item);
        }
        List<long> checkpoints = [];
        await foreach (
            AuditCheckpoint checkpoint in f.Source.ReadCheckpointsAsync(
                "Records:default",
                default
            )
        )
        {
            checkpoints.Add(checkpoint.Sequence);
            // A page that never moves on would repeat forever.
            if (checkpoints.Count > 501)
            {
                break;
            }
        }
        IEnumerable<long> expected = Enumerable
            .Range(1, 501)
            .Select(i => (long)i);
        Assert.Equal(expected, items.Select(item => item.Seal.Sequence));
        Assert.All(items, item => Assert.Null(item.StoredContentHash));
        Assert.Equal(expected, checkpoints);
    }

    [Fact]
    public async Task SequenceRangesIncludeTheirStartAndExcludeTheirEnd()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await using (AuditTestContext db = f.CreateDbContext())
        {
            for (long sequence = 1; sequence <= 4; sequence++)
            {
                var id = Guid.NewGuid();
                db.AddRange(
                    new AuditEntryRecord
                    {
                        Id = id,
                        ChainId = "Records:default",
                        RecordedUtcTicks = sequence * 10,
                        ContentHash = new string('0', 64),
                    },
                    new AuditSealRecord
                    {
                        EntryId = id,
                        ChainId = "Records:default",
                        Sequence = sequence,
                        PreviousHash = new string('0', 64),
                        ContentHash = new string('0', 64),
                        ChainHash = new string('0', 64),
                        Status = AuditSealStatus.Sealed,
                        SealedUtcTicks = sequence * 10,
                    }
                );
            }
            await db.SaveChangesAsync();
        }
        Assert.Equal<(long, long)?>(
            (2, 3),
            await f.Source.FindSequenceRangeAsync(
                "Records:default",
                20,
                40,
                default
            )
        );
        Assert.Null(
            await f.Source.FindSequenceRangeAsync(
                "Records:default",
                41,
                long.MaxValue,
                default
            )
        );
    }

    [Fact]
    public async Task APendingEntryThatNoLongerEncodesRecomputesToZeros()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a");
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditEntryRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.DisplayName, "a\0b")
                );
        }
        AuditChainCandidate candidate = Assert.Single(
            await f.Source.ReadPendingAsync("Records:default", 10, default)
        );
        Assert.Equal(new string('0', 64), candidate.RecomputedContentHash);
    }

    [Fact]
    public async Task ABundleNotSeekableOrWithoutAManifestIsRefused()
    {
        using var unseekable = new System.IO.Compression.GZipStream(
            Stream.Null,
            System.IO.Compression.CompressionMode.Decompress
        );
        ArgumentException error = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                new AuditChainVerifier([]).VerifyBundleAsync(unseekable)
        );
        Assert.Equal("bundle", error.ParamName);
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            VerifyTextAsync("", null)
        );
    }

    [Fact]
    public async Task BundleEntriesThatNoLongerDecodeAreAlteredNotMissing()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b");
        Assert.Equal(2, await f.SealAsync());
        using var output = new MemoryStream();
        await new AuditExporter([f.Source], [], f.Clock, f.Signer).ExportAsync(
            output,
            new AuditExportRequest(
                "Records:default",
                AuditExportFormat.JsonLines
            ),
            default
        );
        int entries = 0;
        var lines = new List<string>();
        foreach (
            string line in Encoding
                .UTF8.GetString(output.ToArray())
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
        )
        {
            JsonObject root = JsonNode.Parse(line)!.AsObject();
            if (root["type"]!.GetValue<string>() == "entry")
            {
                // A missing field, then one of the wrong type.
                JsonObject content = root["content"]!.AsObject();
                if (++entries == 1)
                {
                    content.Remove("recordedUtcTicks");
                }
                else
                {
                    content["recordedUtcTicks"] = "x";
                }
            }
            lines.Add(root.ToJsonString());
        }
        Assert.Equal(2, entries);
        AuditVerificationReport report = await VerifyTextAsync(
            string.Join('\n', lines),
            f.Signer.PublicKeys
        );
        Assert.Equal(
            [1L, 2L],
            report
                .Issues.Where(issue =>
                    issue.Kind == AuditVerificationIssueKind.ContentAltered
                )
                .Select(issue => issue.Sequence!.Value)
        );
        Assert.DoesNotContain(report.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.MissingEntry
        );
    }

    [Fact]
    public async Task OutOfOrderAndMissingEntriesAreReportedWithoutBreakingTheWalk()
    {
        var verifier = new AuditChainVerifier([]);
        AuditChainItem first = Item(1, Genesis);

        // A repeated sequence is a break, reported once and skipped.
        AuditChainItem repeated = Item(1, Genesis);
        AuditVerificationReport report = await verifier.VerifyAsync(
            Chain,
            ItemsAsync(first, repeated),
            [],
            [],
            new AuditVerificationOptions()
        );
        Assert.Equal<AuditVerificationIssue>(
            [
                new AuditVerificationIssue(
                    AuditVerificationIssueKind.ChainBroken,
                    1,
                    repeated.Seal.EntryId
                ),
                .. Unproven(1),
            ],
            report.Issues
        );
        Assert.Equal(1, report.EntriesChecked);

        // The gap is the first break, not the missing entry after it.
        AuditChainItem missing = Item(2, Genesis) with
        {
            RecomputedContentHash = null,
        };
        report = await verifier.VerifyAsync(
            Chain,
            ItemsAsync(missing),
            [],
            [],
            new AuditVerificationOptions()
        );
        Assert.Contains(
            new AuditVerificationIssue(
                AuditVerificationIssueKind.MissingEntry,
                2,
                missing.Seal.EntryId
            ),
            report.Issues
        );
        Assert.Equal(1, report.FirstBreak);
    }

    [Fact]
    public async Task AHeadOrAnAnchorPastTheEntriesIsReported()
    {
        var verifier = new AuditChainVerifier([]);
        AuditChainItem first = Item(1, Genesis);

        // An anchor past a closed range whose signature fails.
        AuditVerificationReport report = await verifier.VerifyAsync(
            Chain,
            ItemsAsync(first),
            [],
            [],
            new AuditVerificationOptions
            {
                ToSequence = 1,
                TrustedCheckpoints = [Checkpoint(5)],
            }
        );
        Assert.Equal<AuditVerificationIssue>(
            [
                new AuditVerificationIssue(
                    AuditVerificationIssueKind.CheckpointSignatureInvalid,
                    5
                ),
                .. Unproven(1),
            ],
            report.Issues
        );

        // A head past the last entry, then one at it with another hash.
        report = await verifier.VerifyAsync(
            Chain,
            ItemsAsync(first),
            [],
            [],
            new AuditVerificationOptions
            {
                Head = new(Chain, 2, first.Seal.ChainHash, 1),
            }
        );
        Assert.Equal<AuditVerificationIssue>(
            [
                new AuditVerificationIssue(
                    AuditVerificationIssueKind.Truncated,
                    2
                ),
                .. Unproven(1),
            ],
            report.Issues
        );
        report = await verifier.VerifyAsync(
            Chain,
            ItemsAsync(first),
            [],
            [],
            new AuditVerificationOptions { Head = new(Chain, 1, Genesis, 1) }
        );
        Assert.Equal<AuditVerificationIssue>(
            [
                new AuditVerificationIssue(
                    AuditVerificationIssueKind.HeadMismatch,
                    1
                ),
                .. Unproven(1),
            ],
            report.Issues
        );
    }

    [Fact]
    public async Task ARetiredChainCountsLeftoverSealsAndChecksTheHeadAndTheOriginCheckpoint()
    {
        var verifier = new AuditChainVerifier([]);
        // Unsigned, so the origin itself is RetirementInvalid at 2.
        var origin = new AuditRetirement(
            Guid.NewGuid(),
            Chain,
            2,
            new string('0', 64),
            Guid.NewGuid(),
            0,
            1,
            Guid.NewGuid(),
            2,
            "r1",
            "ES256",
            ""
        );
        var retired = new AuditVerificationIssue(
            AuditVerificationIssueKind.RetirementInvalid,
            2
        );

        // Seals an interrupted retirement left are counted, not walked.
        AuditVerificationReport report = await verifier.VerifyAsync(
            Chain,
            ItemsAsync(Item(1, Genesis), Item(2, Genesis)),
            [],
            [],
            new AuditVerificationOptions { Origin = origin }
        );
        Assert.Equal<AuditVerificationIssue>([retired], report.Issues);
        Assert.Equal(2, report.RetirementPending);

        // A head behind the origin contradicts it.
        report = await verifier.VerifyAsync(
            Chain,
            ItemsAsync(),
            [],
            [],
            new AuditVerificationOptions
            {
                Origin = origin,
                Head = new(Chain, 1, Genesis, 1),
            }
        );
        Assert.Equal<AuditVerificationIssue>(
            [
                retired,
                new AuditVerificationIssue(
                    AuditVerificationIssueKind.RetirementInvalid,
                    1
                ),
            ],
            report.Issues
        );

        // A head at the origin of a fully retired chain carries its hash.
        report = await verifier.VerifyAsync(
            Chain,
            ItemsAsync(),
            [],
            [],
            new AuditVerificationOptions
            {
                Origin = origin,
                Head = new(Chain, 2, Genesis, 1),
            }
        );
        Assert.Equal<AuditVerificationIssue>(
            [
                retired,
                new AuditVerificationIssue(
                    AuditVerificationIssueKind.HeadMismatch,
                    2
                ),
            ],
            report.Issues
        );

        // A signed checkpoint at the origin with another hash is one issue.
        using var signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        byte[] payload = AuditHashes.CheckpointPayload(
            Chain,
            2,
            Genesis,
            0,
            "k1",
            "ES256"
        );
        var checkpoint = new AuditCheckpoint(
            Guid.NewGuid(),
            Chain,
            2,
            Genesis,
            0,
            "k1",
            "ES256",
            AuditChainVerifier.Encode(await signer.SignAsync(payload, default))
        );
        report = await verifier.VerifyAsync(
            Chain,
            ItemsAsync(),
            [checkpoint],
            signer.PublicKeys,
            new AuditVerificationOptions { Origin = origin }
        );
        Assert.Equal<AuditVerificationIssue>([retired], report.Issues);
    }

    [Fact]
    public void ARetiredEventThatNoLongerDecodesDoesNotAttest()
    {
        var origin = new AuditRetirement(
            Guid.NewGuid(),
            Chain,
            2,
            new string('0', 64),
            Guid.NewGuid(),
            0,
            5,
            Guid.NewGuid(),
            2,
            "r1",
            "ES256",
            ""
        );
        using var content = JsonDocument.Parse("{}");
        var item = new AuditChainItem(
            new AuditSeal(
                origin.AccessEventId,
                "Access:default",
                1,
                Genesis,
                new string('0', 64),
                new string('0', 64),
                AuditSealStatus.Sealed,
                5
            )
        )
        {
            RecomputedContentHash = new string('0', 64),
            Content = content.RootElement,
        };
        Assert.False(AuditChainVerifier.Attests(item, origin));
    }

    [Fact]
    public void ExportRefusesInvalidVerificationKeysAndRetentionClasses()
    {
        static void Retain(AuditExportOptions options, string retentionClass) =>
            options.MinimumRetention = options.MinimumRetention.SetItem(
                retentionClass,
                TimeSpan.FromDays(1)
            );

        new ServiceCollection().AddTasselliAuditExport(options =>
        {
            Retain(options, "");
            Retain(options, "archive");
        });
        foreach (
            Action<AuditExportOptions> configure in new Action<AuditExportOptions>[]
            {
                options => Retain(options, "Archive"),
                options => options.PublicKeys = default,
                options =>
                    options.MinimumRetention = options.MinimumRetention.SetItem(
                        "archive",
                        TimeSpan.Zero
                    ),
            }
        )
        {
            ArgumentException error = Assert.Throws<ArgumentException>(() =>
                new ServiceCollection().AddTasselliAuditExport(configure)
            );
            Assert.Equal("configure", error.ParamName);
            Assert.StartsWith(
                "Invalid audit verification keys.",
                error.Message,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public void SealerOptionsAcceptTheirBoundsAndRefuseTheNextValue()
    {
        var tick = TimeSpan.FromTicks(1);
        foreach (
            (Action<AuditSealerOptions> configure, bool expected) in new (
                Action<AuditSealerOptions>,
                bool
            )[]
            {
                (
                    options =>
                        options.PollInterval = TimeSpan.FromMilliseconds(10),
                    true
                ),
                (
                    options =>
                        options.PollInterval =
                            TimeSpan.FromMilliseconds(10) - tick,
                    false
                ),
                (options => options.IdleInterval = options.PollInterval, true),
                (
                    options =>
                        options.IdleInterval = options.PollInterval - tick,
                    false
                ),
                // A longer poll without an idle interval of its own.
                (
                    options => options.PollInterval = TimeSpan.FromMinutes(1),
                    true
                ),
                (
                    options =>
                        options.MaintenanceInterval = TimeSpan.FromMinutes(1),
                    true
                ),
                (
                    options =>
                        options.MaintenanceInterval =
                            TimeSpan.FromMinutes(1) - tick,
                    false
                ),
                (options => options.OrphanAge = TimeSpan.FromMinutes(1), true),
                (
                    options =>
                        options.OrphanAge = TimeSpan.FromMinutes(1) - tick,
                    false
                ),
                (
                    options => options.OrphanWindow = options.OrphanAge + tick,
                    true
                ),
                (options => options.OrphanWindow = options.OrphanAge, false),
                (options => options.ChainsPerPass = 1, true),
                (options => options.ChainsPerPass = 0, false),
                (options => options.ChainsPerPass = 10_000, true),
                (options => options.ChainsPerPass = 10_001, false),
            }
        )
        {
            var options = new AuditSealerOptions();
            configure(options);
            Assert.Equal(expected, options.IsValid());
        }
    }

    [Fact]
    public void SealerSettingsAcceptTheirBoundsAndRefuseTheNextValue()
    {
        var tick = TimeSpan.FromTicks(1);
        foreach (
            (Action<AuditSealerSettings> configure, bool expected) in new (
                Action<AuditSealerSettings>,
                bool
            )[]
            {
                (settings => settings.BatchSize = 1, true),
                (settings => settings.BatchSize = 0, false),
                (settings => settings.BatchSize = 5000, true),
                (settings => settings.BatchSize = 5001, false),
                (
                    settings =>
                        settings.LeaseDuration = TimeSpan.FromSeconds(1),
                    true
                ),
                (
                    settings =>
                        settings.LeaseDuration = TimeSpan.FromSeconds(1) - tick,
                    false
                ),
                (settings => settings.CheckpointEvery = 1, true),
                (settings => settings.CheckpointEvery = 0, false),
                (settings => settings.CheckpointInterval = tick, true),
                (
                    settings => settings.CheckpointInterval = TimeSpan.Zero,
                    false
                ),
            }
        )
        {
            var settings = new AuditSealerSettings();
            configure(settings);
            Assert.Equal(expected, settings.IsValid());
        }
    }

    [Fact]
    public async Task ACheckpointIsDueExactlyOneIntervalAfterTheLastOne()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c");
        Assert.Equal(3, await f.SealAsync());
        await f.AddBatchesAsync("d");
        Assert.Equal(1, await f.SealAsync());
        AuditCheckpoint last = (
            await f.Source.LastCheckpointAsync("Records:default", default)
        )!;
        Assert.Equal(3, last.Sequence);
        f.Clock.Advance(
            TimeSpan.FromTicks(
                last.CreatedUtcTicks
                    + f.Settings.CheckpointInterval.Ticks
                    - f.Clock.GetUtcNow().UtcTicks
                    - 1
            )
        );
        AuditChainSealer sealer = f.Sealer();

        Assert.Null(
            await sealer.CheckpointAsync(f.Source, "Records:default", default)
        );
        f.Clock.Advance(TimeSpan.FromTicks(1));
        Assert.Equal(
            4,
            (
                await sealer.CheckpointAsync(
                    f.Source,
                    "Records:default",
                    default
                )
            )?.Sequence
        );
    }

    [Fact]
    public async Task AHeadAtItsLastCheckpointIsNotSignedAgainAfterTheInterval()
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        f.Clock.Advance(f.Settings.CheckpointInterval * 2);
        int adds = 0;

        Assert.Null(
            await f.Sealer()
                .CheckpointAsync(new RacingSource(f.Source, rival: () =>
                    {
                        adds++;
                        return Task.CompletedTask;
                    }), "Records:default", default)
        );
        Assert.Equal(0, adds);
    }

    [Fact]
    public async Task APassWithNothingPendingCommitsNothingAndStillCheckpoints()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b");
        Assert.Equal(2, await UnsignedSealAsync(f));

        // Every commit would lose: the pass only checkpoints the head.
        Assert.Equal(
            0,
            await f.Sealer()
                .SealAsync(
                    new RacingSource(f.Source, losesCommit: true),
                    "Records:default",
                    "sealer-a",
                    default
                )
        );
        Assert.Equal(
            2,
            (
                await f.Source.LastCheckpointAsync("Records:default", default)
            )?.Sequence
        );
    }

    [Fact]
    public async Task ARangeThatEndsBeforeItsStartIsRefused()
    {
        await using AuditFixture f = await SealedAsync(false, 6);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            new AuditChainVerifier([]).VerifySourceAsync(
                f.Source,
                "Records:default",
                f.Signer.PublicKeys,
                new AuditVerificationOptions
                {
                    FromSequence = 5,
                    ToSequence = 4,
                }
            )
        );
    }

    [Fact]
    public async Task ARangeOfOneSequenceIsValidOnlyWhenACheckpointSignsIt()
    {
        await using AuditFixture f = await SealedAsync(false, 6);
        IReadOnlyList<AuditPublicKey> keys = f.Signer.PublicKeys;
        var verifier = new AuditChainVerifier([]);

        Assert.Empty(
            (
                await verifier.VerifySourceAsync(
                    f.Source,
                    "Records:default",
                    keys,
                    new AuditVerificationOptions
                    {
                        FromSequence = 6,
                        ToSequence = 6,
                    }
                )
            ).Issues
        );
        Assert.Equal(
            new AuditVerificationIssue(
                AuditVerificationIssueKind.Unauthenticated,
                5
            ),
            Assert.Single(
                (
                    await verifier.VerifySourceAsync(
                        f.Source,
                        "Records:default",
                        keys,
                        new AuditVerificationOptions
                        {
                            FromSequence = 5,
                            ToSequence = 5,
                        }
                    )
                ).Issues
            )
        );

        using var output = new MemoryStream();
        await new AuditExporter([f.Source], [], f.Clock, f.Signer).ExportAsync(
            output,
            new AuditExportRequest(
                "Records:default",
                AuditExportFormat.JsonLines
            )
            {
                FromSequence = 6,
                ToSequence = 6,
            },
            default
        );
        AuditVerificationReport bundle = await VerifyTextAsync(
            Encoding.UTF8.GetString(output.ToArray()),
            keys
        );
        Assert.Equal(1, bundle.EntriesChecked);
        Assert.Empty(bundle.Issues);
    }

    // An audited partition with nothing written, or nothing sealed, or a
    // chain id nobody writes: there is nothing a signature could cover.
    [Fact]
    public async Task AChainWithoutEntriesIsNeverValid()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await AssertUnprovenAsync(1);
        await f.AddBatchesAsync("a");
        await AssertUnprovenAsync(1);
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditPendingRecord>().ExecuteDeleteAsync();
        }
        // The lease creates the head at genesis.
        Assert.Equal(0, await f.SealAsync());
        Assert.Equal(
            0,
            (await f.Source.ReadHeadAsync(Chain, default))!.Sequence
        );
        await AssertUnprovenAsync(1);

        AuditVerificationReport items =
            await new AuditChainVerifier([]).VerifyAsync(
                Chain,
                AsyncEnumerable.Empty<AuditChainItem>(),
                [],
                f.Signer.PublicKeys,
                new AuditVerificationOptions()
            );
        Assert.Equal(Unproven(0), items.Issues);

        // Entries that nothing signed are no better than none.
        items = await new AuditChainVerifier([]).VerifyAsync(
            Chain,
            ItemsAsync(Item(1, Genesis)),
            [],
            f.Signer.PublicKeys,
            new AuditVerificationOptions()
        );
        Assert.Equal(Unproven(1), items.Issues);

        async Task AssertUnprovenAsync(long from)
        {
            AuditVerificationReport report =
                await new AuditChainVerifier([]).VerifySourceAsync(
                    f.Source,
                    Chain,
                    f.Signer.PublicKeys,
                    new AuditVerificationOptions { FromSequence = from }
                );
            Assert.False(report.IsValid);
            Assert.Equal(0, report.EntriesChecked);
            Assert.Equal(Unproven(from - 1), report.Issues);
        }
    }

    // A range after the last entry is empty as well: it holds when a signed
    // checkpoint ends right before it.
    [Fact]
    public async Task ARangeWithoutEntriesHoldsOnlyAfterASignedCheckpoint()
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        Assert.Equal(3, await SignedToAsync(f));

        Assert.True((await FromAsync(4)).IsValid);
        Assert.Equal(Unproven(4), (await FromAsync(5)).Issues);
        await DeleteCheckpointsAsync(f, 0);
        Assert.Equal(Unproven(3), (await FromAsync(4)).Issues);

        Task<AuditVerificationReport> FromAsync(long from) =>
            new AuditChainVerifier([]).VerifySourceAsync(
                f.Source,
                Chain,
                f.Signer.PublicKeys,
                new AuditVerificationOptions { FromSequence = from }
            );
    }

    // Orphans are counted in [now - OrphanWindow, now - OrphanAge); pending
    // rows without an entry go whatever their date, but for OrphanAge around
    // now.
    [Fact]
    public async Task OrphansAreCountedInTheirWindowAndRejectedPendingRowsAreRemovedAtAnyDate()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c", "d", "e", "f");
        var options = new AuditSealerOptions();
        long now = f.Clock.GetUtcNow().UtcTicks;
        long from = now - options.OrphanWindow.Ticks;
        long to = now - options.OrphanAge.Ticks;
        long ahead = now + options.OrphanAge.Ticks;
        long[] recorded = [from - 1, from, to - 1, to, ahead, ahead + 1];
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(recorded.Length, entries.Count);
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditPendingRecord>().ExecuteDeleteAsync();
            for (int index = 0; index < recorded.Length; index++)
            {
                Guid id = entries[index].Id;
                long ticks = recorded[index];
                await db.Set<AuditEntryRecord>()
                    .Where(row => row.Id == id)
                    .ExecuteUpdateAsync(update =>
                        update.SetProperty(row => row.RecordedUtcTicks, ticks)
                    );
            }
            // Pending rows that match no entry.
            db.AddRange(
                recorded.Select(ticks => new AuditPendingRecord
                {
                    EntryId = Guid.NewGuid(),
                    ChainId = Chain,
                    RecordedUtcTicks = ticks,
                })
            );
            await db.SaveChangesAsync();
        }
        AuditTrailMaintenance<AuditTestContext> maintenance = Maintenance(f);

        Assert.Equal(2, await maintenance.CountOrphansAsync(default));
        Assert.Equal(4, await maintenance.CleanupPendingAsync());
        await using AuditTestContext left = f.CreateDbContext();
        Assert.Equal(
            [to, ahead],
            await left.Set<AuditPendingRecord>()
                .Select(row => row.RecordedUtcTicks)
                .OrderBy(ticks => ticks)
                .ToListAsync()
        );
    }

    [Fact]
    public async Task HeadListsStartAfterTheGivenChainAndSkipGenesisAndSignedHeads()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await using (AuditTestContext db = f.CreateDbContext())
        {
            // a: sealed, never signed; b: signed at its head; c: at genesis;
            // d: signed below its head.
            foreach (
                (string chainId, long sequence) in new[]
                {
                    ("Records:a", 1L),
                    ("Records:b", 5L),
                    ("Records:c", 0L),
                    ("Records:d", 5L),
                }
            )
            {
                db.Add(
                    new AuditChainHeadRecord
                    {
                        ChainId = chainId,
                        Sequence = sequence,
                        ChainHash = AuditHashes.Genesis(chainId),
                    }
                );
            }
            foreach (
                (string chainId, long sequence) in new[]
                {
                    ("Records:b", 5L),
                    ("Records:d", 4L),
                }
            )
            {
                db.Add(
                    new AuditCheckpointRecord
                    {
                        Id = Guid.NewGuid(),
                        ChainId = chainId,
                        Sequence = sequence,
                        ChainHash = new string('0', 64),
                        KeyId = "k1",
                        Algorithm = "ES256",
                        Signature = "signature",
                    }
                );
            }
            await db.SaveChangesAsync();
        }

        Assert.Equal(
            ["Records:a", "Records:d"],
            await f.Source.ListUncheckpointedChainsAsync(10, default)
        );
        Assert.Equal(
            ["Records:b", "Records:c", "Records:d"],
            await f.Source.ListOpenHeadsAsync("Records:a", 10, default)
        );
        Assert.Equal(
            ["Records:b", "Records:d"],
            await f.Source.ListSealedChainsAsync("Records:a", 10, default)
        );
    }

    [Fact]
    public async Task ARequeueThatLosesTheRaceOnAPartialPageLeavesItToTheNextPass()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c");
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditPendingRecord>().ExecuteDeleteAsync();
        }
        f.Clock.Advance(TimeSpan.FromHours(2));
        var maintenance = new AuditTrailMaintenance<AuditTestContext>(
            new AuditSealerContextFactory<AuditTestContext>(f, true),
            LosingFactory(f),
            Microsoft.Extensions.Options.Options.Create(
                new AuditSealerOptions()
            ),
            f.Clock,
            Microsoft
                .Extensions
                .Logging
                .Abstractions
                .NullLogger<AuditTrailMaintenance<AuditTestContext>>
                .Instance
        );

        Assert.Equal(0, await maintenance.RequeueOrphansAsync());
        Assert.Equal(3, await maintenance.RequeueOrphansAsync());
    }

    [Fact]
    public async Task AHeadInsertThatFailsIsTriedOnceMoreAndLeasedAtTheNextCall()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var source = new EfRecordsChainSource<AuditTestContext>(
            LosingFactory(f)
        );
        long now = f.Clock.GetUtcNow().UtcTicks;
        long until = now + TimeSpan.TicksPerMinute;

        Assert.Null(
            await source.TryLeaseAsync(Chain, "sealer-a", now, until, default)
        );
        Assert.Null(await LeaseOwnerAsync(f));
        Assert.NotNull(
            await source.TryLeaseAsync(Chain, "sealer-a", now, until, default)
        );
    }

    [Fact]
    public async Task ALeaseEndingNowIsFreeAndAMovedLeaseNeverCloses()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        long now = f.Clock.GetUtcNow().UtcTicks;
        long until = now + TimeSpan.TicksPerMinute;
        Assert.NotNull(
            await f.Source.TryLeaseAsync(Chain, "sealer-a", now, until, default)
        );
        Assert.Null(
            await f.Source.TryLeaseAsync(
                Chain,
                "sealer-b",
                until - 1,
                until + TimeSpan.TicksPerMinute,
                default
            )
        );
        AuditChainHead lease = (
            await f.Source.TryLeaseAsync(
                Chain,
                "sealer-b",
                until,
                until + TimeSpan.TicksPerMinute,
                default
            )
        )!;

        Assert.Equal("sealer-b", await LeaseOwnerAsync(f));
        Assert.True(
            await f.Source.CloseAsync(
                lease,
                "sealer-b",
                "tasselli:closed:s1",
                default
            )
        );
        Assert.False(
            await f.Source.CloseAsync(
                lease,
                "sealer-b",
                "tasselli:closed:s1",
                default
            )
        );
        Assert.Equal("tasselli:closed:s1", await LeaseOwnerAsync(f));
    }

    [Fact]
    public async Task OnlyTheExactLeaseClosesItsOwnChain()
    {
        const string Other = "Records:other";
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        long now = f.Clock.GetUtcNow().UtcTicks;
        long until = now + TimeSpan.TicksPerMinute;
        AuditChainHead lease = (
            await f.Source.TryLeaseAsync(Chain, "sealer-a", now, until, default)
        )!;
        // Same owner, version and sequence on another chain.
        AuditChainHead other = (
            await f.Source.TryLeaseAsync(Other, "sealer-a", now, until, default)
        )!;
        Assert.Equal(lease.Version, other.Version);
        Assert.Equal(lease.Sequence, other.Sequence);

        foreach (
            (AuditChainHead stale, string owner) in new[]
            {
                (lease with { Version = lease.Version - 1 }, "sealer-a"),
                (lease with { Sequence = lease.Sequence + 1 }, "sealer-a"),
                (lease with { ChainId = "Records:none" }, "sealer-a"),
                (lease, "sealer-b"),
            }
        )
        {
            Assert.False(
                await f.Source.CloseAsync(
                    stale,
                    owner,
                    "tasselli:closed:s1",
                    default
                )
            );
            Assert.Equal(
                [
                    (Chain, "sealer-a", lease.Version),
                    (Other, "sealer-a", other.Version),
                ],
                await HeadsAsync()
            );
        }

        Assert.True(
            await f.Source.CloseAsync(
                lease,
                "sealer-a",
                "tasselli:closed:s1",
                default
            )
        );
        Assert.Equal(
            [
                (Chain, "tasselli:closed:s1", lease.Version + 1),
                (Other, "sealer-a", other.Version),
            ],
            await HeadsAsync()
        );

        async Task<(string, string?, long)[]> HeadsAsync()
        {
            await using AuditTestContext db = f.CreateDbContext();
            return
            [
                .. (
                    await db.Set<AuditChainHeadRecord>()
                        .OrderBy(head => head.ChainId)
                        .ToArrayAsync()
                ).Select(head => (head.ChainId, head.LeaseOwner, head.Version)),
            ];
        }
    }

    [Fact]
    public async Task RetiredRowsAndSealCountsIncludeTheirBound()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await using (AuditTestContext db = f.CreateDbContext())
        {
            // No entry behind the seal.
            await db.Database.OpenConnectionAsync();
            await db.Database.ExecuteSqlRawAsync("PRAGMA foreign_keys = OFF");
            db.Add(
                new AuditSealRecord
                {
                    EntryId = Guid.NewGuid(),
                    ChainId = Chain,
                    Sequence = 2,
                    PreviousHash = new string('0', 64),
                    ContentHash = new string('0', 64),
                    ChainHash = new string('0', 64),
                    Status = AuditSealStatus.Sealed,
                }
            );
            // Records:default is signed at its only seal, Records:y at 3
            // without seals.
            foreach (
                (string chainId, long sequence) in new[]
                {
                    (Chain, 2L),
                    ("Records:y", 3L),
                }
            )
            {
                db.Add(
                    new AuditCheckpointRecord
                    {
                        Id = Guid.NewGuid(),
                        ChainId = chainId,
                        Sequence = sequence,
                        ChainHash = new string('0', 64),
                        KeyId = "k1",
                        Algorithm = "ES256",
                        Signature = "signature",
                    }
                );
            }
            await db.SaveChangesAsync();
        }

        Assert.Equal(1, await f.Source.CountSealedAsync(Chain, 2, default));
        Assert.Equal(0, await f.Source.CountSealedAsync(Chain, 1, default));
        Assert.False(await f.Source.HasRetiredRowsAsync(Chain, 1, default));
        Assert.True(await f.Source.HasRetiredRowsAsync(Chain, 2, default));
        Assert.False(
            await f.Source.HasRetiredRowsAsync("Records:y", 3, default)
        );
        Assert.True(
            await f.Source.HasRetiredRowsAsync("Records:y", 4, default)
        );
    }

    private static ServiceProvider SealerServices(
        AuditFixture f,
        bool require,
        Func<IServiceProvider, IDbContextFactory<AuditTestContext>>? sealer,
        WarningLogger<AuditSealer> warnings,
        IDbContextFactory<AuditTestContext>? application = null,
        Func<
            IServiceProvider,
            IDbContextFactory<AuditTestContext>
        >? maintenance = null
    )
    {
        var services = new ServiceCollection();
        services.AddLogging(logging =>
            logging.AddProvider(new WarningLoggerProvider(warnings))
        );
        services.AddSingleton<TimeProvider>(f.Clock);
        services.AddSingleton<IDbContextFactory<AuditTestContext>>(
            application ?? f
        );
        services.AddTasselliAuditTrail<AuditTestContext>();
        if (maintenance is null)
        {
            services.AddTasselliAuditSealer<AuditTestContext>(
                options => options.RequireSealerContextFactory = require,
                sealer
            );
        }
        else
        {
            services.AddTasselliAuditSealer<AuditTestContext>(
                options => options.RequireSealerContextFactory = require,
                sealer,
                maintenance
            );
        }
        return services.BuildServiceProvider(validateScopes: true);
    }

    private static AuditChainItem Item(long sequence, string previous)
    {
        string content = new('0', 64);
        return new AuditChainItem(
            new AuditSeal(
                Guid.NewGuid(),
                Chain,
                sequence,
                previous,
                content,
                AuditHashes.Link(
                    Chain,
                    sequence,
                    previous,
                    content,
                    AuditSealStatus.Sealed
                ),
                AuditSealStatus.Sealed,
                sequence
            )
        )
        {
            RecomputedContentHash = content,
        };
    }

    private static async IAsyncEnumerable<AuditChainItem> ItemsAsync(
        params AuditChainItem[] items
    )
    {
        await Task.CompletedTask;
        foreach (AuditChainItem item in items)
        {
            yield return item;
        }
    }

    private static AuditCheckpoint Checkpoint(long sequence) =>
        new(
            Guid.NewGuid(),
            "Records:default",
            sequence,
            new string('0', 64),
            0,
            "k1",
            "ES256",
            "signature"
        );

    private static AuditVerificationIssue[] Unproven(long sequence) =>
        [new(AuditVerificationIssueKind.Unauthenticated, sequence)];

    private static async Task<AuditVerificationReport> VerifyTextAsync(
        string bundle,
        IReadOnlyList<AuditPublicKey>? keys,
        params AuditCheckpoint[] anchors
    )
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(bundle));
        return await new AuditChainVerifier([]).VerifyBundleAsync(
            stream,
            keys,
            [.. anchors]
        );
    }

    private static async Task SealedChainVerifies(bool postgres)
    {
        await using var f = new AuditFixture(postgres);
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c", "d", "e", "f", "g");
        Assert.Equal(7, await f.SealAsync());
        AuditVerificationReport report = await f.VerifyAsync();
        // Entry 7 is after the last checkpoint: consistent, not authenticated.
        AuditVerificationIssue issue = Assert.Single(report.Issues);
        Assert.Equal(AuditVerificationIssueKind.Unauthenticated, issue.Kind);
        Assert.Equal(7, issue.Sequence);
        Assert.Equal(7, report.LastSequence);
        Assert.Equal(1, report.UnsignedTail);
        Assert.Equal(2, report.CheckpointsVerified);
        await using AuditTestContext db = f.CreateDbContext();
        Assert.False(await db.Set<AuditPendingRecord>().AnyAsync());
        AuditChainHeadRecord head = await db.Set<AuditChainHeadRecord>()
            .SingleAsync();
        Assert.Equal(7, head.Sequence);
        Assert.Null(head.LeaseOwner);
        foreach (
            AuditEntryRecord entry in await db.Set<AuditEntryRecord>()
                .ToListAsync()
        )
        {
            Assert.Equal(entry.ContentHash, entry.ToContent().ComputeHash());
        }
    }

    private static async Task TamperingIsDetected(bool postgres)
    {
        // Edit after sealing.
        await using (AuditFixture f = await SealedAsync(postgres, 6))
        {
            Guid id = await IdAtAsync(f, 2);
            await using AuditTestContext db = f.CreateDbContext();
            await db.Set<AuditEntryRecord>()
                .Where(row => row.Id == id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ReasonText, "edited")
                );
            AuditVerificationReport report = await f.VerifyAsync();
            Assert.Contains(report.Issues, issue =>
                issue.Kind == AuditVerificationIssueKind.ContentAltered
                && issue.Sequence == 2
            );
            Assert.Equal(2, report.FirstBreak);
        }

        // Delete a sealed entry with its seal.
        await using (AuditFixture f = await SealedAsync(postgres, 6))
        {
            Guid id = await IdAtAsync(f, 2);
            await using AuditTestContext db = f.CreateDbContext();
            await db.Set<AuditSealRecord>()
                .Where(row => row.EntryId == id)
                .ExecuteDeleteAsync();
            await db.Set<AuditEntryRecord>()
                .Where(row => row.Id == id)
                .ExecuteDeleteAsync();
            AuditVerificationReport report = await f.VerifyAsync();
            Assert.Contains(report.Issues, issue =>
                issue.Kind == AuditVerificationIssueKind.SequenceGap
                && issue.Sequence == 2
            );
            Assert.Contains(report.Issues, issue =>
                issue.Kind == AuditVerificationIssueKind.ChainBroken
                && issue.Sequence == 3
            );
        }

        // Insert into the sealed past: shift the last seal and forge one before it.
        await using (AuditFixture f = await SealedAsync(postgres, 6))
        {
            await using AuditTestContext db = f.CreateDbContext();
            await db.Set<AuditSealRecord>()
                .Where(row => row.Sequence == 6)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Sequence, 7L)
                );
            AuditSealRecord five = await db.Set<AuditSealRecord>()
                .SingleAsync(row => row.Sequence == 5);
            AuditEntryRecord template = await db.Set<AuditEntryRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.Id == five.EntryId);
            template.Id = Guid.NewGuid();
            template.EntityKey = "[\"forged\"]";
            template.ContentHash = template.ToContent().ComputeHash();
            db.Add(template);
            db.Add(
                new AuditSealRecord
                {
                    EntryId = template.Id,
                    ChainId = five.ChainId,
                    Sequence = 6,
                    PreviousHash = five.ChainHash,
                    ContentHash = template.ContentHash,
                    ChainHash = AuditHashes.Link(
                        five.ChainId,
                        6,
                        five.ChainHash,
                        template.ContentHash,
                        AuditSealStatus.Sealed
                    ),
                    Status = AuditSealStatus.Sealed,
                    SealedUtcTicks = five.SealedUtcTicks,
                }
            );
            await db.SaveChangesAsync();
            AuditVerificationReport report = await f.VerifyAsync();
            Assert.Contains(report.Issues, issue =>
                issue.Kind == AuditVerificationIssueKind.ChainBroken
                && issue.Sequence == 7
            );
            Assert.Contains(report.Issues, issue =>
                issue.Kind == AuditVerificationIssueKind.CheckpointMismatch
                && issue.Sequence == 6
            );
        }

        // Recompute the whole chain after an edit: only the signed checkpoints catch it.
        await using (AuditFixture f = await SealedAsync(postgres, 6))
        {
            Guid id = await IdAtAsync(f, 2);
            await using AuditTestContext db = f.CreateDbContext();
            await db.Set<AuditEntryRecord>()
                .Where(row => row.Id == id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ReasonText, "rewritten")
                );
            List<AuditSealRecord> seals = await db.Set<AuditSealRecord>()
                .OrderBy(row => row.Sequence)
                .ToListAsync();
            Dictionary<Guid, AuditEntryRecord> entries =
                await db.Set<AuditEntryRecord>()
                    .ToDictionaryAsync(row => row.Id);
            string previous = AuditHashes.Genesis("Records:default");
            foreach (AuditSealRecord seal in seals)
            {
                AuditEntryRecord entry = entries[seal.EntryId];
                entry.ContentHash = entry.ToContent().ComputeHash();
                seal.PreviousHash = previous;
                seal.ContentHash = entry.ContentHash;
                seal.ChainHash = AuditHashes.Link(
                    seal.ChainId,
                    seal.Sequence,
                    previous,
                    seal.ContentHash,
                    seal.Status
                );
                previous = seal.ChainHash;
            }
            await db.SaveChangesAsync();
            await db.Set<AuditChainHeadRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ChainHash, previous)
                );
            AuditVerificationReport report = await f.VerifyAsync();
            Assert.DoesNotContain(report.Issues, issue =>
                issue.Kind
                    is AuditVerificationIssueKind.ContentAltered
                        or AuditVerificationIssueKind.ChainBroken
            );
            Assert.Equal(
                [
                    AuditVerificationIssueKind.CheckpointMismatch,
                    AuditVerificationIssueKind.CheckpointMismatch,
                    AuditVerificationIssueKind.Unauthenticated,
                ],
                report.Issues.Select(issue => issue.Kind)
            );
            Assert.Equal(3, report.FirstBreak);
        }

        // Truncate the tail with its checkpoint and head: an anchored checkpoint catches it.
        await using (AuditFixture f = await SealedAsync(postgres, 6))
        {
            AuditCheckpoint anchored = (
                await f.Source.LastCheckpointAsync("Records:default", default)
            )!;
            await using AuditTestContext db = f.CreateDbContext();
            List<Guid> tail = await db.Set<AuditSealRecord>()
                .Where(row => row.Sequence > 4)
                .Select(row => row.EntryId)
                .ToListAsync();
            await db.Set<AuditSealRecord>()
                .Where(row => row.Sequence > 4)
                .ExecuteDeleteAsync();
            await db.Set<AuditEntryRecord>()
                .Where(row => tail.Contains(row.Id))
                .ExecuteDeleteAsync();
            await db.Set<AuditCheckpointRecord>()
                .Where(row => row.Sequence > 4)
                .ExecuteDeleteAsync();
            AuditSealRecord four = await db.Set<AuditSealRecord>()
                .SingleAsync(row => row.Sequence == 4);
            await db.Set<AuditChainHeadRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.Sequence, 4L)
                        .SetProperty(row => row.ChainHash, four.ChainHash)
                );
            // Without the anchor the shortened chain is consistent, but its
            // new tail is not signed and is reported as such.
            Assert.Equal(
                [AuditVerificationIssueKind.Unauthenticated],
                (await f.VerifyAsync()).Issues.Select(issue => issue.Kind)
            );
            AuditVerificationReport report = await f.VerifyAsync(
                trusted: [anchored]
            );
            Assert.Equal(
                [
                    new AuditVerificationIssue(
                        AuditVerificationIssueKind.Truncated,
                        6
                    ),
                    new AuditVerificationIssue(
                        AuditVerificationIssueKind.Unauthenticated,
                        4
                    ),
                ],
                [.. report.Issues]
            );
        }
    }

    // Rewrites the entry at the sequence and recomputes the seals and the head
    // from there on, as someone with write access to the database could.
    private static async Task RewriteFromAsync(AuditFixture f, long from)
    {
        Guid id = await IdAtAsync(f, from);
        await using AuditTestContext db = f.CreateDbContext();
        await db.Set<AuditEntryRecord>()
            .Where(row => row.Id == id)
            .ExecuteUpdateAsync(update =>
                update.SetProperty(row => row.ReasonText, "rewritten")
            );
        List<AuditSealRecord> seals = await db.Set<AuditSealRecord>()
            .OrderBy(row => row.Sequence)
            .ToListAsync();
        Dictionary<Guid, AuditEntryRecord> entries =
            await db.Set<AuditEntryRecord>().ToDictionaryAsync(row => row.Id);
        string previous = AuditHashes.Genesis("Records:default");
        foreach (AuditSealRecord seal in seals)
        {
            if (seal.Sequence >= from)
            {
                AuditEntryRecord entry = entries[seal.EntryId];
                entry.ContentHash = entry.ToContent().ComputeHash();
                seal.PreviousHash = previous;
                seal.ContentHash = entry.ContentHash;
                seal.ChainHash = AuditHashes.Link(
                    seal.ChainId,
                    seal.Sequence,
                    previous,
                    seal.ContentHash,
                    seal.Status
                );
            }
            previous = seal.ChainHash;
        }
        await db.SaveChangesAsync();
        await db.Set<AuditChainHeadRecord>()
            .ExecuteUpdateAsync(update =>
                update.SetProperty(row => row.ChainHash, previous)
            );
    }

    private static async Task<AuditFixture> SealedAsync(
        bool postgres,
        int count
    )
    {
        var f = new AuditFixture(postgres);
        await f.InitializeAsync();
        await f.AddBatchesAsync([
            .. Enumerable.Range(0, count).Select(i => "b" + i),
        ]);
        Assert.Equal(count, await f.SealAsync());
        Assert.True((await f.VerifyAsync()).IsValid);
        return f;
    }

    private static Task<long> UnsignedSealAsync(AuditFixture f) =>
        new AuditChainSealer(f.Settings, null, [], f.Clock).SealAsync(
            f.Source,
            "Records:default",
            "sealer-a",
            default
        );

    private static async Task<Guid> IdAtAsync(AuditFixture f, long sequence)
    {
        await using AuditTestContext db = f.CreateDbContext();
        return await db.Set<AuditSealRecord>()
            .Where(row => row.Sequence == sequence)
            .Select(row => row.EntryId)
            .SingleAsync();
    }

    private static AuditTrailMaintenance<AuditTestContext> Maintenance(
        AuditFixture f
    ) =>
        new(
            new AuditSealerContextFactory<AuditTestContext>(f, true),
            f,
            Microsoft.Extensions.Options.Options.Create(
                new AuditSealerOptions()
            ),
            f.Clock,
            Microsoft
                .Extensions
                .Logging
                .Abstractions
                .NullLogger<AuditTrailMaintenance<AuditTestContext>>
                .Instance
        );

    // Its first save throws as a lost race would.
    private static PooledDbContextFactory<AuditTestContext> LosingFactory(
        AuditFixture f
    ) =>
        new(
            new DbContextOptionsBuilder<AuditTestContext>()
                .UseSqlite(
                    "Data Source="
                        + f.Path
                        + ";Pooling=False;Default Timeout=30"
                )
                .UseTasselliAuditTrail(f.Services)
                .AddInterceptors(new LostRace())
                .Options
        );

    private static async Task<string?> LeaseOwnerAsync(AuditFixture f)
    {
        await using AuditTestContext db = f.CreateDbContext();
        return await db.Set<AuditChainHeadRecord>()
            .Where(head => head.ChainId == Chain)
            .Select(head => head.LeaseOwner)
            .SingleAsync();
    }

    private static string SqlServerDdl(DbContext context)
    {
        IModel model = context.GetService<IDesignTimeModel>().Model;
        return string.Join(
            "\n",
            context
                .GetService<IMigrationsSqlGenerator>()
                .Generate(
                    context
                        .GetService<IMigrationsModelDiffer>()
                        .GetDifferences(null, model.GetRelationalModel()),
                    model
                )
                .Select(command => command.CommandText)
        );
    }

    // Counts the reads of sealed entries, the cost of a refused checkpoint.
    // Fails the first save, as when a concurrent requeue or seal won the race.
    private sealed class WarningLoggerProvider(
        WarningLogger<AuditSealer> warnings
    ) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => warnings;

        public void Dispose() { }
    }

    private sealed class LostRace : SaveChangesInterceptor
    {
        private int _saves;

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        ) =>
            Interlocked.Increment(ref _saves) == 1
                ? throw new DbUpdateException("A concurrent requeue won.")
                : base.SavingChangesAsync(eventData, result, cancellationToken);
    }

    private sealed class CountingFactory(AuditFixture inner)
        : IDbContextFactory<AuditTestContext>
    {
        private int _opened;

        public int Opened => Volatile.Read(ref _opened);

        public AuditTestContext CreateDbContext()
        {
            Interlocked.Increment(ref _opened);
            return inner.CreateDbContext();
        }
    }

    private sealed class ScanCountingSource(IAuditChainSource inner)
        : IAuditChainSource
    {
        private volatile bool _refusesCheckpoints;
        private volatile bool _fails;
        private int _listed;

        // Chains whose lease and last checkpoint cannot be read.
        public Func<string, bool> Breaks { get; set; } = _ => false;

        // Neither can their heads.
        public bool BreaksHeads { get; set; }

        // No head can be read, whatever the chain.
        public bool Unreachable { get; set; }

        // What a broken chain says besides its id.
        public string Reason { get; set; } = "";

        // Every pending chain is listed a second time.
        public bool ListsTwice { get; set; }

        public int Leases { get; private set; }

        public bool RefusesCheckpoints
        {
            get => _refusesCheckpoints;
            set => _refusesCheckpoints = value;
        }

        public int Scans { get; private set; }

        public int Passes { get; private set; }

        // Passes whose pending chains were read, or refused by Fails.
        public int Listed => Volatile.Read(ref _listed);

        public bool Fails
        {
            set => _fails = value;
        }

        public int Lists { get; private set; }

        public int Heads { get; private set; }

        public int LastCheckpoints { get; private set; }

        public AuditStream Stream => inner.Stream;

        public async Task<IReadOnlyList<string>> ListPendingChainsAsync(
            int limit,
            CancellationToken cancellationToken
        )
        {
            Passes++;
            try
            {
                IReadOnlyList<string> chains = _fails
                    ? throw new InvalidOperationException("down")
                    : await inner.ListPendingChainsAsync(
                        limit,
                        cancellationToken
                    );
                return ListsTwice ? [.. chains, .. chains] : chains;
            }
            finally
            {
                Interlocked.Increment(ref _listed);
            }
        }

        public Task<IReadOnlyList<string>> ListUncheckpointedChainsAsync(
            int limit,
            CancellationToken cancellationToken
        )
        {
            Lists++;
            return inner.ListUncheckpointedChainsAsync(
                limit,
                cancellationToken
            );
        }

        public Task<AuditChainHead?> TryLeaseAsync(
            string chainId,
            string owner,
            long nowUtcTicks,
            long leaseUntilUtcTicks,
            CancellationToken cancellationToken
        )
        {
            Leases++;
            return Breaks(chainId)
                ? throw new InvalidOperationException(chainId + Reason)
                : inner.TryLeaseAsync(
                    chainId,
                    owner,
                    nowUtcTicks,
                    leaseUntilUtcTicks,
                    cancellationToken
                );
        }

        public Task ReleaseAsync(
            string chainId,
            string owner,
            CancellationToken cancellationToken
        ) => inner.ReleaseAsync(chainId, owner, cancellationToken);

        public Task<IReadOnlyList<AuditChainCandidate>> ReadPendingAsync(
            string chainId,
            int batchSize,
            CancellationToken cancellationToken
        ) => inner.ReadPendingAsync(chainId, batchSize, cancellationToken);

        public Task<bool> CommitAsync(
            AuditChainHead lease,
            string owner,
            IReadOnlyList<AuditSeal> seals,
            CancellationToken cancellationToken
        ) => inner.CommitAsync(lease, owner, seals, cancellationToken);

        public Task<AuditChainHead?> ReadHeadAsync(
            string chainId,
            CancellationToken cancellationToken
        )
        {
            Heads++;
            return Unreachable || BreaksHeads && Breaks(chainId)
                ? throw new InvalidOperationException("Database down.")
                : inner.ReadHeadAsync(chainId, cancellationToken);
        }

        public Task<AuditCheckpoint?> LastCheckpointAsync(
            string chainId,
            CancellationToken cancellationToken
        )
        {
            LastCheckpoints++;
            return Breaks(chainId)
                ? throw new InvalidOperationException(chainId + Reason)
                : inner.LastCheckpointAsync(chainId, cancellationToken);
        }

        public Task<bool> AddCheckpointAsync(
            AuditCheckpoint checkpoint,
            CancellationToken cancellationToken
        ) =>
            RefusesCheckpoints
                ? throw new InvalidOperationException("Database down.")
                : inner.AddCheckpointAsync(checkpoint, cancellationToken);

        public Task SetCheckpointReceiptAsync(
            Guid checkpointId,
            string receipt,
            CancellationToken cancellationToken
        ) =>
            inner.SetCheckpointReceiptAsync(
                checkpointId,
                receipt,
                cancellationToken
            );

        public IAsyncEnumerable<AuditChainItem> ReadSealedAsync(
            string chainId,
            long fromSequence,
            long toSequence,
            CancellationToken cancellationToken
        )
        {
            Scans++;
            return inner.ReadSealedAsync(
                chainId,
                fromSequence,
                toSequence,
                cancellationToken
            );
        }

        public IAsyncEnumerable<AuditCheckpoint> ReadCheckpointsAsync(
            string chainId,
            CancellationToken cancellationToken
        ) => inner.ReadCheckpointsAsync(chainId, cancellationToken);

        public Task<(long From, long To)?> FindSequenceRangeAsync(
            string chainId,
            long fromUtcTicks,
            long toUtcTicks,
            CancellationToken cancellationToken
        ) =>
            inner.FindSequenceRangeAsync(
                chainId,
                fromUtcTicks,
                toUtcTicks,
                cancellationToken
            );
    }

    private sealed class RecordingAnchor : IAuditCheckpointAnchor
    {
        public List<AuditCheckpoint> Anchored { get; } = [];

        public ValueTask<string?> AnchorAsync(
            AuditCheckpoint checkpoint,
            CancellationToken cancellationToken
        )
        {
            Anchored.Add(checkpoint);
            return ValueTask.FromResult<string?>("receipt:" + checkpoint.Id);
        }
    }

    private sealed class ThrowingAnchor(Func<Exception> error)
        : IAuditCheckpointAnchor
    {
        public ValueTask<string?> AnchorAsync(
            AuditCheckpoint checkpoint,
            CancellationToken cancellationToken
        ) => throw error();
    }

    // Passes through, except that a commit can lose its head CAS and the
    // first checkpoint can lose to a rival that signs the head before it.
    private sealed class RacingSource(
        IAuditChainSource inner,
        bool losesCommit = false,
        Func<Task>? rival = null
    ) : IAuditChainSource
    {
        private int _adds;

        public AuditStream Stream => inner.Stream;

        public Task<IReadOnlyList<string>> ListPendingChainsAsync(
            int limit,
            CancellationToken cancellationToken
        ) => inner.ListPendingChainsAsync(limit, cancellationToken);

        public Task<IReadOnlyList<string>> ListUncheckpointedChainsAsync(
            int limit,
            CancellationToken cancellationToken
        ) => inner.ListUncheckpointedChainsAsync(limit, cancellationToken);

        public Task<AuditChainHead?> TryLeaseAsync(
            string chainId,
            string owner,
            long nowUtcTicks,
            long leaseUntilUtcTicks,
            CancellationToken cancellationToken
        ) =>
            inner.TryLeaseAsync(
                chainId,
                owner,
                nowUtcTicks,
                leaseUntilUtcTicks,
                cancellationToken
            );

        public Task ReleaseAsync(
            string chainId,
            string owner,
            CancellationToken cancellationToken
        ) => inner.ReleaseAsync(chainId, owner, cancellationToken);

        public Task<IReadOnlyList<AuditChainCandidate>> ReadPendingAsync(
            string chainId,
            int batchSize,
            CancellationToken cancellationToken
        ) => inner.ReadPendingAsync(chainId, batchSize, cancellationToken);

        public Task<bool> CommitAsync(
            AuditChainHead lease,
            string owner,
            IReadOnlyList<AuditSeal> seals,
            CancellationToken cancellationToken
        ) =>
            losesCommit
                ? Task.FromResult(false)
                : inner.CommitAsync(lease, owner, seals, cancellationToken);

        public Task<AuditChainHead?> ReadHeadAsync(
            string chainId,
            CancellationToken cancellationToken
        ) => inner.ReadHeadAsync(chainId, cancellationToken);

        public Task<AuditCheckpoint?> LastCheckpointAsync(
            string chainId,
            CancellationToken cancellationToken
        ) => inner.LastCheckpointAsync(chainId, cancellationToken);

        public async Task<bool> AddCheckpointAsync(
            AuditCheckpoint checkpoint,
            CancellationToken cancellationToken
        )
        {
            if (rival is not null && Interlocked.Increment(ref _adds) == 1)
            {
                await rival();
                return false;
            }
            return await inner.AddCheckpointAsync(
                checkpoint,
                cancellationToken
            );
        }

        public Task SetCheckpointReceiptAsync(
            Guid checkpointId,
            string receipt,
            CancellationToken cancellationToken
        ) =>
            inner.SetCheckpointReceiptAsync(
                checkpointId,
                receipt,
                cancellationToken
            );

        public IAsyncEnumerable<AuditChainItem> ReadSealedAsync(
            string chainId,
            long fromSequence,
            long toSequence,
            CancellationToken cancellationToken
        ) =>
            inner.ReadSealedAsync(
                chainId,
                fromSequence,
                toSequence,
                cancellationToken
            );

        public IAsyncEnumerable<AuditCheckpoint> ReadCheckpointsAsync(
            string chainId,
            CancellationToken cancellationToken
        ) => inner.ReadCheckpointsAsync(chainId, cancellationToken);

        public Task<(long From, long To)?> FindSequenceRangeAsync(
            string chainId,
            long fromUtcTicks,
            long toUtcTicks,
            CancellationToken cancellationToken
        ) =>
            inner.FindSequenceRangeAsync(
                chainId,
                fromUtcTicks,
                toUtcTicks,
                cancellationToken
            );
    }

    private sealed class RecordingInspections : IAuditInspectionRecorder
    {
        public List<AuditInspection> Recorded { get; } = [];

        public ValueTask RecordAsync(
            AuditInspection inspection,
            CancellationToken cancellationToken
        )
        {
            Recorded.Add(inspection);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class AuditSqlServerContext : DbContext
    {
        protected override void OnConfiguring(
            DbContextOptionsBuilder optionsBuilder
        ) =>
            optionsBuilder.UseSqlServer(
                "Server=unused;Database=unused;Trusted_Connection=True;TrustServerCertificate=True"
            );

        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder
                .ApplyTasselliAuditTables("audit")
                .ApplyTasselliAuditRetirements("audit");
    }
}
