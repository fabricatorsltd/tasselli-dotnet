using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Which checkpoints the sealers sign: several databases with one chain id,
// deleted checkpoints, full scan pages and scans that fail.
public sealed partial class AuditChainTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OneSealerSignsTheSameChainIdOfTwoDatabases(
        bool throughFactory
    )
    {
        await using var a = new AuditFixture();
        await using var b = new AuditFixture();
        await a.InitializeAsync();
        await b.InitializeAsync();
        using AuditSealer sealer = Manual(a);

        for (int pass = 1; pass <= 24; pass++)
        {
            foreach (AuditFixture f in new[] { a, b })
            {
                await f.AddBatchesAsync("p" + pass);
                f.Clock.Advance(TimeSpan.FromHours(2));
            }
            foreach (AuditFixture f in new[] { a, b })
            {
                Assert.Equal(
                    1,
                    throughFactory
                        ? await sealer.SealAsync(f, Chain)
                        : await sealer.SealAsync(f.Source, Chain)
                );
                Assert.Equal(pass, await SignedToAsync(f));
            }
        }
    }

    [Fact]
    public async Task OneSealerSignsTheIdleChainsOfTwoDatabases()
    {
        await using var a = new AuditFixture();
        await using var b = new AuditFixture();
        using AuditSealer sealer = Manual(a);
        foreach (AuditFixture f in new[] { a, b })
        {
            await f.InitializeAsync();
            await f.AddBatchesAsync("a");
            await UnsignedSealAsync(f);
            Assert.NotNull(await sealer.CheckpointAsync(f.Source, Chain));
        }
    }

    [Fact]
    public async Task TwoTargetsWithTheSameChainIdAreBothSigned()
    {
        await using var a = new AuditFixture();
        await using var b = new AuditFixture();
        await a.InitializeAsync();
        await b.InitializeAsync();
        await a.AddBatchesAsync("a");
        await b.AddBatchesAsync("a");
        var first = new ScanCountingSource(a.Source);
        var second = new ScanCountingSource(b.Source);
        using AuditSealer hosted = Sealer(
            a,
            new AuditSealerOptions
            {
                PollInterval = TimeSpan.FromMilliseconds(10),
                IdleInterval = TimeSpan.FromMilliseconds(10),
                CheckpointScanInterval = TimeSpan.FromDays(1),
            },
            [first, second]
        );

        await RunAsync(hosted, async timeout =>
        {
            await PassesAsync(second, 5, timeout);
            Assert.Equal(1, await SignedToAsync(a));
            Assert.Equal(1, await SignedToAsync(b));

            // The checkpoint of the first target is now newer than that of
            // the second, at the sequence the second one reaches next.
            a.Clock.Advance(TimeSpan.FromHours(2));
            b.Clock.Advance(TimeSpan.FromHours(2));
            await a.AddBatchesAsync("b");
            await PassesAsync(second, 5, timeout);
            Assert.Equal(2, await SignedToAsync(a));
            await b.AddBatchesAsync("b");
            await PassesAsync(second, 5, timeout);
            Assert.Equal(2, await SignedToAsync(b));
            // No scan signed it: the seal alone did.
            Assert.Equal(1, second.Lists);
        });
    }

    // The sealer cannot tell the databases of two sources apart.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARefusedChainOfOneSourceDoesNotHoldTheSameChainIdOfAnother(
        bool throughFactory
    )
    {
        await using AuditFixture a = await SealedAsync(false, 6);
        await using var b = new AuditFixture();
        await b.InitializeAsync();
        await b.AddBatchesAsync("a");
        await RewriteFromAsync(a, 2);
        await DeleteCheckpointsAsync(a, 3);
        using AuditSealer sealer = Manual(a);

        foreach (AuditFixture f in new[] { a, b })
        {
            Assert.Equal(
                f == a ? 0 : 1,
                throughFactory
                    ? await sealer.SealAsync(f, Chain)
                    : await sealer.SealAsync(f.Source, Chain)
            );
        }

        Assert.Equal(3, await SignedToAsync(a));
        Assert.Equal(1, await SignedToAsync(b));
    }

    [Fact]
    public async Task ARefusedChainOfASourceIsVerifiedOncePerCall()
    {
        await using AuditFixture f = await SealedAsync(false, 6);
        await RewriteFromAsync(f, 2);
        await DeleteCheckpointsAsync(f, 3);
        await f.AddBatchesAsync("a", "b", "c", "d", "e", "f", "g");
        var counting = new ScanCountingSource(f.Source);
        using AuditSealer sealer = Manual(f);

        // Three batches, each one due a checkpoint.
        Assert.Equal(7, await sealer.SealAsync(counting, Chain));
        Assert.Equal(1, counting.Scans);
        Assert.Equal(0, await sealer.SealAsync(counting, Chain));
        Assert.Equal(2, counting.Scans);
    }

    [Fact]
    public async Task ARefusedChainOfOneTargetDoesNotHoldTheSameChainIdOfAnother()
    {
        await using AuditFixture a = await SealedAsync(false, 6);
        await using var b = new AuditFixture();
        await b.InitializeAsync();
        await b.AddBatchesAsync("a");
        await RewriteFromAsync(a, 2);
        await DeleteCheckpointsAsync(a, 3);
        using AuditSealer sealer = Manual(a, a.Source, b.Source);

        await sealer.SealPendingAsync();

        Assert.Equal(3, await SignedToAsync(a));
        Assert.Equal(1, await SignedToAsync(b));
    }

    [Fact]
    public async Task ACheckpointDeletedFromAQuietChainIsSignedAgain()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using AuditSealer sealer = Manual(f, f.Source);
        await f.AddBatchesAsync("a");
        await sealer.SealPendingAsync();
        Assert.Equal(1, await SignedToAsync(f));
        await DeleteCheckpointsAsync(f, 0);

        f.Clock.Advance(TimeSpan.FromDays(3));
        await sealer.SealPendingAsync();

        Assert.Equal(1, await SignedToAsync(f));
    }

    // The checkpoint at 6 is deleted and the entries from one on rewritten:
    // the one at 3 still links to a rewrite from 5, not to one from 2.
    [Theory]
    [InlineData(5, 6, 0)]
    [InlineData(2, 3, 1)]
    public async Task AChainRewrittenAfterItsCheckpointWasDeletedIsSignedOnlyWhenItFollows(
        long from,
        long signedTo,
        long refusals
    )
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using AuditSealer sealer = Manual(f, f.Source);
        await f.AddBatchesAsync("a", "b", "c", "d", "e", "f");
        await sealer.SealPendingAsync();
        Assert.Equal(6, await SignedToAsync(f));
        await RewriteFromAsync(f, from);
        await DeleteCheckpointsAsync(f, 3);
        long refused = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Auditing"
                && instrument.Name == "tasselli.audit.checkpoints_refused"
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
                    Interlocked.Add(ref refused, value);
                }
            }
        );
        listener.Start();
        CountsFailures.Value = true;

        f.Clock.Advance(TimeSpan.FromDays(3));
        await sealer.SealPendingAsync();

        Assert.Equal(signedTo, await SignedToAsync(f));
        Assert.Equal(refusals, refused);
    }

    [Fact]
    public async Task AFullScanPageThatSignedIsFollowedByTheNextAtTheNextPoll()
    {
        await using AuditFixture f = await QuietAsync(5);
        var counting = new ScanCountingSource(f.Source);
        using AuditSealer hosted = Hosted(f, 2, counting);

        await RunAsync(hosted, async timeout =>
        {
            // The clock never moves: every page belongs to one scan.
            while (await UnsignedAsync(f) > 0)
            {
                await Task.Delay(10, timeout);
            }
            await PassesAsync(counting, 5, timeout);
            Assert.Equal(3, counting.Lists);
        });
    }

    [Fact]
    public async Task RefusedChainsAreEachVerifiedOncePerScan()
    {
        await using AuditFixture f = await QuietAsync(3);
        await ForgeHeadsAsync(f, "t0", "t1", "t2");
        // A refusal is held for one tick and every read takes longer, so only
        // the scan remembers it.
        var counting = new ScanCountingSource(
            new EfRecordsChainSource<AuditTestContext>(_ =>
            {
                f.Clock.Advance(TimeSpan.FromMilliseconds(1));
                return ValueTask.FromResult<DbContext>(f.CreateDbContext());
            })
        );
        using AuditSealer hosted = Sealer(
            f,
            new AuditSealerOptions
            {
                PollInterval = TimeSpan.FromMilliseconds(10),
                IdleInterval = TimeSpan.FromMilliseconds(10),
                ChainsPerPass = 2,
                CheckpointInterval = TimeSpan.FromTicks(1),
            },
            [counting]
        );

        await RunAsync(hosted, async timeout =>
        {
            await PassesAsync(counting, 10, timeout);
            Assert.Equal(3, counting.Scans);
            Assert.Equal(2, counting.Lists);
        });
    }

    // The refused chains were never signed, so they sort first and fill a page.
    [Fact]
    public async Task RefusedChainsDoNotKeepTheHostedScanFromTheChainsBehind()
    {
        await using AuditFixture f = await QuietAsync(5);
        await ForgeHeadsAsync(f, "t0", "t1");
        var counting = new ScanCountingSource(f.Source);
        using AuditSealer hosted = Hosted(f, 2, counting);

        await RunAsync(hosted, async timeout =>
        {
            await PassesAsync(counting, 10, timeout);
            Assert.Equal(
                ["Records:t0", "Records:t1"],
                await UnsignedIdsAsync(f)
            );
            Assert.Equal(3, counting.Lists);
            Assert.Equal(5, counting.Scans);
        });
    }

    [Fact]
    public async Task RefusedChainsDoNotKeepSealPendingFromTheChainsBehind()
    {
        await using AuditFixture f = await QuietAsync(5);
        await ForgeHeadsAsync(f, "t0", "t1");
        var counting = new ScanCountingSource(f.Source);
        using AuditSealer sealer = Sealer(
            f,
            new AuditSealerOptions { ChainsPerPass = 2 },
            [counting]
        );

        // One page per call: the refused chains, then two and one more.
        foreach (int unsigned in new[] { 5, 3, 2, 2 })
        {
            await sealer.SealPendingAsync();
            Assert.Equal(unsigned, await UnsignedAsync(f));
        }
        Assert.Equal(["Records:t0", "Records:t1"], await UnsignedIdsAsync(f));
        Assert.Equal(5, counting.Scans);
    }

    [Fact]
    public async Task ARefusedChainThatIsGoneDoesNotLengthenThePage()
    {
        await using AuditFixture f = await QuietAsync(5);
        await ForgeHeadsAsync(f, "t0", "t1");
        using AuditSealer sealer = Sealer(
            f,
            new AuditSealerOptions { ChainsPerPass = 2 },
            [f.Source]
        );
        await sealer.SealPendingAsync();
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditChainHeadRecord>()
                .Where(head =>
                    head.ChainId == "Records:t0" || head.ChainId == "Records:t1"
                )
                .ExecuteDeleteAsync();
        }

        await sealer.SealPendingAsync();
        Assert.Equal(1, await UnsignedAsync(f));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AFailedScanBacksOffAndLeavesTheOtherTargetAlone(
        bool failingFirst
    )
    {
        await using AuditFixture failing = await QuietAsync(1);
        await using AuditFixture healthy = await QuietAsync(1);
        // The chain is verified, then its checkpoint cannot be written.
        var broken = new ScanCountingSource(failing.Source)
        {
            RefusesCheckpoints = true,
        };
        var counting = new ScanCountingSource(healthy.Source);
        using AuditSealer hosted = failingFirst
            ? Hosted(healthy, 100, broken, counting)
            : Hosted(healthy, 100, counting, broken);
        var poll = TimeSpan.FromMilliseconds(10);

        await RunAsync(hosted, async timeout =>
        {
            // Failed at 0, 1 and 3 polls: the delay doubles.
            for (int polls = 0; polls < 7; polls++)
            {
                await PassesAsync(broken, 3, timeout);
                Assert.Equal(
                    polls < 1 ? 1
                        : polls < 3 ? 2
                        : 3,
                    broken.Scans
                );
                healthy.Clock.Advance(poll);
            }
            await PassesAsync(counting, 3, timeout);
            Assert.Equal(0, await UnsignedAsync(healthy));
            Assert.Equal(1, counting.Lists);
            // The one at 7 polls failed too; the next is at 15.
            Assert.Equal(4, broken.Scans);

            broken.RefusesCheckpoints = false;
            healthy.Clock.Advance(8 * poll);
            await PassesAsync(broken, 3, timeout);
            Assert.Equal(0, await UnsignedAsync(failing));
            Assert.Equal(5, broken.Scans);
        });
    }

    [Fact]
    public void AScanGateIsDueOncePerIntervalAndAfterTheClockWasSetBack()
    {
        var gate = new CheckpointScanGate();
        Assert.True(gate.Due(1_000, 10));
        // Only a finished scan closes it.
        Assert.True(gate.Due(1_000, 10));
        gate.Close(1_000, 10);
        Assert.False(gate.Due(1_000, 10));
        Assert.False(gate.Due(1_009, 10));
        Assert.True(gate.Due(1_010, 10));
        Assert.True(gate.Due(999, 10));
        Assert.True(gate.Due(5, 10));
    }

    [Fact]
    public void AFailedScanClosesTheGateForADelayThatDoublesUpToTheInterval()
    {
        var gate = new CheckpointScanGate();
        long now = 1_000;
        foreach (long delay in new long[] { 3, 6, 10, 10 })
        {
            gate.Fail(now, 3, 10);
            Assert.False(gate.Due(now + delay - 1, 10));
            Assert.True(gate.Due(now + delay, 10));
            now += delay;
        }
        gate.Close(now, 10);
        gate.Fail(now, 3, 10);
        Assert.False(gate.Due(now + 2, 10));
        Assert.True(gate.Due(now + 3, 10));
        // A poll interval above the scan interval.
        gate.Close(now, 10);
        gate.Fail(now, 30, 10);
        Assert.False(gate.Due(now + 9, 10));
        Assert.True(gate.Due(now + 10, 10));
    }

    [Fact]
    public async Task ASignedPageEndsTheBackOffOfTheScan()
    {
        var gate = new CheckpointScanGate();
        var clock = new TestClock(AuditFixture.Start);
        var poll = TimeSpan.FromSeconds(1);
        int pages = 0;

        await FailAsync();
        clock.Advance(poll);
        await FailAsync();
        clock.Advance(2 * poll);
        Assert.True(await PageAsync(() => Task.FromResult(true)));
        await FailAsync();
        clock.Advance(poll);
        Assert.False(await PageAsync(() => Task.FromResult(false)));
        Assert.Equal(5, pages);

        Task<bool> PageAsync(Func<Task<bool>> page) =>
            gate.RunAsync(
                () =>
                {
                    pages++;
                    return page();
                },
                poll,
                TimeSpan.FromMinutes(5),
                clock,
                default
            );

        async Task FailAsync() =>
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                PageAsync(() => throw new InvalidOperationException())
            );
    }

    // A sealer for hosts with their own scheduler.
    private static AuditSealer Manual(
        AuditFixture f,
        params IAuditChainSource[] sources
    ) =>
        Sealer(
            f,
            new AuditSealerOptions { BatchSize = 3, CheckpointEvery = 3 },
            sources
        );

    private static AuditSealer Hosted(
        AuditFixture f,
        int chainsPerPass,
        params IAuditChainSource[] sources
    ) =>
        Sealer(
            f,
            new AuditSealerOptions
            {
                PollInterval = TimeSpan.FromMilliseconds(10),
                IdleInterval = TimeSpan.FromMilliseconds(10),
                ChainsPerPass = chainsPerPass,
            },
            sources
        );

    private static AuditSealer Sealer(
        AuditFixture f,
        AuditSealerOptions options,
        IAuditChainSource[] sources,
        ILogger<AuditSealer>? logger = null
    ) =>
        new(
            sources.Select(source => new AuditSealingTarget(source)),
            [],
            Microsoft.Extensions.Options.Options.Create(options),
            f.Signer,
            [],
            f.Clock,
            logger ?? NullLogger<AuditSealer>.Instance
        );

    private static async Task RunAsync(
        AuditSealer hosted,
        Func<CancellationToken, Task> check
    )
    {
        await hosted.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(10)
            );
            await check(timeout.Token);
        }
        finally
        {
            await hosted.StopAsync(default);
        }
    }

    private static async Task PassesAsync(
        ScanCountingSource source,
        int more,
        CancellationToken cancellationToken
    )
    {
        int seen = source.Passes;
        while (source.Passes < seen + more)
        {
            await Task.Delay(10, cancellationToken);
        }
    }

    // A database whose chains, one per tenant, are sealed and never signed.
    private static async Task<AuditFixture> QuietAsync(int chains)
    {
        var f = new AuditFixture(tenants: true);
        await f.InitializeAsync();
        var unsigned = new AuditChainSealer(f.Settings, null, [], f.Clock);
        using (f.Scope.RunAs(new AuditActor("job-1", AuditActorKind.Service)))
        {
            for (int index = 0; index < chains; index++)
            {
                await using AuditTestContext db = f.CreateDbContext();
                db.Add(new AuditBatch { Tenant = "t" + index, Name = "a" });
                await db.SaveChangesAsync();
                await unsigned.SealAsync(
                    f.Source,
                    "Records:t" + index,
                    "sealer-a",
                    default
                );
            }
        }
        Assert.Equal(chains, await UnsignedAsync(f));
        return f;
    }

    private static async Task<int> UnsignedAsync(AuditFixture f) =>
        (await f.Source.ListUncheckpointedChainsAsync(100, default)).Count;

    private static async Task<IEnumerable<string>> UnsignedIdsAsync(
        AuditFixture f
    ) =>
        (await f.Source.ListUncheckpointedChainsAsync(100, default)).Order(
            StringComparer.Ordinal
        );

    private static async Task ForgeHeadsAsync(
        AuditFixture f,
        params string[] tenants
    )
    {
        string[] chains = [.. tenants.Select(tenant => "Records:" + tenant)];
        string forged = new('0', 64);
        await using AuditTestContext db = f.CreateDbContext();
        await db.Set<AuditChainHeadRecord>()
            .Where(head => chains.Contains(head.ChainId))
            .ExecuteUpdateAsync(update =>
                update.SetProperty(head => head.ChainHash, forged)
            );
    }

    private static async Task<long?> SignedToAsync(AuditFixture f) =>
        (await f.Source.LastCheckpointAsync(Chain, default))?.Sequence;

    private static async Task DeleteCheckpointsAsync(AuditFixture f, long after)
    {
        await using AuditTestContext db = f.CreateDbContext();
        await db.Set<AuditCheckpointRecord>()
            .Where(row => row.Sequence > after)
            .ExecuteDeleteAsync();
    }
}
