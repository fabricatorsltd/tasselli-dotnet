using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Which checkpoints the sealers sign: several databases with one chain id and
// deleted checkpoints.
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
        using AuditSealer sealer = Manual(a, a.Source, b.Source);

        for (int pass = 1; pass <= 24; pass++)
        {
            foreach (AuditFixture f in new[] { a, b })
            {
                await f.AddBatchesAsync("p" + pass);
                f.Clock.Advance(TimeSpan.FromHours(2));
            }
            Assert.Equal(2, await sealer.SealPendingAsync());
            Assert.Equal(pass, await SignedToAsync(a));
            Assert.Equal(pass, await SignedToAsync(b));
        }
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

    private static AuditSealer Sealer(
        AuditFixture f,
        AuditSealerOptions options,
        IAuditChainSource[] sources
    ) =>
        new(
            sources.Select(source => new AuditSealingTarget(source)),
            [],
            Microsoft.Extensions.Options.Options.Create(options),
            f.Signer,
            [],
            f.Clock,
            NullLogger<AuditSealer>.Instance
        );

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
