using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Auditing;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The transaction that writes a batch of access chain seals.
public sealed class AccessSealCommitTests
{
    [Fact]
    public async Task ASealBatchSendsNoSavepointAndARetrySealsOnce()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.FailAsync();
        await f.FailAsync();
        await f.FailAsync();
        var savepoints = new Savepoints();
        var commit = new FailingCommit();
        var source = new EfAccessChainSource<AccessChainContext>(
            new Factory(
                new DbContextOptionsBuilder<AccessChainContext>()
                    .UseSqlite(
                        "Data Source=" + f.Path + ";Pooling=False",
                        sqlite =>
                            sqlite.ExecutionStrategy(
                                dependencies => new RetryingStrategy(
                                    dependencies
                                )
                            )
                    )
                    .AddInterceptors(savepoints, commit)
                    .Options
            )
        );

        commit.Arm();
        long sealedRows = await new AuditChainSealer(
            new AuditSealerSettings { CheckpointEvery = 100 },
            f.Signer,
            [],
            f.Clock
        ).SealAsync(source, "Access:default", "sealer-a", default);

        Assert.False(commit.Armed);
        Assert.Equal(3, sealedRows);
        Assert.Equal(0, savepoints.Count);
        Assert.Equal(0, await f.PendingCountAsync());
        await using AccessChainContext context = f.CreateDbContext();
        long[] sequences = await context
            .Set<AccessSealRecord>()
            .OrderBy(row => row.Sequence)
            .Select(row => row.Sequence)
            .ToArrayAsync();
        Assert.Equal(3, sequences.Distinct().Count());
        Assert.Equal(sequences[0] + 2, sequences[^1]);
        Assert.Empty((await f.VerifyAsync()).Issues);
    }

    [Fact]
    public Task SqliteTwoSealersOfOneChainSealEachEventOnce() =>
        TwoSealersAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTwoSealersOfOneChainSealEachEventOnce() =>
        TwoSealersAsync(postgres: true);

    // The second sealer's clock runs past the lease, so it takes the chain
    // over in the middle of the first one's batches.
    private static async Task TwoSealersAsync(bool postgres)
    {
        await using var f = AccessChainFixture.WithContext(postgres);
        await f.InitializeAsync();
        for (int i = 0; i < 24; i++)
        {
            await f.FailAsync();
        }
        int events = await f.PendingCountAsync();
        var ahead = new TestClock(f.Clock.GetUtcNow().AddMinutes(1));

        long[] counts = await Task.WhenAll(
            Task.Run(() => SealAllAsync("sealer-a", f.Clock)),
            Task.Run(() => SealAllAsync("sealer-b", ahead))
        );

        Assert.Equal(24, events);
        Assert.Equal(events, counts.Sum());
        await using AccessChainContext context = f.CreateDbContext();
        Assert.Equal(
            Enumerable.Range(1, events).Select(value => (long)value),
            await context
                .Set<AccessSealRecord>()
                .OrderBy(row => row.Sequence)
                .Select(row => row.Sequence)
                .ToArrayAsync()
        );
        Assert.NotNull(await f.SignHeadAsync());
        Assert.Empty((await f.VerifyAsync()).Issues);

        async Task<long> SealAllAsync(string owner, TimeProvider clock)
        {
            var sealer = new AuditChainSealer(
                new AuditSealerSettings { BatchSize = 2 },
                f.Signer,
                [],
                clock
            );
            long total = 0;
            while (await f.PendingCountAsync() > 0)
            {
                total += await sealer.SealAsync(
                    f.Source,
                    "Access:default",
                    owner,
                    default
                );
            }
            return total;
        }
    }

    private sealed class Factory(DbContextOptions<AccessChainContext> options)
        : IDbContextFactory<AccessChainContext>
    {
        public AccessChainContext CreateDbContext() => new(options);
    }

    private sealed class Savepoints : DbTransactionInterceptor
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public override ValueTask<InterceptionResult> CreatingSavepointAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _count);
            return ValueTask.FromResult(result);
        }
    }
}
