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
