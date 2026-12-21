using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The statements the audit paths spend.
public sealed class AuditRoundTripTests
{
    [Fact]
    public async Task ASealCommitOpensNoSavepoint()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b");
        var savepoints = new SavepointCounter();
        var source = new EfRecordsChainSource<AuditTestContext>(
            new InterceptedFactory(f, savepoints)
        );

        Assert.Equal(
            2,
            await f.Sealer()
                .SealAsync(
                    source,
                    "Records:default",
                    "sealer-a",
                    CancellationToken.None
                )
        );
        Assert.Equal(0, savepoints.Created);
    }

    private sealed class InterceptedFactory(
        AuditFixture fixture,
        params IInterceptor[] interceptors
    ) : IDbContextFactory<AuditTestContext>
    {
        public AuditTestContext CreateDbContext() =>
            new(
                new DbContextOptionsBuilder<AuditTestContext>()
                    .UseSqlite(
                        "Data Source="
                            + fixture.Path
                            + ";Pooling=False;Default Timeout=30"
                    )
                    .AddInterceptors(interceptors)
                    .Options
            );
    }
}
