using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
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

    [Fact]
    public async Task ASaveDetectsChangesOnceForEntriesAndOnceForEf()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        int detections = 0;
        await using var context = new AuditTestContext(
            new DbContextOptionsBuilder<AuditTestContext>()
                .UseSqlite(
                    "Data Source="
                        + f.Path
                        + ";Pooling=False;Default Timeout=30"
                )
                .UseTasselliAuditTrail(f.Services)
                .LogTo(
                    _ => Interlocked.Increment(ref detections),
                    [CoreEventId.DetectChangesStarting]
                )
                .Options
        );
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            context.Add(new AuditBatch { Name = "a" });
            await context.SaveChangesAsync();
        }

        // The interceptor reads Entries, which detects, and EF detects once
        // more before it writes.
        Assert.Equal(2, detections);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ASaveAsksTheCapturePolicyOncePerEntityTypeAndAgainOnTheNextSave(
        bool enabled
    )
    {
        var policy = new CountingPolicy(_ => enabled);
        await using var f = new AuditFixture(register: services =>
            services.AddSingleton<IAuditCapturePolicy>(policy)
        );
        await f.InitializeAsync();

        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.AddRange(
                new AuditBatch { Name = "a" },
                new AuditBatch { Name = "b" },
                new AuditBatch { Name = "c" }
            );
            await db.SaveChangesAsync();
            Assert.Equal(1, policy.Calls);

            // A policy that said "off" is asked again on every save.
            db.Add(new AuditBatch { Name = "d" });
            await db.SaveChangesAsync();
            Assert.Equal(2, policy.Calls);
        }
        Assert.Equal(enabled ? 4 : 0, (await f.EntriesAsync()).Count);
    }

    // The answers are kept per partition: one partition that is off neither
    // hides the other's records nor is captured with them.
    [Theory]
    [InlineData("t1")]
    [InlineData("t2")]
    public async Task ASaveAcrossTwoPartitionsCapturesOnlyTheOneThatIsOn(
        string on
    )
    {
        var policy = new CountingPolicy(partition => partition == on);
        await using var f = new AuditFixture(
            tenants: true,
            register: services =>
                services.AddSingleton<IAuditCapturePolicy>(policy)
        );
        await f.InitializeAsync();

        using (f.Scope.RunAs(new AuditActor("job-1", AuditActorKind.Service)))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.AddRange(
                new AuditBatch { Name = "a", Tenant = "t1" },
                new AuditBatch { Name = "b", Tenant = "t2" },
                new AuditBatch { Name = "c", Tenant = "t1" },
                new AuditBatch { Name = "d", Tenant = "t2" }
            );
            await db.SaveChangesAsync();
        }

        Assert.Equal(2, policy.Calls);
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(2, entries.Count);
        Assert.All(entries, entry =>
            Assert.Equal("Records:" + on, entry.ChainId)
        );
    }

    private sealed class CountingPolicy(Func<string, bool> enabled)
        : IAuditCapturePolicy
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<bool> IsEnabledAsync(
            string partition,
            string entityType,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _calls);
            return ValueTask.FromResult(enabled(partition));
        }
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
