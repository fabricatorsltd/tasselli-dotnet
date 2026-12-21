using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Security.DataProtection;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The capture switches over AddPooledDbContextFactory with a pool of one
// context, so every lease gets the instance of the one before.
public sealed class AuditCapturePoolTests
{
    private const string Partition = "default";

    [Fact]
    public async Task ASwitchThatNeverCommittedDoesNotReachTheNextLease()
    {
        await using PoolHost host = await PoolHost.CreateAsync();
        await host.SwitchAsync(false);
        await using (AuditTestContext db = await host.LeaseAsync())
        await using (await db.Database.BeginTransactionAsync())
        {
            await host.RecordAsync(db, true);
            await db.SaveChangesAsync();
            Assert.True(host.Cache.HasPending(db, Partition));
        }

        await using (AuditTestContext db = await host.LeaseAsync())
        {
            Assert.False(host.Cache.HasPending(db, Partition));
            await host.SaveBatchAsync(db);
        }
        Assert.Equal(0, await host.BatchEntriesAsync());
    }

    [Fact]
    public async Task ARetriedSwitchAppliesOnceItCommits()
    {
        await using PoolHost host = await PoolHost.CreateAsync(retry: true);
        await host.SwitchAsync(false);
        host.Commits.Arm();
        int attempts = 0;
        await using (AuditTestContext outer = await host.LeaseAsync())
        {
            await outer
                .Database.CreateExecutionStrategy()
                .ExecuteAsync(async () =>
                {
                    attempts++;
                    await using AuditTestContext db =
                        await host.Factory.CreateDbContextAsync();
                    await using IDbContextTransaction transaction =
                        await db.Database.BeginTransactionAsync();
                    Assert.False(host.Cache.HasPending(db, Partition));
                    await host.RecordAsync(db, true);
                    await db.SaveChangesAsync();
                    await transaction.CommitAsync();
                    Assert.False(host.Cache.HasPending(db, Partition));
                });
        }
        Assert.Equal(2, attempts);
        await using (
            AuditTestContext db = await host.Factory.CreateDbContextAsync()
        )
        {
            await host.SaveBatchAsync(db);
        }
        Assert.Equal(1, await host.BatchEntriesAsync());
    }

    // A transaction EF Core does not commit itself raises no event, so a read
    // between the save and that commit can leave the old switches cached.
    [Fact]
    public async Task TheNextLeaseClearsThePartitionOfTheOldSwitchOnce()
    {
        await using PoolHost host = await PoolHost.CreateAsync();
        var switches = new Dictionary<string, bool>(StringComparer.Ordinal)
        {
            ["batch"] = true,
        };
        await using (AuditTestContext db = await host.LeaseAsync())
        {
            host.Cache.Track(db, Partition);
            Store();
        }

        await using AuditTestContext next = await host.LeaseAsync();
        Assert.False(host.Cache.HasPending(next, Partition));
        Assert.Null(host.Cache.Find(Partition, 0));

        Store();
        await host.SaveBatchAsync(next);
        Assert.Same(switches, host.Cache.Find(Partition, 0));

        void Store() =>
            host.Cache.Store(
                Partition,
                host.Cache.Generation(Partition),
                switches,
                long.MaxValue
            );
    }

    private sealed class PoolHost : IAsyncDisposable
    {
        private readonly string _path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-audit-pool-" + Guid.NewGuid().ToString("N") + ".db"
        );
        private readonly ServiceProvider _services;
        private AuditTestContext? _instance;

        public FailingCommit Commits { get; } = new();
        public AuditCaptureCache Cache { get; }
        public IDbContextFactory<AuditTestContext> Factory { get; }

        private PoolHost(bool retry)
        {
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<ISecretProtector>(
                new DataProtectionSecretProtector(
                    new EphemeralDataProtectionProvider()
                )
            );
            services.AddPooledDbContextFactory<AuditTestContext>(
                options =>
                    options
                        .UseSqlite(
                            "Data Source=" + _path + ";Pooling=False",
                            sqlite =>
                            {
                                if (retry)
                                {
                                    sqlite.ExecutionStrategy(
                                        dependencies => new RetryingStrategy(
                                            dependencies
                                        )
                                    );
                                }
                            }
                        )
                        .AddInterceptors(Commits),
                poolSize: 1
            );
            services.AddTasselliSingleTenantDatabase<AuditTestContext>();
            services.AddTasselliAuditTrail<AuditTestContext>();
            services.AddTasselliChainCapturePolicy();
            _services = services.BuildServiceProvider(validateScopes: true);
            Cache = _services.GetRequiredService<AuditCaptureCache>();
            Factory = _services.GetRequiredService<
                IDbContextFactory<AuditTestContext>
            >();
        }

        public static async Task<PoolHost> CreateAsync(bool retry = false)
        {
            var host = new PoolHost(retry);
            await using AuditTestContext db = await host.LeaseAsync();
            await db.Database.EnsureCreatedAsync();
            return host;
        }

        public async Task<AuditTestContext> LeaseAsync()
        {
            AuditTestContext db = await Factory.CreateDbContextAsync();
            Assert.Same(_instance ??= db, db);
            return db;
        }

        public async Task RecordAsync(AuditTestContext db, bool enabled)
        {
            IAuditScope scope = _services.GetRequiredService<IAuditScope>();
            using (scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
            using (scope.Begin(authority: "company.settings"))
            {
                await _services
                    .GetRequiredService<IAuditCaptureSwitch>()
                    .RecordAsync(
                        db,
                        Partition,
                        "batch",
                        enabled,
                        new AuditReason("capture.switched"),
                        default
                    );
            }
        }

        public async Task SaveBatchAsync(AuditTestContext db)
        {
            IAuditScope scope = _services.GetRequiredService<IAuditScope>();
            using (scope.RunAs(AuditFixture.Staff with { ContextKey = null }))
            {
                db.Add(new AuditBatch { Name = "B" });
                await db.SaveChangesAsync();
            }
        }

        public async Task SwitchAsync(bool enabled)
        {
            await using AuditTestContext db = await LeaseAsync();
            await RecordAsync(db, enabled);
            await db.SaveChangesAsync();
        }

        public async Task<int> BatchEntriesAsync()
        {
            await using AuditTestContext db =
                await Factory.CreateDbContextAsync();
            return await db.Set<AuditEntryRecord>()
                .CountAsync(row => row.EntityType == "batch");
        }

        public async ValueTask DisposeAsync()
        {
            await _services.DisposeAsync();
            File.Delete(_path);
        }
    }
}
