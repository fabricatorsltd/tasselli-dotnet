using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication;
using Tasselli.Detection;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Registry;

namespace Tasselli.Integrations.Tests;

// The security alert and decoy steps of RFC 0021 against the real stores and
// dispatcher.
public sealed class DetectionRecoveryTests
{
    private const string Alerts = "tasselli.alerts";
    private const string Decoys = "tasselli.decoys";

    [Fact]
    public Task Alerts_are_sent_again_in_production_and_end_in_a_copy() =>
        AlertsAsync(DetectionProvider.Sqlite);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Server_alerts_are_sent_again_in_production_and_end_in_a_copy() =>
        AlertsAsync(DetectionProvider.Postgres);

    [Fact]
    public Task Alerts_left_by_a_stopped_run_end_in_the_next_one() =>
        InterruptedAsync(DetectionProvider.Sqlite);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Server_alerts_left_by_a_stopped_run_end_in_the_next_one() =>
        InterruptedAsync(DetectionProvider.Postgres);

    [Fact]
    public Task The_decoy_registry_gets_empty_rows_only_when_it_has_none() =>
        EmptyRegistryAsync(DetectionProvider.Sqlite);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Server_the_decoy_registry_gets_empty_rows_only_when_it_has_none() =>
        EmptyRegistryAsync(DetectionProvider.Postgres);

    [Fact]
    public Task A_copy_deletes_the_decoy_registry() =>
        DeletedRegistryAsync(DetectionProvider.Sqlite);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Server_a_copy_deletes_the_decoy_registry() =>
        DeletedRegistryAsync(DetectionProvider.Postgres);

    [Fact]
    public Task A_host_with_another_decoy_key_starts_after_a_copy() =>
        OtherKeyAsync(DetectionProvider.Sqlite);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Server_a_host_with_another_decoy_key_starts_after_a_copy() =>
        OtherKeyAsync(DetectionProvider.Postgres);

    [Fact]
    public async Task Alerts_and_decoys_bring_one_step_each()
    {
        await using var host = new Host(DetectionProvider.Sqlite);
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();

        IRecoveryStep[] steps =
        [
            .. scope.ServiceProvider.GetServices<IRecoveryStep>(),
        ];

        Assert.Equal([Alerts, Decoys], steps.Select(step => step.Name));
        foreach (IRecoveryStep step in steps)
        {
            Assert.Equal(RecoveryStage.Outgoing, step.Stage);
            Assert.True(await step.AppliesAsync(default));
        }
    }

    private static async Task AlertsAsync(DetectionProvider kind)
    {
        await using var host = new Host(kind);
        await host.AddAlertsAsync(1, AlertDeliveryState.Pending);
        await host.AddAlertsAsync(1, AlertDeliveryState.Leased);
        await host.AddAlertsAsync(1, AlertDeliveryState.Delivered);
        string before = await host.AlertsSnapshotAsync();

        RecoveryStepResult production = await host.RunAsync(
            Alerts,
            new FakeRecoveryContext()
        );

        Assert.Equal(RecoveryOutcome.Done, production.Outcome);
        Assert.Equal(2, production.Counts["repeated"]);
        Assert.Equal(before, await host.AlertsSnapshotAsync());
        RecoveryStepResult counted = await host.RunAsync(
            Alerts,
            new FakeRecoveryContext
            {
                Purpose = RecoveryPurpose.Copy,
                Apply = false,
            }
        );
        Assert.Equal(2, counted.Counts["ended"]);
        Assert.Equal(before, await host.AlertsSnapshotAsync());

        RecoveryStepResult copy = await host.RunAsync(Alerts, Copy());

        Assert.Equal(2, copy.Counts["ended"]);
        SecurityAlertDeliveryRecord[] failed =
        [
            .. (await host.AlertRowsAsync()).Where(row =>
                row.State == AlertDeliveryState.Failed
            ),
        ];
        Assert.Equal(2, failed.Length);
        long bucket = host.Crypto.Bucket(host.Clock.GetUtcNow());
        Assert.All(failed, row =>
        {
            Assert.Equal(row.CreatedBucket, row.DueUtcTicks);
            Assert.Equal(bucket, row.CompletedBucket);
            Assert.Null(row.LeaseToken);
            Assert.Null(row.LeaseExpiresUtcTicks);
            Assert.Null(row.LastFailure);
            Assert.Null(row.LastStatusCode);
        });
        host.Clock.Advance(TimeSpan.FromHours(1));
        Assert.Equal(0, await host.DispatchAsync());
        Assert.Equal(0, (await host.RunAsync(Alerts, Copy())).Counts["ended"]);
    }

    private static async Task InterruptedAsync(DetectionProvider kind)
    {
        await using var host = new Host(kind);
        await host.AddAlertsAsync(
            RecoveryWork.PageSize + 1,
            AlertDeliveryState.Pending
        );

        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            host.RunAsync(
                Alerts,
                new FakeRecoveryContext
                {
                    Purpose = RecoveryPurpose.Copy,
                    LoseLeaseAt = 2,
                }
            )
        );
        RecoveryStepResult rest = await host.RunAsync(Alerts, Copy());

        Assert.Equal(1, rest.Counts["ended"]);
        Assert.All(await host.AlertRowsAsync(), row =>
            Assert.Equal(AlertDeliveryState.Failed, row.State)
        );
    }

    private static async Task EmptyRegistryAsync(DetectionProvider kind)
    {
        await using var host = new Host(kind);

        RecoveryStepResult counted = await host.RunAsync(
            Decoys,
            new FakeRecoveryContext { Apply = false }
        );
        Assert.Equal(64, counted.Counts["created"]);
        Assert.Empty(await host.ShardsAsync());

        RecoveryStepResult written = await host.RunAsync(
            Decoys,
            new FakeRecoveryContext()
        );
        Assert.Equal(64, written.Counts["created"]);
        Assert.Equal(64, (await host.ShardsAsync()).Length);
        // The first load of the next start, which is strict.
        await host.StartCatalogAsync();

        // A registry with rows is left as it is, one with a row missing too.
        await host.RemoveShardAsync(7);
        DecoyRegistryShardRecord[] before = await host.ShardsAsync();
        RecoveryStepResult kept = await host.RunAsync(
            Decoys,
            new FakeRecoveryContext()
        );
        Assert.Equal(0, kept.Counts["created"]);
        Assert.Equal(
            before.Select(row => Convert.ToBase64String(row.Ciphertext)),
            (await host.ShardsAsync()).Select(row =>
                Convert.ToBase64String(row.Ciphertext)
            )
        );
    }

    private static async Task DeletedRegistryAsync(DetectionProvider kind)
    {
        await using var host = new Host(kind);
        await host.RunAsync(Decoys, new FakeRecoveryContext());
        RecoveryStepResult counted = await host.RunAsync(
            Decoys,
            new FakeRecoveryContext
            {
                Purpose = RecoveryPurpose.Copy,
                Apply = false,
            }
        );
        Assert.Equal(64, counted.Counts["deleted"]);
        Assert.Equal(64, (await host.ShardsAsync()).Length);
        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            host.RunAsync(
                Decoys,
                new FakeRecoveryContext
                {
                    Purpose = RecoveryPurpose.Copy,
                    LoseLeaseAt = 1,
                }
            )
        );
        Assert.Equal(64, (await host.ShardsAsync()).Length);

        RecoveryStepResult deleted = await host.RunAsync(Decoys, Copy());

        Assert.Equal(64, deleted.Counts["deleted"]);
        Assert.Empty(await host.ShardsAsync());
        Assert.Equal(
            0,
            (await host.RunAsync(Decoys, Copy())).Counts["deleted"]
        );
    }

    // A test host has a decoy key of its own, which is why a copy deletes
    // the registry.
    private static async Task OtherKeyAsync(DetectionProvider kind)
    {
        await using var production = new Host(kind);
        await production.StartCatalogAsync();
        await using var test = new Host(kind, production, decoyKey: 61);
        await Assert.ThrowsAnyAsync<Exception>(test.StartCatalogAsync);

        await test.RunAsync(Decoys, Copy());

        await test.StartCatalogAsync();
    }

    private static FakeRecoveryContext Copy() =>
        new() { Purpose = RecoveryPurpose.Copy };

    private sealed class RecoveryDb(DbContextOptions<RecoveryDb> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.AddTasselliSecurityAlertTables();
            modelBuilder.AddTasselliDecoyRegistryTable();
        }
    }

    // Alerts and decoys as a product registers them; no hosted service runs.
    private sealed class Host : IAsyncDisposable
    {
        private const string Sink = "sink";

        private readonly ProviderDatabase<RecoveryDb> _database;
        private readonly bool _owns;
        private readonly AlertDispatcherTests.ScriptedSink _sink = new(Sink);

        public TestClock Clock { get; } = DetectionTestTime.Clock();

        public ServiceProvider Services { get; }

        public IDetectionCrypto Crypto =>
            Services.GetRequiredService<IDetectionCrypto>();

        // With shared, another host over the same database.
        public Host(
            DetectionProvider kind,
            Host? shared = null,
            byte decoyKey = 60
        )
        {
            _owns = shared is null;
            _database = shared?._database
                ?? new(kind, options => new RecoveryDb(options));
            using var key = ECDiffieHellman.Create(
                ECCurve.NamedCurves.nistP256
            );
            string recipient = key.ExportSubjectPublicKeyInfoPem();
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<TimeProvider>(Clock);
            services.AddSingleton<IDbContextFactory<RecoveryDb>>(_database);
            services.AddSingleton<ISecurityAlertSink>(_sink);
            services.AddTasselliSecurityAlerts<RecoveryDb>(options =>
                options.Key = DetectionTestTime.Key(1)
            );
            services.AddTasselliDecoys<RecoveryDb>(options =>
            {
                options.Key = DetectionTestTime.Key(decoyKey);
                options.EscrowRecipients = [recipient];
                options.ProvisioningActorKey = "svc:provisioning";
            });
            services.Configure<StrongAuthenticationOptions>(options =>
                options.Authority = "recovery"
            );
            Services = services.BuildServiceProvider();
        }

        public Task StartCatalogAsync() =>
            Services
                .GetRequiredService<DecoyCatalog>()
                .InitializeAsync(default);

        public async Task<RecoveryStepResult> RunAsync(
            string name,
            RecoveryContext context
        )
        {
            await using AsyncServiceScope scope = Services.CreateAsyncScope();
            return await scope
                .ServiceProvider.GetServices<IRecoveryStep>()
                .Single(step => step.Name == name)
                .RunAsync(context, default);
        }

        public Task<int> DispatchAsync() =>
            Services
                .GetRequiredService<SecurityAlertDispatcher<RecoveryDb>>()
                .DispatchOnceAsync();

        public async Task AddAlertsAsync(int count, AlertDeliveryState state)
        {
            long bucket = Crypto.Bucket(Clock.GetUtcNow());
            bool leased = state == AlertDeliveryState.Leased;
            await using RecoveryDb context = _database.CreateDbContext();
            context.AddRange(
                Enumerable
                    .Range(0, count)
                    .Select(_ => new SecurityAlertDeliveryRecord
                    {
                        Id = Guid.NewGuid(),
                        AlertId = Guid.NewGuid(),
                        Sink = Sink,
                        State = state,
                        DueUtcTicks = bucket + 1,
                        LeaseToken = leased ? Guid.NewGuid() : null,
                        LeaseExpiresUtcTicks = leased
                            ? Clock.GetUtcNow().AddMinutes(1).UtcTicks
                            : null,
                        LastStatusCode = 503,
                        LastFailure = 1,
                        Sealed = [1],
                        CreatedBucket = bucket,
                    })
            );
            await context.SaveChangesAsync();
        }

        public async Task<SecurityAlertDeliveryRecord[]> AlertRowsAsync()
        {
            await using RecoveryDb context = _database.CreateDbContext();
            return await context
                .Set<SecurityAlertDeliveryRecord>()
                .AsNoTracking()
                .OrderBy(row => row.Id)
                .ToArrayAsync();
        }

        public async Task<string> AlertsSnapshotAsync() =>
            string.Join(
                ';',
                (await AlertRowsAsync()).Select(row =>
                    $"{row.State} {row.DueUtcTicks} {row.LeaseToken}"
                )
            );

        public async Task<DecoyRegistryShardRecord[]> ShardsAsync()
        {
            await using RecoveryDb context = _database.CreateDbContext();
            return await context
                .Set<DecoyRegistryShardRecord>()
                .AsNoTracking()
                .OrderBy(row => row.ShardId)
                .ToArrayAsync();
        }

        public async Task RemoveShardAsync(int shard)
        {
            await using RecoveryDb context = _database.CreateDbContext();
            await context
                .Set<DecoyRegistryShardRecord>()
                .Where(row => row.ShardId == shard)
                .ExecuteDeleteAsync();
        }

        public async ValueTask DisposeAsync()
        {
            await Services.DisposeAsync();
            if (_owns)
            {
                await _database.DisposeAsync();
            }
        }
    }
}
