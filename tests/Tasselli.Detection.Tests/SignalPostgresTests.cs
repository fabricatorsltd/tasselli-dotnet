using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection;
using Tasselli.Detection.Crypto;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Signals;

namespace Tasselli.Integrations.Tests;

public sealed class SignalPostgresTests
{
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task TwoStoresFlushingTheSameKeysMakeOneAlertEachWithExactCounts()
    {
        string connection = TestServer.ConnectionString(
            TestServer.NewDatabase("signals"),
            pooling: false
        );
        DbContextOptions<SignalTestContext> contextOptions =
            TestServer.Options<SignalTestContext>(connection);
        var factory = new FixedFactory(contextOptions);
        try
        {
            await using (SignalTestContext setup = factory.CreateDbContext())
            {
                await setup.Database.EnsureCreatedAsync();
            }
            var options = new DetectionOptions
            {
                Key = DetectionTestTime.Key(1),
            };
            IOptions<DetectionOptions> wrapped = Options.Create(options);
            TestClock clock = DetectionTestTime.Clock();
            NamedSink[] sinks = [new NamedSink("sink-a")];
            using var cryptoA = new DetectionCrypto(
                options.Key,
                options.BucketSize
            );
            using var cryptoB = new DetectionCrypto(
                options.Key,
                options.BucketSize
            );
            EfSignalStore<SignalTestContext> Node(DetectionCrypto crypto) =>
                new(
                    factory,
                    crypto,
                    new SignalPlaintextCodec(),
                    new AlertPlaintextCodec(),
                    new AlertAdmission(
                        crypto,
                        new DefaultAlertRouter(sinks),
                        sinks,
                        wrapped,
                        NullLogger<AlertAdmission>.Instance
                    ),
                    wrapped,
                    clock,
                    NullLogger<EfSignalStore<SignalTestContext>>.Instance
                );
            EfSignalStore<SignalTestContext> a = Node(cryptoA);
            EfSignalStore<SignalTestContext> b = Node(cryptoB);

            const int rounds = 5;
            const int keys = 6;
            for (int round = 0; round < rounds; round++)
            {
                SecuritySignal[] batch =
                [
                    .. Enumerable
                        .Range(1, keys)
                        .SelectMany(key =>
                            Enumerable
                                .Range(0, 3)
                                .Select(_ => new SecuritySignal(
                                    Guid.NewGuid(),
                                    "test.r" + round,
                                    SecuritySeverity.High,
                                    clock.GetUtcNow()
                                )
                                {
                                    SourcePartition = "ip:198.51.100." + key,
                                    PlacementKey = "p" + round,
                                })
                        ),
                ];
                await Task.WhenAll(
                    Task.Run(() => a.WriteAsync(batch, default)),
                    Task.Run(() => b.WriteAsync(batch, default))
                );
            }

            await using SignalTestContext verify = factory.CreateDbContext();
            Assert.Equal(
                rounds * keys * 6,
                await verify.Set<SecuritySignalRecord>().CountAsync()
            );
            Assert.Equal(
                rounds * keys,
                await verify.Set<SecurityAlertDeliveryRecord>().CountAsync()
            );
            List<SecurityAlertMarkerRecord> markers = await verify
                .Set<SecurityAlertMarkerRecord>()
                .AsNoTracking()
                .ToListAsync();
            SecurityAlertMarkerRecord[] dedup =
            [
                .. markers.Where(marker => marker.AlertId is not null),
            ];
            Assert.Equal(rounds * keys, dedup.Length);
            Assert.All(dedup, marker =>
            {
                Assert.Equal(6, marker.Count);
                Assert.Equal(1, marker.DeliveredCount);
            });
            long hour = AlertKeys.HourStart(clock.GetUtcNow().UtcTicks);
            string severityKey = cryptoA.MarkerKey(
                "cap",
                ["severity", "High", null!],
                hour
            );
            Assert.Equal(
                rounds * keys,
                markers.Single(marker => marker.Key == severityKey).Count
            );
        }
        finally
        {
            await using SignalTestContext cleanup = factory.CreateDbContext();
            await cleanup.Database.EnsureDeletedAsync();
        }
    }

    // EnableRetryOnFailure refuses a transaction its strategy does not run;
    // the flush and the window close run theirs inside it.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task SignalsAndWindowsAreWrittenUnderARetryingExecutionStrategy()
    {
        var builder = new DbContextOptionsBuilder<SignalTestContext>();
        TestServer.UseConnection(
            builder,
            TestServer.ConnectionString(
                TestServer.NewDatabase("signals"),
                pooling: false
            ),
            retry: true
        );
        var factory = new FixedFactory(builder.Options);
        try
        {
            await using (SignalTestContext setup = factory.CreateDbContext())
            {
                await setup.Database.EnsureCreatedAsync();
            }
            var options = new DetectionOptions
            {
                Key = DetectionTestTime.Key(1),
            };
            IOptions<DetectionOptions> wrapped = Options.Create(options);
            TestClock clock = DetectionTestTime.Clock();
            NamedSink[] sinks = [new NamedSink("sink-a")];
            using var crypto = new DetectionCrypto(
                options.Key,
                options.BucketSize
            );
            var store = new EfSignalStore<SignalTestContext>(
                factory,
                crypto,
                new SignalPlaintextCodec(),
                new AlertPlaintextCodec(),
                new AlertAdmission(
                    crypto,
                    new DefaultAlertRouter(sinks),
                    sinks,
                    wrapped,
                    NullLogger<AlertAdmission>.Instance
                ),
                wrapped,
                clock,
                NullLogger<EfSignalStore<SignalTestContext>>.Instance
            );
            SecuritySignal Signal() =>
                new(
                    Guid.NewGuid(),
                    "test.rule",
                    SecuritySeverity.High,
                    clock.GetUtcNow()
                )
                {
                    SourcePartition = "ip:198.51.100.7",
                    PlacementKey = "t1",
                };

            await store.WriteAsync([Signal(), Signal()], default);
            clock.Advance(TimeSpan.FromHours(1) + TimeSpan.FromSeconds(31));

            Assert.Equal(1, await store.CloseWindowsAsync(default));
            await using SignalTestContext verify = factory.CreateDbContext();
            Assert.Equal(
                2,
                await verify.Set<SecuritySignalRecord>().CountAsync()
            );
            Assert.Equal(
                2,
                await verify.Set<SecurityAlertDeliveryRecord>().CountAsync()
            );
        }
        finally
        {
            await using SignalTestContext cleanup = factory.CreateDbContext();
            await cleanup.Database.EnsureDeletedAsync();
        }
    }

    // The count stays at the largest number its column holds, and the
    // signals that follow are written.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ACountAtItsMaximumStaysThereAndSignalsAreWritten()
    {
        var factory = new FixedFactory(
            TestServer.Options<SignalTestContext>(
                TestServer.ConnectionString(
                    TestServer.NewDatabase("signals"),
                    pooling: false
                )
            )
        );
        try
        {
            await using (SignalTestContext setup = factory.CreateDbContext())
            {
                await setup.Database.EnsureCreatedAsync();
            }
            var options = new DetectionOptions
            {
                Key = DetectionTestTime.Key(1),
            };
            IOptions<DetectionOptions> wrapped = Options.Create(options);
            TestClock clock = DetectionTestTime.Clock();
            NamedSink[] sinks = [new NamedSink("sink-a")];
            using var crypto = new DetectionCrypto(
                options.Key,
                options.BucketSize
            );
            var store = new EfSignalStore<SignalTestContext>(
                factory,
                crypto,
                new SignalPlaintextCodec(),
                new AlertPlaintextCodec(),
                new AlertAdmission(
                    crypto,
                    new DefaultAlertRouter(sinks),
                    sinks,
                    wrapped,
                    NullLogger<AlertAdmission>.Instance
                ),
                wrapped,
                clock,
                NullLogger<EfSignalStore<SignalTestContext>>.Instance
            );
            SecuritySignal Signal() =>
                new(
                    Guid.NewGuid(),
                    "test.rule",
                    SecuritySeverity.High,
                    clock.GetUtcNow()
                )
                {
                    SourcePartition = "ip:198.51.100.7",
                };
            await store.WriteAsync([Signal()], default);
            await using SignalTestContext context = factory.CreateDbContext();
            IQueryable<SecurityAlertMarkerRecord> window = context
                .Set<SecurityAlertMarkerRecord>()
                .AsNoTracking()
                .Where(marker => marker.AlertId != null);
            await window.ExecuteUpdateAsync(update =>
                update.SetProperty(marker => marker.Count, int.MaxValue - 1)
            );

            await store.WriteAsync([Signal(), Signal()], default);
            await store.WriteAsync([Signal()], default);

            Assert.Equal(int.MaxValue, (await window.SingleAsync()).Count);
            Assert.Equal(
                4,
                await context.Set<SecuritySignalRecord>().CountAsync()
            );
        }
        finally
        {
            await using SignalTestContext cleanup = factory.CreateDbContext();
            await cleanup.Database.EnsureDeletedAsync();
        }
    }

    private sealed class FixedFactory(
        DbContextOptions<SignalTestContext> options
    ) : IDbContextFactory<SignalTestContext>
    {
        public SignalTestContext CreateDbContext() => new(options);
    }
}
