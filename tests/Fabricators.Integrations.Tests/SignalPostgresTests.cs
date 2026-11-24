using Fabricators.Application.Security.Detection;
using Fabricators.Detection;
using Fabricators.Detection.Crypto;
using Fabricators.Detection.EntityFrameworkCore;
using Fabricators.Detection.Signals;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;

namespace Fabricators.Integrations.Tests;

public sealed class SignalPostgresTests
{
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task TwoStoresFlushingTheSameKeysMakeOneAlertEachWithExactCounts()
    {
        var connection = new NpgsqlConnectionStringBuilder(
            Environment.GetEnvironmentVariable("FOUNDATION_TEST_POSTGRES")!
        )
        {
            Database = "foundation_signals_" + Guid.NewGuid().ToString("N"),
            Pooling = false,
        };
        DbContextOptions<SignalTestContext> contextOptions =
            new DbContextOptionsBuilder<SignalTestContext>()
                .UseNpgsql(connection.ConnectionString)
                .Options;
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

    private sealed class FixedFactory(
        DbContextOptions<SignalTestContext> options
    ) : IDbContextFactory<SignalTestContext>
    {
        public SignalTestContext CreateDbContext() => new(options);
    }
}
