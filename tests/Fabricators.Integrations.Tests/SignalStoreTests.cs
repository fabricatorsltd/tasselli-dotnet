using System.Collections.Concurrent;
using System.Data.Common;
using Fabricators.Application.Security.Detection;
using Fabricators.Detection;
using Fabricators.Detection.EntityFrameworkCore;
using Fabricators.Detection.Signals;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

public sealed class SignalStoreTests
{
    [Fact]
    public async Task AFlushAttemptThatFailsIsRolledBackAndRunAgain()
    {
        var interceptor = new FailOnceInterceptor();
        await using var fixture = new SignalFixture(customize: builder =>
            builder.AddInterceptors(interceptor)
        );

        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7"),
            fixture.Signal(rule: "test.two", source: "ip:198.51.100.8")
        );

        Assert.True(interceptor.Failed);
        Assert.Equal(2, (await fixture.SignalRowsAsync()).Count);
        Assert.Equal(2, (await fixture.DeliveryRowsAsync()).Count);
        Assert.Equal(
            2,
            (await fixture.MarkersAsync()).Count(m => m.AlertId is not null)
        );
    }

    [Fact]
    public async Task TheFlushServiceKeepsARefusedBatchAndWritesItOnTheNextCycle()
    {
        var store = new ScriptedStore { Failures = 1 };
        await using var fixture = new SignalFixture(store: store);
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.a")));
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.b")));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Flush.FlushOnceAsync()
        );
        // Signals queued while the database is down join the held batch.
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.c")));
        Assert.Equal(3, await fixture.Flush.FlushOnceAsync());

        Assert.Equal(
            ["test.a", "test.b", "test.c"],
            Assert.Single(store.Batches).Select(s => s.Rule).Order()
        );
    }

    [Fact]
    public async Task AnUnwritableSignalIsDroppedAfterThreeFailuresAndTheRestIsWritten()
    {
        var store = new ScriptedStore { Poison = "test.poison" };
        await using var fixture = new SignalFixture(store: store);
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.a")));
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.poison")));
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.b")));

        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Flush.FlushOnceAsync()
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Flush.FlushOnceAsync()
        );
        Assert.Equal(2, await fixture.Flush.FlushOnceAsync());

        Assert.Equal(
            ["test.a", "test.b"],
            store.Batches.SelectMany(batch => batch).Select(s => s.Rule).Order()
        );
        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());
    }

    [Fact]
    public async Task AdjacentPoisonSignalsAreBothDroppedOnceALaterOneIsWritten()
    {
        long dropped = 0;
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (instrument.Name == "fabricators.detection.signals_dropped")
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, tags, _) =>
            {
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    if (tag is { Key: "reason", Value: "poison" })
                    {
                        Interlocked.Add(ref dropped, value);
                    }
                }
            }
        );
        listener.Start();
        var store = new ScriptedStore { Poison = "test.poison" };
        await using var fixture = new SignalFixture(store: store);
        foreach (
            string rule in new[]
            {
                "test.a",
                "test.poison1",
                "test.poison2",
                "test.b",
                "test.c",
            }
        )
        {
            Assert.True(fixture.Writer.TryWrite(fixture.Signal(rule)));
        }
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Flush.FlushOnceAsync()
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Flush.FlushOnceAsync()
        );

        Assert.Equal(3, await fixture.Flush.FlushOnceAsync());

        Assert.Equal(
            ["test.a", "test.b", "test.c"],
            store.Batches.SelectMany(b => b).Select(s => s.Rule).Order()
        );
        Assert.True(Interlocked.Read(ref dropped) >= 2);
        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());
    }

    [Fact]
    public async Task ABatchOfOnlyPoisonIsDroppedAfterThreePassesAndLaterSignalsGoThrough()
    {
        var store = new ScriptedStore { Poison = "test.poison" };
        await using var fixture = new SignalFixture(store: store);
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.poison1")));
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.poison2")));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Flush.FlushOnceAsync()
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Flush.FlushOnceAsync()
        );

        // Three passes in which nothing could be written: the third drops.
        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());
        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());
        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.good")));

        Assert.Equal(1, await fixture.Flush.FlushOnceAsync());
        Assert.Equal(
            ["test.good"],
            store.Batches.SelectMany(b => b).Select(s => s.Rule)
        );
    }

    [Fact]
    public async Task AnErrorThatIsNotPoisonNeverDropsASignal()
    {
        var store = new ScriptedStore { Transient = "test.bad" };
        await using var fixture = new SignalFixture(store: store);
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.a")));
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.bad")));

        for (int i = 0; i < 8; i++)
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                fixture.Flush.FlushOnceAsync()
            );
        }
        store.Transient = null;

        Assert.Equal(2, await fixture.Flush.FlushOnceAsync());
        Assert.Equal(
            ["test.a", "test.bad"],
            store.Batches.Single().Select(s => s.Rule).Order()
        );
    }

    [Fact]
    public async Task ADatabaseFailureNeverDropsASignal()
    {
        var store = new ScriptedStore { DatabaseFailures = 6 };
        await using var fixture = new SignalFixture(store: store);
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.a")));

        for (int i = 0; i < 6; i++)
        {
            await Assert.ThrowsAsync<DbUpdateException>(() =>
                fixture.Flush.FlushOnceAsync()
            );
        }
        Assert.Equal(1, await fixture.Flush.FlushOnceAsync());
        Assert.Equal("test.a", store.Batches.Single().Single().Rule);
    }

    [Fact]
    public async Task AFlushTakesFiveHundredSignalsHighestSeverityFirst()
    {
        var store = new ScriptedStore();
        await using var fixture = new SignalFixture(store: store);
        for (int i = 0; i < 600; i++)
        {
            Assert.True(
                fixture.Writer.TryWrite(
                    fixture.Signal("test.low", SecuritySeverity.Low)
                )
            );
        }
        Assert.True(
            fixture.Writer.TryWrite(
                fixture.Signal("test.crit", SecuritySeverity.Critical)
            )
        );

        Assert.Equal(500, await fixture.Flush.FlushOnceAsync());
        Assert.Equal(101, await fixture.Flush.FlushOnceAsync());
        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());

        Assert.Equal("test.crit", store.Batches[0][0].Rule);
        Assert.Equal(500, store.Batches[0].Length);
        Assert.Equal(101, store.Batches[1].Length);
    }

    [Fact]
    public async Task AGracefulStopDrainsWhatIsQueued()
    {
        await using var fixture = new SignalFixture();
        Assert.True(
            fixture.Writer.TryWrite(fixture.Signal(source: "ip:198.51.100.7"))
        );
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.two")));

        await fixture.Flush.StopAsync(default);

        Assert.Equal(2, (await fixture.SignalRowsAsync()).Count);
        Assert.Equal(0, fixture.Writer.Pending);
    }

    [Fact]
    public async Task RetentionPurgesExpiredRowsInBoundedBatches()
    {
        var counter = new DeleteCounter();
        await using var fixture = new SignalFixture(customize: builder =>
            builder.AddInterceptors(counter)
        );
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        long retention = SignalRetentionService<SignalTestContext>
            .FinishedRetention
            .Ticks;
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            for (int i = 0; i < 5; i++)
            {
                context.Add(Signal(expires: now - 1 - i));
                context.Add(Marker("expired-" + i, now - 1 - i));
                context.Add(
                    Delivery(AlertDeliveryState.Delivered, now - retention - i)
                );
            }
            context.Add(Signal(expires: now + TimeSpan.TicksPerHour));
            context.Add(Marker("live", now + TimeSpan.TicksPerHour));
            context.Add(
                Delivery(AlertDeliveryState.Delivered, now - retention + 10)
            );
            context.Add(
                Delivery(AlertDeliveryState.Failed, now - retention - 10)
            );
            context.Add(
                Delivery(AlertDeliveryState.Pending, now - retention - 20)
            );
            context.Add(
                Delivery(AlertDeliveryState.Leased, now - retention - 30)
            );
            // No dispatcher took this one up within MaxDeliveryAge plus an
            // hour: it would outlive its marker.
            context.Add(
                Delivery(
                    AlertDeliveryState.Pending,
                    now - TimeSpan.FromHours(26).Ticks
                )
            );
            await context.SaveChangesAsync();
        }
        using var retentionService =
            new SignalRetentionService<SignalTestContext>(
                fixture,
                Microsoft.Extensions.Options.Options.Create(fixture.Options),
                fixture.Clock,
                NullLogger<SignalRetentionService<SignalTestContext>>.Instance
            )
            {
                BatchSize = 2,
            };

        Assert.Equal(5 + 5 + 6 + 1, await retentionService.PurgeOnceAsync());

        Assert.Single(await fixture.SignalRowsAsync());
        Assert.StartsWith(
            "live",
            Assert.Single(await fixture.MarkersAsync()).Key,
            StringComparison.Ordinal
        );
        Assert.Equal(
            [
                AlertDeliveryState.Pending,
                AlertDeliveryState.Leased,
                AlertDeliveryState.Delivered,
            ],
            (await fixture.DeliveryRowsAsync()).Select(r => r.State).Order()
        );
        // 5 signals in batches of 2 take 3 statements, markers 3, finished
        // deliveries (6) 3.
        Assert.Equal(10, counter.Deletes);
        Assert.Equal(0, await retentionService.PurgeOnceAsync());
    }

    [Fact]
    public async Task ASignalReachesASinkThroughTheRegisteredPipeline()
    {
        string path = System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "foundation-pipeline-" + Guid.NewGuid().ToString("N") + ".db"
        );
        try
        {
            var sink = new AlertDispatcherTests.ScriptedSink("hook");
            TestClock clock = DetectionTestTime.Clock();
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<TimeProvider>(clock);
            services.AddDbContextFactory<SignalTestContext>(options =>
                options.UseSqlite("Data Source=" + path + ";Pooling=False")
            );
            services.AddSingleton<ISecurityAlertSink>(sink);
            services.AddFoundationSecurityAlerts<SignalTestContext>(options =>
                options.Key = DetectionTestTime.Key(7)
            );
            await using ServiceProvider provider =
                services.BuildServiceProvider(
                    new ServiceProviderOptions
                    {
                        ValidateOnBuild = true,
                        ValidateScopes = true,
                    }
                );
            await using (
                SignalTestContext context = await provider
                    .GetRequiredService<IDbContextFactory<SignalTestContext>>()
                    .CreateDbContextAsync()
            )
            {
                await context.Database.EnsureCreatedAsync();
            }
            Assert.Equal(3, provider.GetServices<IHostedService>().Count());

            ISecuritySignalWriter writer =
                provider.GetRequiredService<ISecuritySignalWriter>();
            Assert.True(
                writer.TryWrite(
                    new SecuritySignal(
                        Guid.NewGuid(),
                        SecurityRules.DecoyLoginVerified,
                        SecuritySeverity.Critical,
                        clock.GetUtcNow()
                    )
                    {
                        SourcePartition = "ip:198.51.100.7",
                        PlacementKey = "tenant.a",
                        DecoyEntryId = Guid.NewGuid(),
                        Detail = "decoy login",
                    }
                )
            );
            Assert.Equal(
                1,
                await provider
                    .GetRequiredService<SignalFlushService>()
                    .FlushOnceAsync()
            );
            Assert.Equal(
                1,
                await provider
                    .GetRequiredService<
                        SecurityAlertDispatcher<SignalTestContext>
                    >()
                    .DispatchOnceAsync()
            );

            SecurityAlert alert = Assert.Single(sink.Delivered);
            Assert.Equal(SecurityRules.DecoyLoginVerified, alert.Rule);
            Assert.Equal(SecuritySeverity.Critical, alert.Severity);
            Assert.Equal("ip:198.51.100.7", alert.SourceAddress);
            Assert.Equal("tenant.a", alert.PlacementKey);
            Assert.Equal("decoy login", alert.Detail);
            await using SignalTestContext verify = await provider
                .GetRequiredService<IDbContextFactory<SignalTestContext>>()
                .CreateDbContextAsync();
            SecurityAlertDeliveryRecord row = await verify
                .Set<SecurityAlertDeliveryRecord>()
                .AsNoTracking()
                .SingleAsync();
            Assert.Equal(AlertDeliveryState.Delivered, row.State);
            Assert.Equal(row.CreatedBucket, row.DueUtcTicks);
            Assert.Null(row.LeaseToken);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void RegistrationRefusesBadOptionsAndASecondContext()
    {
        var services = new ServiceCollection();

        InvalidOperationException key =
            Assert.Throws<InvalidOperationException>(() =>
                services.AddFoundationSecurityAlerts<SignalTestContext>(_ =>
                { })
            );
        Assert.Equal(DetectionErrors.KeyMissing, key.Message);
        Assert.Throws<InvalidOperationException>(() =>
            services.AddFoundationSecurityAlerts<SignalTestContext>(options =>
            {
                options.Key = DetectionTestTime.Key(1);
                options.BucketSize = TimeSpan.FromHours(1);
                options.MaxDeliveryAge = TimeSpan.FromMinutes(59);
            })
        );

        services.AddFoundationSecurityAlerts<SignalTestContext>(options =>
            options.Key = DetectionTestTime.Key(1)
        );
        services.AddFoundationSecurityAlerts<SignalTestContext>(options =>
            options.Key = DetectionTestTime.Key(1)
        );
        Assert.Equal(
            3,
            services.Count(d => d.ServiceType == typeof(IHostedService))
        );
        Assert.Throws<InvalidOperationException>(() =>
            services.AddFoundationSecurityAlerts<OtherContext>(options =>
                options.Key = DetectionTestTime.Key(1)
            )
        );
    }

    private static SecuritySignalRecord Signal(long expires) =>
        new()
        {
            Id = Guid.NewGuid(),
            HourBucket = 1,
            SubjectTag = new string('a', 64),
            PlacementTag = new string('b', 64),
            Sealed = new byte[1052],
            ExpiresBucket = expires,
        };

    private static SecurityAlertMarkerRecord Marker(
        string name,
        long expires
    ) =>
        new()
        {
            Key = name.PadRight(64, '0'),
            Count = 1,
            WindowEndBucket = 1,
            ExpiresBucket = expires,
        };

    private static SecurityAlertDeliveryRecord Delivery(
        AlertDeliveryState state,
        long due
    ) =>
        new()
        {
            Id = Guid.NewGuid(),
            AlertId = Guid.NewGuid(),
            Sink = "sink-a",
            State = state,
            DueUtcTicks = due,
            Sealed = new byte[4124],
            CreatedBucket = due,
        };

    private sealed class FakeDbException : DbException;

    private sealed class OtherContext(DbContextOptions<OtherContext> options)
        : DbContext(options);

    private sealed class FailOnceInterceptor : SaveChangesInterceptor
    {
        private int _failed;

        public bool Failed => Volatile.Read(ref _failed) == 1;

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        ) =>
            Interlocked.Exchange(ref _failed, 1) == 0
                ? throw new DbUpdateException("Simulated marker conflict.")
                : base.SavingChangesAsync(eventData, result, cancellationToken);
    }

    private sealed class DeleteCounter : DbCommandInterceptor
    {
        private int _deletes;

        public int Deletes => Volatile.Read(ref _deletes);

        public override ValueTask<int> NonQueryExecutedAsync(
            DbCommand command,
            CommandExecutedEventData eventData,
            int result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                command.CommandText.StartsWith(
                    "DELETE",
                    StringComparison.Ordinal
                )
            )
            {
                Interlocked.Increment(ref _deletes);
            }
            return base.NonQueryExecutedAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }
    }

    // Records the batches it accepts; the first Failures writes throw.
    private sealed class ScriptedStore : ISignalStore
    {
        public int Failures { get; set; }

        // A rule whose batches always fail with a non-database error.
        public string? Poison { get; set; }

        // A rule whose batches fail with an error that is not poison.
        public string? Transient { get; set; }

        public int DatabaseFailures { get; set; }

        public List<SecuritySignal[]> Batches { get; } = [];

        public Task WriteAsync(
            IReadOnlyList<SecuritySignal> batch,
            CancellationToken cancellationToken
        )
        {
            if (DatabaseFailures > 0)
            {
                DatabaseFailures--;
                throw new DbUpdateException(
                    "Database down.",
                    new FakeDbException()
                );
            }
            if (
                Poison is not null
                && batch.Any(s =>
                    s.Rule.StartsWith(Poison, StringComparison.Ordinal)
                )
            )
            {
                throw new ArgumentException("Unwritable signal.");
            }
            if (Transient is not null && batch.Any(s => s.Rule == Transient))
            {
                throw new InvalidOperationException("Pool timeout.");
            }
            if (Failures > 0)
            {
                Failures--;
                throw new InvalidOperationException("Database down.");
            }
            Batches.Add([.. batch]);
            return Task.CompletedTask;
        }

        public Task<int> CloseWindowsAsync(
            CancellationToken cancellationToken
        ) => Task.FromResult(0);
    }
}
