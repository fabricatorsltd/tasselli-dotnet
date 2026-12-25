using System.Collections.Concurrent;
using System.Data.Common;
using System.Runtime.ExceptionServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Signals;

namespace Tasselli.Integrations.Tests;

public sealed class SignalStoreTests
{
    // The drop counter is process-wide; a listener counts only the drops of
    // its own test's flow, not those of tests running beside it.
    private static readonly AsyncLocal<bool> CountsDrops = new();

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFlushAttemptThatFailsIsRolledBackAndRunAgain(
        bool wrapped
    )
    {
        var interceptor = new FailOnceInterceptor(wrapped);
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
            if (instrument.Name == "tasselli.detection.signals_dropped")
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
    public async Task AGracefulStopDrainsMoreThanOneBatch()
    {
        var store = new ScriptedStore();
        await using var fixture = new SignalFixture(store: store);
        for (int i = 0; i < 501; i++)
        {
            Assert.True(fixture.Writer.TryWrite(fixture.Signal()));
        }

        await fixture.Flush.StopAsync(default);

        Assert.Equal([500, 1], store.Batches.Select(b => b.Length));
        Assert.Equal(0, fixture.Writer.Pending);
    }

    // The third pass that writes nothing drops the poison: nothing is left
    // for a store that would now take it.
    [Fact]
    public async Task TheThirdEmptyPassLeavesNoPoisonBehind()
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
        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());
        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());
        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());
        store.Poison = null;

        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());
        Assert.Empty(store.Batches);
    }

    // A flush of exactly five hundred is followed at once by the next one,
    // without waiting for the interval.
    [Fact]
    public async Task AFullBatchIsFollowedByTheNextFlushAtOnce()
    {
        var written = new ConcurrentQueue<string>();
        var store = new HookedStore(
            (batch, _) =>
            {
                foreach (SecuritySignal signal in batch)
                {
                    written.Enqueue(signal.Rule);
                }
                return Task.CompletedTask;
            },
            _ => Task.FromResult(0)
        );
        await using var fixture = new SignalFixture(options =>
            options.FlushInterval = TimeSpan.FromSeconds(5)
        );
        var clock = new HeldClock(fixture.Clock);
        using SignalFlushService service = Loop(fixture, store, clock);
        for (int i = 0; i < 600; i++)
        {
            Assert.True(fixture.Writer.TryWrite(fixture.Signal()));
        }

        await service.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(5)
            );
            while (written.Count < 600)
            {
                await Task.Delay(10, timeout.Token);
            }
        }
        finally
        {
            await service.StopAsync(default);
        }
    }

    // A refused batch of five hundred is held, five hundred more wait in the
    // queue: after the backoff the loop flushes them without waiting for
    // the interval.
    [Fact]
    public async Task FiveHundredQueuedAfterAFailedFlushAreFlushedWithoutWaiting()
    {
        int attempts = 0;
        var written = new ConcurrentQueue<string>();
        var store = new HookedStore(
            (batch, _) =>
            {
                if (Interlocked.Increment(ref attempts) == 1)
                {
                    throw new InvalidOperationException("Database down.");
                }
                foreach (SecuritySignal signal in batch)
                {
                    written.Enqueue(signal.Rule);
                }
                return Task.CompletedTask;
            },
            _ => Task.FromResult(0)
        );
        await using var fixture = new SignalFixture(options =>
            options.FlushInterval = TimeSpan.FromSeconds(5)
        );
        var clock = new HeldClock(fixture.Clock);
        using SignalFlushService service = Loop(fixture, store, clock);
        for (int i = 0; i < 1000; i++)
        {
            Assert.True(fixture.Writer.TryWrite(fixture.Signal()));
        }

        await service.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(5)
            );
            await clock.FireAsync(TimeSpan.FromSeconds(1), timeout.Token);
            while (written.Count < 1000)
            {
                await Task.Delay(10, timeout.Token);
            }
        }
        finally
        {
            await service.StopAsync(default);
        }
    }

    // Windows are closed again once their interval has passed exactly.
    [Fact]
    public async Task WindowsAreClosedAgainExactlyThirtySecondsLater()
    {
        int closes = 0;
        var store = new HookedStore(
            (_, _) => Task.CompletedTask,
            _ => Task.FromResult(Interlocked.Increment(ref closes))
        );
        await using var fixture = new SignalFixture();
        var clock = new HeldClock(fixture.Clock);
        using SignalFlushService service = Loop(fixture, store, clock);

        await service.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(5)
            );
            await clock.FireAsync(fixture.Options.FlushInterval, timeout.Token);
            while (Volatile.Read(ref closes) < 1)
            {
                await Task.Delay(10, timeout.Token);
            }
            fixture.Clock.Advance(TimeSpan.FromSeconds(30));
            await clock.FireAsync(fixture.Options.FlushInterval, timeout.Token);
            while (Volatile.Read(ref closes) < 2)
            {
                await Task.Delay(10, timeout.Token);
            }
        }
        finally
        {
            await service.StopAsync(default);
        }
    }

    [Fact]
    public async Task ANonPoisonErrorWhileWritingOneByOneKeepsTheSuspectsAndTheRest()
    {
        var store = new ScriptedStore
        {
            Poison = "test.poison",
            Transient = "test.bad",
        };
        await using var fixture = new SignalFixture(store: store);
        foreach (
            string rule in new[]
            {
                "test.a",
                "test.poison",
                "test.bad",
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

        // test.a goes in alone, then test.bad fails and is rethrown.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Flush.FlushOnceAsync()
        );
        store.Transient = null;

        // The suspect and the rest were held: the suspect is dropped once a
        // later signal is written, and test.a is not written twice.
        Assert.Equal(2, await fixture.Flush.FlushOnceAsync());
        Assert.Equal(
            ["test.a", "test.bad", "test.c"],
            store.Batches.SelectMany(b => b).Select(s => s.Rule)
        );
    }

    [Fact]
    public async Task APassThatWritesSomethingRestartsTheCountOfEmptyPasses()
    {
        var store = new ScriptedStore { Poison = "test.poison" };
        await using var fixture = new SignalFixture(store: store);
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.poison1")));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Flush.FlushOnceAsync()
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Flush.FlushOnceAsync()
        );
        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.a")));
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.poison2")));

        // test.a is written, so test.poison2 left at the end starts over.
        Assert.Equal(1, await fixture.Flush.FlushOnceAsync());
        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());
        Assert.Equal(0, await fixture.Flush.FlushOnceAsync());
        store.Poison = null;

        Assert.Equal(1, await fixture.Flush.FlushOnceAsync());
        Assert.Equal(
            ["test.a", "test.poison2"],
            store.Batches.SelectMany(b => b).Select(s => s.Rule)
        );
    }

    [Fact]
    public async Task TheLoopWaitsOneSecondOnTheClockAfterAFailedFlushAndRetries()
    {
        int attempts = 0;
        var written = new ConcurrentQueue<string>();
        var store = new HookedStore(
            (batch, _) =>
            {
                // A cancellation that is not the host's is a failure too.
                if (Interlocked.Increment(ref attempts) == 1)
                {
                    throw new OperationCanceledException();
                }
                foreach (SecuritySignal signal in batch)
                {
                    written.Enqueue(signal.Rule);
                }
                return Task.CompletedTask;
            },
            _ => Task.FromResult(0)
        );
        await using var fixture = new SignalFixture(options =>
            options.FlushInterval = TimeSpan.FromSeconds(5)
        );
        var clock = new HeldClock(fixture.Clock);
        using SignalFlushService service = Loop(fixture, store, clock);

        await service.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(30)
            );
            Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.a")));
            await clock.FireAsync(TimeSpan.FromSeconds(5), timeout.Token);
            // The retry waits for the backoff and then the next interval.
            await clock.FireAsync(TimeSpan.FromSeconds(1), timeout.Token);
            await clock.FireAsync(TimeSpan.FromSeconds(5), timeout.Token);
            while (written.IsEmpty)
            {
                await Task.Delay(10, timeout.Token);
            }
        }
        finally
        {
            await service.StopAsync(default);
        }
        Assert.Equal(["test.a"], written);
        Assert.Equal(2, attempts);
        Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task AFlushErrorDuringStopEndsTheLoopWithoutAFault()
    {
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        int attempts = 0;
        var store = new HookedStore(
            async (_, cancellationToken) =>
            {
                if (Interlocked.Increment(ref attempts) == 1)
                {
                    entered.SetResult();
                    await HoldAsync(cancellationToken);
                    throw new InvalidOperationException("Connection lost.");
                }
            },
            _ => Task.FromResult(0)
        );
        await using var fixture = new SignalFixture();
        var clock = new HeldClock(fixture.Clock);
        using SignalFlushService service = Loop(fixture, store, clock);

        await service.StartAsync(default);
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.a")));
        await clock.FireAsync(fixture.Options.FlushInterval, default);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        await service.StopAsync(default);

        Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
        // The stop drain wrote the held batch.
        Assert.Equal(2, attempts);
    }

    [Fact]
    public async Task AWindowCloseCancelledOnItsOwnDoesNotStopTheLoop()
    {
        int closes = 0;
        var written = new ConcurrentQueue<string>();
        var store = new HookedStore(
            (batch, _) =>
            {
                foreach (SecuritySignal signal in batch)
                {
                    written.Enqueue(signal.Rule);
                }
                return Task.CompletedTask;
            },
            _ =>
            {
                Interlocked.Increment(ref closes);
                throw new OperationCanceledException();
            }
        );
        await using var fixture = new SignalFixture();
        var clock = new HeldClock(fixture.Clock);
        using SignalFlushService service = Loop(fixture, store, clock);

        await service.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(30)
            );
            Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.a")));
            await clock.FireAsync(fixture.Options.FlushInterval, timeout.Token);
            while (Volatile.Read(ref closes) < 1)
            {
                await Task.Delay(10, timeout.Token);
            }
            Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.b")));
            await clock.FireAsync(fixture.Options.FlushInterval, timeout.Token);
            while (written.Count < 2)
            {
                await Task.Delay(10, timeout.Token);
            }
        }
        finally
        {
            await service.StopAsync(default);
        }
        Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task AWindowCloseErrorDuringStopEndsTheLoopWithoutAFault()
    {
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var store = new HookedStore(
            (_, _) => Task.CompletedTask,
            async cancellationToken =>
            {
                entered.SetResult();
                await HoldAsync(cancellationToken);
                throw new InvalidOperationException("Connection lost.");
            }
        );
        await using var fixture = new SignalFixture();
        var clock = new HeldClock(fixture.Clock);
        using SignalFlushService service = Loop(fixture, store, clock);

        await service.StartAsync(default);
        Assert.True(fixture.Writer.TryWrite(fixture.Signal("test.a")));
        await clock.FireAsync(fixture.Options.FlushInterval, default);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        await service.StopAsync(default);

        Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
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
            "tasselli-pipeline-" + Guid.NewGuid().ToString("N") + ".db"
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
            services.AddTasselliSecurityAlerts<SignalTestContext>(options =>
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
                services.AddTasselliSecurityAlerts<SignalTestContext>(_ => { })
            );
        Assert.Equal(DetectionErrors.KeyMissing, key.Message);
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliSecurityAlerts<SignalTestContext>(options =>
            {
                options.Key = DetectionTestTime.Key(1);
                options.BucketSize = TimeSpan.FromHours(1);
                options.MaxDeliveryAge = TimeSpan.FromMinutes(59);
            })
        );

        services.AddTasselliSecurityAlerts<SignalTestContext>(options =>
            options.Key = DetectionTestTime.Key(1)
        );
        services.AddTasselliSecurityAlerts<SignalTestContext>(options =>
            options.Key = DetectionTestTime.Key(1)
        );
        Assert.Equal(
            3,
            services.Count(d => d.ServiceType == typeof(IHostedService))
        );
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliSecurityAlerts<OtherContext>(options =>
                options.Key = DetectionTestTime.Key(1)
            )
        );
    }

    [Fact]
    public async Task AWriteThatFailsThreeTimesIsGivenBackToTheCaller()
    {
        var failing = new FailingSaves(3);
        await using var fixture = new SignalFixture(customize: builder =>
            builder.AddInterceptors(failing)
        );

        await Assert.ThrowsAsync<DbUpdateException>(() =>
            fixture.Store.WriteAsync(
                [fixture.Signal(source: "ip:198.51.100.7")],
                default
            )
        );

        Assert.Equal(3, failing.Calls);
        Assert.Empty(await fixture.SignalRowsAsync());
    }

    // An idle pass opens one context; the second is for the claims.
    [Fact]
    public async Task AWindowCloseWithNothingToCloseOpensOneContext()
    {
        await using var fixture = new SignalFixture();
        var factory = new CountingFactory(fixture);
        var store = new EfSignalStore<SignalTestContext>(
            factory,
            fixture.Crypto,
            fixture.SignalCodec,
            fixture.AlertCodec,
            fixture.Admission,
            Microsoft.Extensions.Options.Options.Create(fixture.Options),
            fixture.Clock,
            NullLogger<EfSignalStore<SignalTestContext>>.Instance
        );

        Assert.Equal(0, await store.CloseWindowsAsync(default));

        Assert.Equal(1, factory.Created);
    }

    // The loop waits without an exception per interval, and a signal queued
    // after many idle ones is still flushed at the next interval.
    [Fact]
    public async Task IdleIntervalsThrowNothingAndTheNextOneStillFlushes()
    {
        var written = new ConcurrentQueue<string>();
        var store = new HookedStore(
            (batch, _) =>
            {
                foreach (SecuritySignal signal in batch)
                {
                    written.Enqueue(signal.Rule);
                }
                return Task.CompletedTask;
            },
            _ => Task.FromResult(0)
        );
        await using var fixture = new SignalFixture(options =>
            options.FlushInterval = TimeSpan.FromSeconds(5)
        );
        var clock = new HeldClock(fixture.Clock);
        using SignalFlushService service = Loop(fixture, store, clock);
        var loop = new AsyncLocal<bool>();
        int thrown = 0;
        void Count(object? sender, FirstChanceExceptionEventArgs args)
        {
            if (loop.Value)
            {
                Interlocked.Increment(ref thrown);
            }
        }

        AppDomain.CurrentDomain.FirstChanceException += Count;
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(30)
            );
            loop.Value = true;
            await service.StartAsync(default);
            for (int i = 0; i < 20; i++)
            {
                await clock.FireAsync(TimeSpan.FromSeconds(5), timeout.Token);
            }
            // The pass of the last interval has ended once the next one waits:
            // a signal written before that would go out with it.
            await clock.ArmedAsync(TimeSpan.FromSeconds(5), timeout.Token);
            Assert.True(fixture.Writer.TryWrite(fixture.Signal()));
            Assert.Empty(written);
            await clock.FireAsync(TimeSpan.FromSeconds(5), timeout.Token);
            while (written.IsEmpty)
            {
                await Task.Delay(10, timeout.Token);
            }
            Assert.Equal(0, Volatile.Read(ref thrown));
        }
        finally
        {
            AppDomain.CurrentDomain.FirstChanceException -= Count;
            await service.StopAsync(default);
        }
    }

    [Fact]
    public async Task AWindowCloseThatFailsIsLeftForTheNextPass()
    {
        var hook = new TransactionHook();
        await using SignalFixture fixture = await OpenWindowAsync(hook);
        hook.Next = () =>
            throw new DbUpdateException("Simulated claim conflict.");

        Assert.Equal(0, await fixture.Store.CloseWindowsAsync(default));
        Assert.Single(await fixture.AlertsAsync());

        Assert.Equal(1, await fixture.Store.CloseWindowsAsync(default));
        Assert.Equal(2, (await fixture.AlertsAsync()).Count);
    }

    [Fact]
    public async Task AWindowAnotherNodeClaimedFirstIsNotCounted()
    {
        var hook = new TransactionHook();
        await using SignalFixture fixture = await OpenWindowAsync(hook);
        hook.Next = async () =>
        {
            await using SignalTestContext other = fixture.CreateDbContext();
            await other
                .Set<SecurityAlertMarkerRecord>()
                .Where(marker => marker.AlertId != null)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        marker => marker.DeliveredCount,
                        marker => marker.Count
                    )
                );
        };

        Assert.Equal(0, await fixture.Store.CloseWindowsAsync(default));

        Assert.Single(await fixture.AlertsAsync());
    }

    // The count stays at the largest number its column holds, and the
    // signals that follow are written.
    [Fact]
    public async Task ACountAtItsMaximumStaysThereAndSignalsAreWritten()
    {
        await using var fixture = new SignalFixture();
        await fixture.Store.WriteAsync([Signal()], default);
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            await context
                .Set<SecurityAlertMarkerRecord>()
                .Where(marker => marker.AlertId != null)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(marker => marker.Count, int.MaxValue - 1)
                );
        }

        await fixture.Store.WriteAsync([Signal(), Signal()], default);
        await fixture.Store.WriteAsync([Signal()], default);

        SecurityAlertMarkerRecord marker = Assert.Single(
            await fixture.MarkersAsync(),
            item => item.AlertId is not null
        );
        Assert.Equal(int.MaxValue, marker.Count);
        Assert.Equal(4, (await fixture.SignalRowsAsync()).Count);

        SecuritySignal Signal() => fixture.Signal(source: "ip:198.51.100.7");
    }

    [Fact]
    public async Task AWindowWhoseFirstAlertIsGoneIsClaimedWithoutAnUpdate()
    {
        await using SignalFixture fixture = await OpenWindowAsync(null);
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            await context
                .Set<SecurityAlertDeliveryRecord>()
                .ExecuteDeleteAsync();
        }

        Assert.Equal(0, await fixture.Store.CloseWindowsAsync(default));

        SecurityAlertMarkerRecord marker = Assert.Single(
            await fixture.MarkersAsync(),
            item => item.AlertId is not null
        );
        Assert.Equal(2, marker.Count);
        Assert.Equal(2, marker.DeliveredCount);
        Assert.Empty(await fixture.DeliveryRowsAsync());
        Assert.Equal(0, await fixture.Store.CloseWindowsAsync(default));
    }

    [Fact]
    public async Task AWindowClosesExactlyItsGraceAfterItsEnd()
    {
        await using var fixture = new SignalFixture();
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", placement: "t1"),
            fixture.Signal(source: "ip:198.51.100.7", placement: "t1")
        );
        SecurityAlertMarkerRecord marker = Assert.Single(
            await fixture.MarkersAsync(),
            item => item.AlertId is not null
        );
        long close =
            marker.WindowEndBucket
            + EfSignalStore<SignalTestContext>.CloseGrace.Ticks;

        fixture.Clock.Advance(
            TimeSpan.FromTicks(close - fixture.Clock.GetUtcNow().UtcTicks - 1)
        );
        Assert.Equal(0, await fixture.Store.CloseWindowsAsync(default));
        fixture.Clock.Advance(TimeSpan.FromTicks(1));

        Assert.Equal(1, await fixture.Store.CloseWindowsAsync(default));
        Assert.Equal(2, (await fixture.AlertsAsync()).Count);
    }

    // A full batch of windows that owe nothing, all ending earlier, is not
    // read ahead of a window that owes its update.
    [Fact]
    public async Task SettledWindowsNeverCrowdOutOneThatOwesAnUpdate()
    {
        await using SignalFixture fixture = await OpenWindowAsync(null);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            for (int i = 0; i < 100; i++)
            {
                SecurityAlertMarkerRecord settled = Marker(
                    "settled-" + (1_000 + i),
                    now + TimeSpan.TicksPerHour
                );
                settled.AlertId = Guid.NewGuid();
                settled.DeliveredCount = settled.Count;
                context.Add(settled);
            }
            await context.SaveChangesAsync();
        }

        Assert.Equal(1, await fixture.Store.CloseWindowsAsync(default));
        Assert.Equal(2, (await fixture.AlertsAsync()).Count);
    }

    // A retry can park the first alert's row at the window end or at the
    // marker's expiry; both are still found as the basis of the update.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFirstAlertParkedAtTheWindowEdgesIsStillTheBasis(
        bool atExpiry
    )
    {
        await using SignalFixture fixture = await OpenWindowAsync(null);
        SecurityAlertMarkerRecord marker = Assert.Single(
            await fixture.MarkersAsync(),
            item => item.AlertId is not null
        );
        long due = atExpiry ? marker.ExpiresBucket : marker.WindowEndBucket;
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            await context
                .Set<SecurityAlertDeliveryRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.DueUtcTicks, due)
                );
        }

        Assert.Equal(1, await fixture.Store.CloseWindowsAsync(default));
        Assert.Equal(2, (await fixture.AlertsAsync()).Count);
    }

    [Fact]
    public async Task OnlyABatchWithAnUnencodableSignalCountsADrop()
    {
        var drops = new ConcurrentQueue<long>();
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (instrument.Name == "tasselli.detection.signals_dropped")
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, tags, _) =>
            {
                if (!CountsDrops.Value)
                {
                    return;
                }
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    if (tag is { Key: "reason", Value: "unencodable" })
                    {
                        drops.Enqueue(value);
                    }
                }
            }
        );
        listener.Start();
        CountsDrops.Value = true;
        await using var fixture = new SignalFixture();

        await fixture.Store.WriteAsync(
            [fixture.Signal(source: "ip:198.51.100.7")],
            default
        );
        Assert.Empty(drops);
        await fixture.Store.WriteAsync(
            [
                fixture.Signal(severity: (SecuritySeverity)99),
                fixture.Signal(source: "ip:198.51.100.8"),
            ],
            default
        );

        Assert.Contains(1L, drops);
        Assert.DoesNotContain(0L, drops);
        Assert.Equal(2, (await fixture.SignalRowsAsync()).Count);
    }

    [Fact]
    public async Task RetentionPurgesRowsWhoseLimitIsExactlyNow()
    {
        await using var fixture = new SignalFixture();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        long unfinished =
            now - (fixture.Options.MaxDeliveryAge + AlertKeys.Window).Ticks;
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            context.Add(Signal(expires: now));
            context.Add(Signal(expires: now + 1));
            context.Add(Marker("edge", now));
            context.Add(Marker("next", now + 1));
            context.Add(Delivery(AlertDeliveryState.Pending, unfinished));
            context.Add(Delivery(AlertDeliveryState.Pending, unfinished + 1));
            await context.SaveChangesAsync();
        }

        Assert.Equal(3, await fixture.Retention.PurgeOnceAsync());

        Assert.Equal(
            now + 1,
            Assert.Single(await fixture.SignalRowsAsync()).ExpiresBucket
        );
        Assert.StartsWith(
            "next",
            Assert.Single(await fixture.MarkersAsync()).Key,
            StringComparison.Ordinal
        );
        Assert.Equal(
            unfinished + 1,
            Assert.Single(await fixture.DeliveryRowsAsync()).CreatedBucket
        );
    }

    [Fact]
    public async Task RetentionStopsReadingAfterAShortBatch()
    {
        var reads = new SignalReadCounter();
        await using var fixture = new SignalFixture(customize: builder =>
            builder.AddInterceptors(reads)
        );
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            for (int i = 0; i < 5; i++)
            {
                context.Add(Signal(expires: now - 1 - i));
            }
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
        int before = reads.Reads;

        Assert.Equal(5, await retentionService.PurgeOnceAsync());

        // Batches of 2, 2 and 1: the short one ends the purge.
        Assert.Equal(3, reads.Reads - before);
    }

    [Fact]
    public async Task StaleDrillRowsGoOnceTheirBucketIsBeforeTheCutoff()
    {
        await using var fixture = new SignalFixture();
        var run = Guid.NewGuid();
        await fixture.WriteAsync(
            fixture.Signal(
                source: "ip:198.51.100.7",
                placement: "t1",
                drill: true,
                run: run
            )
        );
        var store = new EfDrillStore<SignalTestContext>(
            fixture,
            fixture.Crypto,
            fixture.AlertCodec
        );
        long signal = Assert.Single(await fixture.SignalRowsAsync()).HourBucket;
        SecurityAlertDeliveryRecord delivery = Assert.Single(
            await fixture.DeliveryRowsAsync()
        );
        Assert.Equal(run, delivery.DrillRunId);
        long[] markers =
        [
            .. (await fixture.MarkersAsync())
                .Where(marker => marker.DrillRunId == run)
                .Select(marker => marker.WindowEndBucket),
        ];
        Assert.NotEmpty(markers);
        long[] cutoffs =
        [
            .. markers
                .Append(signal)
                .Append(delivery.CreatedBucket)
                .Distinct()
                .Order(),
        ];

        // A row stays while the cutoff is its own bucket.
        foreach (long cutoff in cutoffs)
        {
            var at = new DateTimeOffset(cutoff, TimeSpan.Zero);
            Assert.Equal(cutoff, fixture.Crypto.Bucket(at));
            await store.DeleteStaleAsync(at, default);
            Assert.Equal(
                signal >= cutoff ? 1 : 0,
                (await fixture.SignalRowsAsync()).Count
            );
            Assert.Equal(
                delivery.CreatedBucket >= cutoff ? 1 : 0,
                (await fixture.DeliveryRowsAsync()).Count
            );
            Assert.Equal(
                markers.Count(bucket => bucket >= cutoff),
                (await fixture.MarkersAsync()).Count(marker =>
                    marker.DrillRunId == run
                )
            );
        }
    }

    // A strategy that refuses a transaction it does not run, as
    // EnableRetryOnFailure does; the first commit of the flush and of the
    // window close fails once and the strategy runs each again, with a
    // failure only the strategy sees or a provider failure.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SignalsAndWindowsAreWrittenUnderARetryingExecutionStrategy(
        bool provider
    )
    {
        var commit = new FailingCommit();
        Func<Exception>? failure = provider
            ? () => new TransientDbException()
            : null;
        await using var fixture = new SignalFixture(customize: builder =>
        {
            new SqliteDbContextOptionsBuilder(builder).ExecutionStrategy(
                dependencies => new RetryingStrategy(dependencies)
            );
            builder.AddInterceptors(commit);
        });
        commit.Arm(failure);
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", placement: "t1"),
            fixture.Signal(source: "ip:198.51.100.7", placement: "t1")
        );
        Assert.False(commit.Armed);
        Assert.Equal(2, (await fixture.SignalRowsAsync()).Count);
        Assert.Single(await fixture.AlertsAsync());
        fixture.Clock.Advance(TimeSpan.FromHours(1) + TimeSpan.FromSeconds(31));

        commit.Arm(failure);
        Assert.Equal(1, await fixture.Store.CloseWindowsAsync(default));

        Assert.False(commit.Armed);
        Assert.Equal(2, (await fixture.AlertsAsync()).Count);
    }

    // Two signals of one alert, with the clock past the window's close.
    private static async Task<SignalFixture> OpenWindowAsync(
        TransactionHook? hook
    )
    {
        var fixture = new SignalFixture(customize: builder =>
        {
            if (hook is not null)
            {
                builder.AddInterceptors(hook);
            }
        });
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", placement: "t1"),
            fixture.Signal(source: "ip:198.51.100.7", placement: "t1")
        );
        Assert.Single(await fixture.AlertsAsync());
        fixture.Clock.Advance(TimeSpan.FromHours(1) + TimeSpan.FromSeconds(31));
        return fixture;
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

    // The flush service on its own store and clock, for its loop.
    private static SignalFlushService Loop(
        SignalFixture fixture,
        ISignalStore store,
        TimeProvider clock
    ) =>
        new(
            fixture.Writer,
            store,
            Microsoft.Extensions.Options.Options.Create(fixture.Options),
            clock,
            fixture.Sinks,
            NullLogger<SignalFlushService>.Instance
        );

    // Returns once the token is cancelled.
    private static async Task HoldAsync(CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
        }
        catch (OperationCanceledException) { }
    }

    private sealed class HookedStore(
        Func<IReadOnlyList<SecuritySignal>, CancellationToken, Task> write,
        Func<CancellationToken, Task<int>> close
    ) : ISignalStore
    {
        public Task WriteAsync(
            IReadOnlyList<SecuritySignal> batch,
            CancellationToken cancellationToken
        ) => write(batch, cancellationToken);

        public Task<int> CloseWindowsAsync(
            CancellationToken cancellationToken
        ) => close(cancellationToken);
    }

    // Its timers never fire on their own: the test fires the one it finds.
    private sealed class HeldClock(TestClock clock) : TimeProvider
    {
        private readonly ConcurrentQueue<(TimeSpan Due, Action Fire)> _timers =
            new();

        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            var timer = new HeldTimer(due =>
                _timers.Enqueue((due, () => callback(state)))
            );
            timer.Change(dueTime, period);
            return timer;
        }

        // Waits until a timer due after the given time is held.
        public async Task ArmedAsync(
            TimeSpan due,
            CancellationToken cancellationToken
        )
        {
            while (!_timers.Any(timer => timer.Due == due))
            {
                await Task.Delay(10, cancellationToken);
            }
        }

        // Fires the next timer due after the given time, passing over the
        // timers before it.
        public async Task FireAsync(
            TimeSpan due,
            CancellationToken cancellationToken
        )
        {
            while (true)
            {
                while (
                    _timers.TryDequeue(out (TimeSpan Due, Action Fire) timer)
                )
                {
                    if (timer.Due == due)
                    {
                        timer.Fire();
                        return;
                    }
                }
                await Task.Delay(10, cancellationToken);
            }
        }
    }

    private sealed class CountingFactory(SignalFixture fixture)
        : IDbContextFactory<SignalTestContext>
    {
        public int Created { get; private set; }

        public SignalTestContext CreateDbContext()
        {
            Created++;
            return fixture.CreateDbContext();
        }
    }

    // Reports each time it is armed.
    private sealed class HeldTimer(Action<TimeSpan> armed) : ITimer
    {
        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            armed(dueTime);
            return true;
        }

        public void Dispose() { }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    // Fails the first count saves.
    private sealed class FailingSaves(int count) : SaveChangesInterceptor
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        ) =>
            Interlocked.Increment(ref _calls) <= count
                ? throw new DbUpdateException("Simulated outage.")
                : base.SavingChangesAsync(eventData, result, cancellationToken);
    }

    // Runs Next once, before the next transaction starts.
    private sealed class TransactionHook : DbTransactionInterceptor
    {
        private Func<Task>? _next;

        public Func<Task>? Next
        {
            get => Volatile.Read(ref _next);
            set => Volatile.Write(ref _next, value);
        }

        public override async ValueTask<
            InterceptionResult<DbTransaction>
        > TransactionStartingAsync(
            DbConnection connection,
            TransactionStartingEventData eventData,
            InterceptionResult<DbTransaction> result,
            CancellationToken cancellationToken = default
        )
        {
            if (Interlocked.Exchange(ref _next, null) is { } next)
            {
                await next();
            }
            return result;
        }
    }

    private sealed class FakeDbException : DbException;

    private sealed class OtherContext(DbContextOptions<OtherContext> options)
        : DbContext(options);

    private sealed class FailOnceInterceptor(bool wrapped)
        : SaveChangesInterceptor
    {
        private int _failed;

        public bool Failed => Volatile.Read(ref _failed) == 1;

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        ) =>
            Interlocked.Exchange(ref _failed, 1) == 0
                ? throw (
                    wrapped
                        ? new InvalidOperationException(
                            "transient",
                            new DbUpdateException("Simulated deadlock.")
                        )
                        : new DbUpdateException("Simulated marker conflict.")
                )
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

    // Counts the reads of security_signals.
    private sealed class SignalReadCounter : DbCommandInterceptor
    {
        private int _reads;

        public int Reads => Volatile.Read(ref _reads);

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                command.CommandText.Contains(
                    "\"security_signals\"",
                    StringComparison.Ordinal
                )
            )
            {
                Interlocked.Increment(ref _reads);
            }
            return base.ReaderExecutingAsync(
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
