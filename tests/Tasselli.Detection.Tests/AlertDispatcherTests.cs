using System.Collections.Concurrent;
using System.Data.Common;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection;
using Tasselli.Detection.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class AlertDispatcherTests
{
    [Fact]
    public async Task DeliveredRowsKeepNoExactTime()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName);
        Node dispatcher = fixture.Node(sink);
        Guid id = await fixture.AddAsync();
        long bucket = fixture.Crypto.Bucket(fixture.Clock.GetUtcNow());
        fixture.Clock.Advance(TimeSpan.FromMinutes(7));

        Assert.Equal(1, await dispatcher.DispatchOnceAsync());

        SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);
        Assert.Equal(AlertDeliveryState.Delivered, row.State);
        Assert.Equal(1, row.Attempts);
        Assert.Equal(bucket, row.DueUtcTicks);
        Assert.Equal(bucket, row.CompletedBucket);
        Assert.Null(row.LeaseToken);
        Assert.Null(row.LeaseExpiresUtcTicks);
        Assert.Null(row.LastFailure);
        Assert.Single(sink.Delivered);
        Assert.Equal(0, await dispatcher.DispatchOnceAsync());
    }

    [Fact]
    public async Task ADeadlockedClaimLosesThatRowOnly()
    {
        var deadlock = new DeadlockOnce(sql =>
            sql.Contains("LeaseToken", StringComparison.Ordinal)
        );
        await using var fixture = new DispatcherFixture(interceptors: deadlock);
        var sink = new ScriptedSink(fixture.SinkName);
        Node dispatcher = fixture.Node(sink);
        await fixture.AddAsync();
        await fixture.AddAsync();

        Assert.Equal(1, await dispatcher.DispatchOnceAsync());
        Assert.True(deadlock.Failed);
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());
        Assert.Equal(2, sink.Delivered.Count);
    }

    [Fact]
    public async Task ADeadlockedMarkIsWrittenAgainAndTheAlertIsNotSentTwice()
    {
        var deadlock = new DeadlockOnce(sql =>
            sql.Contains("\"CompletedBucket\" = @", StringComparison.Ordinal)
        );
        await using var fixture = new DispatcherFixture(interceptors: deadlock);
        var sink = new ScriptedSink(fixture.SinkName);
        Guid id = await fixture.AddAsync();

        Assert.Equal(1, await fixture.Node(sink).DispatchOnceAsync());

        Assert.True(deadlock.Failed);
        Assert.Equal(
            AlertDeliveryState.Delivered,
            (await fixture.ReadAsync(id)).State
        );
        Assert.Single(sink.Delivered);
    }

    [Fact]
    public async Task ARowThatIsNotDueYetIsLeftAlone()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName);
        Guid id = await fixture.AddAsync(
            due: fixture.Clock.GetUtcNow().UtcTicks + TimeSpan.TicksPerMinute
        );

        Assert.Equal(0, await fixture.Node(sink).DispatchOnceAsync());
        Assert.Equal(
            AlertDeliveryState.Pending,
            (await fixture.ReadAsync(id)).State
        );
        Assert.Empty(sink.Delivered);
    }

    [Fact]
    public async Task ARetryRequestBacksOffFromOneSecondAndDoublesEachTime()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName)
        {
            Behavior = _ => throw new AlertDeliveryRetryException(null, 503),
        };
        Node dispatcher = fixture.Node(sink);
        Guid id = await fixture.AddAsync();

        TimeSpan[] expected =
        [
            TimeSpan.FromSeconds(1),
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(4),
        ];
        for (int attempt = 0; attempt < expected.Length; attempt++)
        {
            long now = fixture.Clock.GetUtcNow().UtcTicks;
            Assert.Equal(1, await dispatcher.DispatchOnceAsync());
            SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);
            Assert.Equal(AlertDeliveryState.Pending, row.State);
            Assert.Equal(attempt + 1, row.Attempts);
            Assert.Equal(now + expected[attempt].Ticks, row.DueUtcTicks);
            Assert.Equal(503, row.LastStatusCode);
            Assert.Equal((int)AlertFailureClass.Retry, row.LastFailure);
            Assert.Null(row.LeaseToken);
            Assert.Null(row.LeaseExpiresUtcTicks);
            Assert.Equal(0, await dispatcher.DispatchOnceAsync());
            fixture.Clock.Advance(expected[attempt]);
        }
    }

    [Fact]
    public void TheBackoffDoublesAndStopsAtFifteenMinutes()
    {
        Assert.Equal(
            TimeSpan.FromSeconds(1),
            SecurityAlertDispatcher<DispatcherContext>.Backoff(1)
        );
        Assert.Equal(
            TimeSpan.FromSeconds(512),
            SecurityAlertDispatcher<DispatcherContext>.Backoff(10)
        );
        Assert.Equal(
            TimeSpan.FromMinutes(15),
            SecurityAlertDispatcher<DispatcherContext>.Backoff(11)
        );
        Assert.Equal(
            TimeSpan.FromMinutes(15),
            SecurityAlertDispatcher<DispatcherContext>.Backoff(500)
        );
    }

    [Theory]
    [InlineData(30, 30)]
    [InlineData(0, 1)]
    [InlineData(100_000, 3600)]
    public async Task RetryAfterIsHonouredBetweenTheBackoffAndOneHour(
        int askedSeconds,
        int expectedSeconds
    )
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName)
        {
            Behavior = _ =>
                throw new AlertDeliveryRetryException(
                    TimeSpan.FromSeconds(askedSeconds),
                    429
                ),
        };
        Guid id = await fixture.AddAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;

        await fixture.Node(sink).DispatchOnceAsync();

        SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);
        Assert.Equal(
            now + TimeSpan.FromSeconds(expectedSeconds).Ticks,
            row.DueUtcTicks
        );
        Assert.Equal(429, row.LastStatusCode);
    }

    [Fact]
    public async Task AnyOtherSinkExceptionIsPermanent()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName)
        {
            Behavior = _ => throw new InvalidOperationException("nope"),
        };
        Node dispatcher = fixture.Node(sink);
        Guid id = await fixture.AddAsync();
        long bucket = fixture.Crypto.Bucket(fixture.Clock.GetUtcNow());

        Assert.Equal(1, await dispatcher.DispatchOnceAsync());

        SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);
        Assert.Equal(AlertDeliveryState.Failed, row.State);
        Assert.Equal((int)AlertFailureClass.Permanent, row.LastFailure);
        Assert.Equal(bucket, row.DueUtcTicks);
        Assert.Equal(bucket, row.CompletedBucket);
        Assert.Null(row.LeaseToken);
        Assert.Null(row.LeaseExpiresUtcTicks);
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        Assert.Equal(0, await dispatcher.DispatchOnceAsync());
        Assert.Single(sink.Attempts);
    }

    [Fact]
    public async Task ARetryThatWouldPassMaxDeliveryAgeFailsTheRow()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName)
        {
            Behavior = _ => throw new AlertDeliveryRetryException(null, 500),
        };
        long created = fixture.Clock.GetUtcNow().UtcTicks;
        Guid id = await fixture.AddAsync(created: created);
        fixture.Clock.Advance(TimeSpan.FromHours(25) - TimeSpan.FromSeconds(1));

        Assert.Equal(1, await fixture.Node(sink).DispatchOnceAsync());

        SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);
        Assert.Equal(AlertDeliveryState.Failed, row.State);
        Assert.Equal((int)AlertFailureClass.Retry, row.LastFailure);
        Assert.Equal(500, row.LastStatusCode);
        Assert.Equal(created, row.DueUtcTicks);
        Assert.Single(sink.Attempts);
    }

    [Fact]
    public async Task ARowOlderThanMaxDeliveryAgeFailsWithoutBeingSent()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName);
        Guid id = await fixture.AddAsync();
        fixture.Clock.Advance(TimeSpan.FromHours(25));

        Assert.Equal(1, await fixture.Node(sink).DispatchOnceAsync());

        SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);
        Assert.Equal(AlertDeliveryState.Failed, row.State);
        Assert.Equal((int)AlertFailureClass.Expired, row.LastFailure);
        Assert.Empty(sink.Attempts);
    }

    [Fact]
    public async Task ACustomMaxDeliveryAgeIsUsed()
    {
        await using var fixture = new DispatcherFixture(
            maxAge: TimeSpan.FromMinutes(5)
        );
        var sink = new ScriptedSink(fixture.SinkName);
        Guid id = await fixture.AddAsync();
        fixture.Clock.Advance(TimeSpan.FromMinutes(66));

        await fixture.Node(sink).DispatchOnceAsync();

        Assert.Equal(
            AlertDeliveryState.Failed,
            (await fixture.ReadAsync(id)).State
        );
        Assert.Empty(sink.Attempts);
    }

    [Fact]
    public async Task ALiveLeaseBlocksOthersAndAnExpiredLeaseIsTakenOver()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName);
        Node dispatcher = fixture.Node(sink);
        Guid id = await fixture.AddAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        await using (DispatcherContext context = fixture.CreateDbContext())
        {
            // A dispatcher that claimed the row and then died.
            Assert.Equal(
                1,
                await SecurityAlertDispatcher<DispatcherContext>.ClaimRowAsync(
                    context.Set<SecurityAlertDeliveryRecord>(),
                    id,
                    now,
                    Guid.NewGuid(),
                    now
                        + SecurityAlertDispatcher<DispatcherContext>
                            .Lease
                            .Ticks,
                    default
                )
            );
        }

        Assert.Equal(0, await dispatcher.DispatchOnceAsync());
        fixture.Clock.Advance(
            SecurityAlertDispatcher<DispatcherContext>.Lease
                - TimeSpan.FromSeconds(1)
        );
        Assert.Equal(0, await dispatcher.DispatchOnceAsync());
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));

        Assert.Equal(1, await dispatcher.DispatchOnceAsync());

        SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);
        Assert.Equal(AlertDeliveryState.Delivered, row.State);
        Assert.Equal(2, row.Attempts);
        Assert.Single(sink.Delivered);
    }

    [Fact]
    public async Task ALateCompletionAfterATakeoverCannotOverwriteTheNewOwner()
    {
        await using var fixture = new DispatcherFixture();
        var gate = new TaskCompletionSource();
        var entered = new TaskCompletionSource();
        int calls = 0;
        var slow = new ScriptedSink(fixture.SinkName)
        {
            BehaviorAsync = async _ =>
            {
                if (Interlocked.Increment(ref calls) == 1)
                {
                    entered.SetResult();
                    await gate.Task;
                    throw new AlertDeliveryRetryException(null, 503);
                }
            },
        };
        Node first = fixture.Node(slow);
        Node second = fixture.Node(slow);
        Guid id = await fixture.AddAsync();

        Task<int> running = first.DispatchOnceAsync();
        await entered.Task;
        fixture.Clock.Advance(
            SecurityAlertDispatcher<DispatcherContext>.Lease
                + TimeSpan.FromSeconds(1)
        );
        Assert.Equal(1, await second.DispatchOnceAsync());
        gate.SetResult();
        await running;

        // The first node's retry mark carried a dead token and changed nothing.
        SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);
        Assert.Equal(AlertDeliveryState.Delivered, row.State);
        Assert.Equal(2, row.Attempts);
        Assert.Null(row.LastFailure);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task AgeRunsFromTheEndOfTheCreationBucket()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName);
        fixture.Clock.Advance(TimeSpan.FromMinutes(30));
        // Created at 10:30, stored as the 10:00 bucket.
        Guid id = await fixture.AddAsync();
        // The alert is 23h40m old, the bucket start 24h10m old.
        fixture.Clock.Advance(
            TimeSpan.FromHours(23) + TimeSpan.FromMinutes(40)
        );

        Assert.Equal(1, await fixture.Node(sink).DispatchOnceAsync());

        Assert.Equal(
            AlertDeliveryState.Delivered,
            (await fixture.ReadAsync(id)).State
        );
    }

    [Fact]
    public async Task ARowThatWaitedInABatchPastItsLeaseIsNotSentByTheOldNode()
    {
        await using var fixture = new DispatcherFixture();
        var gate = new TaskCompletionSource();
        int inside = 0;
        var allInside = new TaskCompletionSource();
        var slow = new ScriptedSink(fixture.SinkName)
        {
            BehaviorAsync = async _ =>
            {
                if (Interlocked.Increment(ref inside) == 4)
                {
                    allInside.SetResult();
                }
                await gate.Task;
            },
        };
        var fast = new ScriptedSink(fixture.SinkName);
        Node first = fixture.Node(slow);
        Node second = fixture.Node(fast);
        for (int index = 0; index < 5; index++)
        {
            await fixture.AddAsync();
        }

        // Four rows occupy every slot; the fifth waits in the claimed batch.
        Task<int> running = first.DispatchOnceAsync();
        await allInside.Task;
        fixture.Clock.Advance(
            SecurityAlertDispatcher<DispatcherContext>.Lease
                + TimeSpan.FromSeconds(1)
        );
        Assert.Equal(5, await second.DispatchOnceAsync());
        gate.SetResult();
        await running;

        Assert.Equal(4, slow.Attempts.Count);
        Assert.Equal(5, fast.Delivered.Count);
        Guid waiting = Assert.Single(
            fast.Delivered.Select(alert => alert.Id)
                .Except(slow.Attempts.Select(alert => alert.Id))
        );
        Assert.Single(slow.Attempts.Concat(fast.Delivered), alert =>
            alert.Id == waiting
        );
    }

    [Fact]
    public async Task TwoDispatchersNeverDeliverTheSameRowTwice()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName)
        {
            BehaviorAsync = _ => Task.Delay(5),
        };
        Node one = fixture.Node(sink);
        Node two = fixture.Node(sink);
        var ids = new List<Guid>();
        for (int index = 0; index < 60; index++)
        {
            ids.Add(await fixture.AddAsync());
        }

        static async Task DrainAsync(Node d)
        {
            for (int pass = 0; pass < 30; pass++)
            {
                await d.DispatchOnceAsync();
            }
        }

        await Task.WhenAll(
            Task.Run(() => DrainAsync(one)),
            Task.Run(() => DrainAsync(two))
        );

        Assert.Equal(60, sink.Delivered.Count);
        Assert.All(sink.Delivered.GroupBy(alert => alert.Id), g =>
            Assert.Single(g)
        );
        await using DispatcherContext context = fixture.CreateDbContext();
        SecurityAlertDeliveryRecord[] rows = await context
            .Set<SecurityAlertDeliveryRecord>()
            .ToArrayAsync();
        Assert.All(rows, row =>
            Assert.Equal(AlertDeliveryState.Delivered, row.State)
        );
        Assert.All(rows, row => Assert.Equal(1, row.Attempts));
    }

    [Fact]
    public async Task TheMostSevereOfTheDueAlertsGoFirst()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName);
        for (int index = 0; index < 30; index++)
        {
            await fixture.AddAsync(severity: SecuritySeverity.Low);
        }
        await fixture.AddAsync(severity: SecuritySeverity.Critical);

        Assert.Equal(
            SecurityAlertDispatcher<DispatcherContext>.BatchSize,
            await fixture.Node(sink).DispatchOnceAsync()
        );

        Assert.Contains(sink.Delivered, alert =>
            alert.Severity == SecuritySeverity.Critical
        );
    }

    [Fact]
    public async Task ALongQueueHoldsBackNeitherANewSevereAlertNorTheOldest()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        List<Guid> low = [];
        for (int index = 0; index < 150; index++)
        {
            low.Add(
                await fixture.AddAsync(
                    due: now - TimeSpan.FromMinutes(200 - index).Ticks,
                    severity: SecuritySeverity.Low
                )
            );
        }
        for (int index = 0; index < 60; index++)
        {
            await fixture.AddAsync(
                due: now - TimeSpan.FromSeconds(60 - index).Ticks,
                severity: SecuritySeverity.Critical
            );
        }

        Assert.Equal(
            SecurityAlertDispatcher<DispatcherContext>.BatchSize,
            await fixture.Node(sink).DispatchOnceAsync()
        );

        Assert.Equal(
            SecurityAlertDispatcher<DispatcherContext>.BatchSize
                - SecurityAlertDispatcher<DispatcherContext>.OldestPlaces,
            sink.Delivered.Count(alert =>
                alert.Severity == SecuritySeverity.Critical
            )
        );
        foreach (
            Guid id in low.Take(
                SecurityAlertDispatcher<DispatcherContext>.OldestPlaces
            )
        )
        {
            Assert.Equal(
                AlertDeliveryState.Delivered,
                (await fixture.ReadAsync(id)).State
            );
        }
    }

    [Fact]
    public async Task ASinkNobodyRegisteredIsRetriedNotFailed()
    {
        await using var fixture = new DispatcherFixture();
        var other = new ScriptedSink("other-sink");
        Guid id = await fixture.AddAsync();

        Assert.Equal(1, await fixture.Node(other).DispatchOnceAsync());

        SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);
        Assert.Equal(AlertDeliveryState.Pending, row.State);
        Assert.Equal((int)AlertFailureClass.NoSink, row.LastFailure);
        Assert.Empty(other.Attempts);
    }

    [Fact]
    public async Task SinksAreMatchedByNameOrdinally()
    {
        await using var fixture = new DispatcherFixture();
        var upper = new ScriptedSink(fixture.SinkName.ToUpperInvariant());
        var exact = new ScriptedSink(fixture.SinkName);
        await fixture.AddAsync();

        await fixture.Node(upper, exact).DispatchOnceAsync();

        Assert.Empty(upper.Attempts);
        Assert.Single(exact.Delivered);
    }

    [Fact]
    public async Task AnUnreadableRowFailsWithoutReachingTheSink()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName);
        // Sealed for another row id: the associated data does not match.
        Guid tampered = await fixture.AddAsync(sealedFor: Guid.NewGuid());
        // Sealed for this row but carrying another alert id.
        Guid swapped = await fixture.AddAsync(alertIdInSeal: Guid.NewGuid());

        Assert.Equal(2, await fixture.Node(sink).DispatchOnceAsync());

        foreach (Guid id in new[] { tampered, swapped })
        {
            SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);
            Assert.Equal(AlertDeliveryState.Failed, row.State);
            Assert.Equal((int)AlertFailureClass.Unreadable, row.LastFailure);
        }
        Assert.Empty(sink.Attempts);
    }

    [Fact]
    public async Task TheSinkReceivesTheUnsealedAlertAndNeverTheRow()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName);
        Guid id = await fixture.AddAsync();
        SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);

        await fixture.Node(sink).DispatchOnceAsync();

        SecurityAlert alert = Assert.Single(sink.Delivered);
        Assert.Equal(row.AlertId, alert.Id);
        Assert.Equal("rule.test", alert.Rule);
        Assert.Equal(SecuritySeverity.High, alert.Severity);
        Assert.Equal("203.0.113.9", alert.SourceAddress);
    }

    [Fact]
    public async Task DeliveriesAreCountedBySinkAndOutcomeAndLagIsRecorded()
    {
        await using var fixture = new DispatcherFixture();
        var counts = new ConcurrentDictionary<string, long>();
        var lags = new ConcurrentQueue<double>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Detection"
                && instrument.Name
                    is "tasselli.detection.deliveries"
                        or "tasselli.detection.delivery_lag"
            )
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, tags, _) =>
            {
                string? sink = null;
                string? outcome = null;
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    if (tag.Key == "sink")
                    {
                        sink = tag.Value as string;
                    }
                    else if (tag.Key == "outcome")
                    {
                        outcome = tag.Value as string;
                    }
                }
                if (sink == fixture.SinkName)
                {
                    counts.AddOrUpdate(outcome!, value, (_, old) =>
                        old + value
                    );
                }
            }
        );
        listener.SetMeasurementEventCallback<double>(
            (_, value, _, _) =>
            {
                if (fixture.Clock.GetUtcNow() >= DetectionTestTime.Start)
                {
                    lags.Enqueue(value);
                }
            }
        );
        listener.Start();
        int calls = 0;
        var sink = new ScriptedSink(fixture.SinkName)
        {
            Behavior = _ =>
            {
                if (Interlocked.Increment(ref calls) == 1)
                {
                    throw new AlertDeliveryRetryException(null, 503);
                }
            },
        };
        Node dispatcher = fixture.Node(sink);
        await fixture.AddAsync(
            firstSeen: fixture.Clock.GetUtcNow() - TimeSpan.FromSeconds(30)
        );

        await dispatcher.DispatchOnceAsync();
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        await dispatcher.DispatchOnceAsync();

        Assert.Equal(1, counts["retry"]);
        Assert.Equal(1, counts["delivered"]);
        Assert.Contains(lags, lag => Math.Abs(lag - 31) < 0.001);
    }

    [Fact]
    public async Task RegistrationAddsOneHostedDispatcherOverTheDetectionContext()
    {
        await using var fixture = new DispatcherFixture();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(fixture.Clock);
        services.AddSingleton<IDbContextFactory<DispatcherContext>>(fixture);
        services.AddSingleton<IDetectionCrypto>(fixture.Crypto);
        services.AddSingleton<IAlertPlaintextCodec>(new PlainAlertCodec());
        services.AddSingleton(Options.Create(new DetectionOptions()));
        services.AddSingleton<ISecurityAlertSink>(
            new ScriptedSink(fixture.SinkName)
        );
        var state = DetectionRegistrationState.For(services);

        Assert.Throws<InvalidOperationException>(() =>
            DispatcherRegistration.Add(services, state)
        );
        state.DetectionContext = typeof(DispatcherContext);
        DispatcherRegistration.Add(services, state);
        DispatcherRegistration.Add(services, state);

        await using ServiceProvider provider = services.BuildServiceProvider();
        IHostedService hosted = Assert.Single(
            provider.GetServices<IHostedService>()
        );
        Assert.IsType<SecurityAlertDispatcher<DispatcherContext>>(hosted);
        Assert.Same(
            hosted,
            provider.GetRequiredService<
                SecurityAlertDispatcher<DispatcherContext>
            >()
        );
    }

    [Fact]
    public async Task ASinkCallThatTimesOutIsRetried()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new HangingSink(fixture.SinkName);
        using SecurityAlertDispatcher<DispatcherContext> dispatcher =
            Dispatcher(fixture, fixture, sink, new ShortTimers(fixture.Clock));
        Guid id = await fixture.AddAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;

        Assert.Equal(1, await dispatcher.DispatchOnceAsync());

        SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);
        Assert.Equal(AlertDeliveryState.Pending, row.State);
        Assert.Equal((int)AlertFailureClass.Retry, row.LastFailure);
        Assert.Null(row.LastStatusCode);
        Assert.Equal(now + TimeSpan.FromSeconds(1).Ticks, row.DueUtcTicks);
        Assert.Null(row.LeaseToken);
        Assert.Equal(1, sink.Calls);
    }

    [Fact]
    public async Task AMarkThatHitsADatabaseErrorIsRetriedAfterAGrowingPause()
    {
        await using var fixture = new DispatcherFixture();
        // The claim and the renewal pass; the completion fails twice.
        var updates = new FailingUpdates(n => n is 3 or 4);
        var sink = new ScriptedSink(fixture.SinkName);
        using SecurityAlertDispatcher<DispatcherContext> dispatcher =
            Dispatcher(
                fixture,
                new InterceptedFactory(fixture, updates),
                sink,
                fixture.Clock
            );
        Guid id = await fixture.AddAsync();

        Assert.Equal(1, await dispatcher.DispatchOnceAsync());

        Assert.Equal(
            AlertDeliveryState.Delivered,
            (await fixture.ReadAsync(id)).State
        );
        Assert.Single(sink.Delivered);
        long[] times = updates.Times;
        Assert.Equal(5, times.Length);
        Assert.True(
            Stopwatch.GetElapsedTime(times[2], times[3])
                >= TimeSpan.FromMilliseconds(90)
        );
        Assert.True(
            Stopwatch.GetElapsedTime(times[3], times[4])
                >= TimeSpan.FromMilliseconds(190)
        );
    }

    [Fact]
    public async Task ARenewalThatHitsADatabaseErrorIsNotRetriedAndNothingIsSent()
    {
        await using var fixture = new DispatcherFixture();
        var updates = new FailingUpdates(n => n == 2);
        var sink = new ScriptedSink(fixture.SinkName);
        using SecurityAlertDispatcher<DispatcherContext> dispatcher =
            Dispatcher(
                fixture,
                new InterceptedFactory(fixture, updates),
                sink,
                fixture.Clock
            );
        Guid id = await fixture.AddAsync();

        Assert.Equal(1, await dispatcher.DispatchOnceAsync());

        Assert.Empty(sink.Attempts);
        Assert.Equal(2, updates.Times.Length);
        SecurityAlertDeliveryRecord row = await fixture.ReadAsync(id);
        Assert.Equal(AlertDeliveryState.Leased, row.State);
        Assert.NotNull(row.LeaseToken);
    }

    [Fact]
    public async Task AMarkThatKeepsFailingGivesUpAfterThreeAttempts()
    {
        await using var fixture = new DispatcherFixture();
        // The claim and the renewal pass; every completion fails.
        var updates = new FailingUpdates(n => n >= 3);
        var sink = new ScriptedSink(fixture.SinkName);
        using SecurityAlertDispatcher<DispatcherContext> dispatcher =
            Dispatcher(
                fixture,
                new InterceptedFactory(fixture, updates),
                sink,
                fixture.Clock
            );
        Guid id = await fixture.AddAsync();

        Assert.Equal(1, await dispatcher.DispatchOnceAsync());

        Assert.Single(sink.Delivered);
        Assert.Equal(5, updates.Times.Length);
        // The lease runs out and the row is sent again.
        Assert.Equal(
            AlertDeliveryState.Leased,
            (await fixture.ReadAsync(id)).State
        );
    }

    [Fact]
    public async Task AClaimTakesTwentyRowsAtMost()
    {
        await using var fixture = new DispatcherFixture();
        var sink = new ScriptedSink(fixture.SinkName);
        Node dispatcher = fixture.Node(sink);
        for (int index = 0; index < 21; index++)
        {
            await fixture.AddAsync();
        }

        Assert.Equal(20, await dispatcher.DispatchOnceAsync());
        Assert.Equal(1, await dispatcher.DispatchOnceAsync());
        Assert.Equal(21, sink.Delivered.Count);
    }

    // The fifth row waits in the claimed batch until its lease ends exactly:
    // the renewal refuses an ended lease, so the old node does not send it.
    [Fact]
    public async Task ALeaseEndingExactlyNowIsNotRenewed()
    {
        await using var fixture = new DispatcherFixture();
        var gate = new TaskCompletionSource();
        int inside = 0;
        var allInside = new TaskCompletionSource();
        var slow = new ScriptedSink(fixture.SinkName)
        {
            BehaviorAsync = async _ =>
            {
                if (Interlocked.Increment(ref inside) == 4)
                {
                    allInside.SetResult();
                }
                await gate.Task;
            },
        };
        Node node = fixture.Node(slow);
        for (int index = 0; index < 5; index++)
        {
            await fixture.AddAsync();
        }

        Task<int> running = node.DispatchOnceAsync();
        await allInside.Task;
        fixture.Clock.Advance(SecurityAlertDispatcher<DispatcherContext>.Lease);
        gate.SetResult();

        Assert.Equal(5, await running);
        Assert.Equal(4, slow.Attempts.Count);
        await using DispatcherContext context = fixture.CreateDbContext();
        Assert.Equal(
            1,
            await context
                .Set<SecurityAlertDeliveryRecord>()
                .CountAsync(row => row.State == AlertDeliveryState.Leased)
        );
    }

    // Another node took the row over while the sink worked: the completion
    // changes nothing and records no lag.
    [Fact]
    public async Task ACompletionThatLostItsLeaseRecordsNoLag()
    {
        await using var fixture = new DispatcherFixture();
        // A lag no other test produces.
        var age = TimeSpan.FromSeconds(4321.25);
        var lags = new ConcurrentQueue<double>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Detection"
                && instrument.Name == "tasselli.detection.delivery_lag"
            )
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<double>(
            (_, value, _, _) => lags.Enqueue(value)
        );
        listener.Start();
        Guid id = Guid.Empty;
        var sink = new ScriptedSink(fixture.SinkName)
        {
            BehaviorAsync = async _ =>
            {
                await using DispatcherContext other = fixture.CreateDbContext();
                await other
                    .Set<SecurityAlertDeliveryRecord>()
                    .Where(row => row.Id == id)
                    .ExecuteUpdateAsync(update =>
                        update.SetProperty(
                            row => row.LeaseToken,
                            Guid.NewGuid()
                        )
                    );
            },
        };
        id = await fixture.AddAsync(firstSeen: fixture.Clock.GetUtcNow() - age);

        Assert.Equal(1, await fixture.Node(sink).DispatchOnceAsync());

        Assert.Single(sink.Delivered);
        Assert.Equal(
            AlertDeliveryState.Leased,
            (await fixture.ReadAsync(id)).State
        );
        Assert.DoesNotContain(lags, lag =>
            Math.Abs(lag - age.TotalSeconds) < 0.001
        );
    }

    private static SecurityAlertDispatcher<DispatcherContext> Dispatcher(
        DispatcherFixture fixture,
        IDbContextFactory<DispatcherContext> factory,
        ISecurityAlertSink sink,
        TimeProvider clock
    ) =>
        new(
            factory,
            [sink],
            fixture.Crypto,
            new PlainAlertCodec(),
            Options.Create(
                new DetectionOptions { MaxDeliveryAge = TimeSpan.FromHours(24) }
            ),
            clock,
            NullLogger<SecurityAlertDispatcher<DispatcherContext>>.Instance
        );

    internal sealed class DispatcherContext(
        DbContextOptions<DispatcherContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.AddTasselliSecurityAlertTables();
    }

    // One dispatcher instance, standing for one node of a fleet.
    internal sealed class Node
    {
        private readonly SecurityAlertDispatcher<DispatcherContext> _dispatcher;

        public Node(DispatcherFixture fixture, ISecurityAlertSink[] sinks) =>
            _dispatcher = fixture.Create(sinks);

        public Task<int> DispatchOnceAsync() => _dispatcher.DispatchOnceAsync();
    }

    internal sealed class DispatcherFixture
        : IDbContextFactory<DispatcherContext>,
            IAsyncDisposable
    {
        private readonly DbContextOptions<DispatcherContext> _options;
        private readonly TimeSpan? _maxAge;
        private readonly ConcurrentBag<
            SecurityAlertDispatcher<DispatcherContext>
        > _dispatchers = [];

        public string Path { get; } =
            System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                "tasselli-alerts-" + Guid.NewGuid().ToString("N") + ".db"
            );

        public string SinkName { get; } =
            "sink-" + Guid.NewGuid().ToString("N");

        public TestClock Clock { get; } = DetectionTestTime.Clock();

        public PlainDetectionCrypto Crypto { get; } = new();

        public DispatcherFixture(
            TimeSpan? maxAge = null,
            params IInterceptor[] interceptors
        )
        {
            _maxAge = maxAge;
            _options = new DbContextOptionsBuilder<DispatcherContext>()
                .UseSqlite(
                    "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
                )
                .AddInterceptors(interceptors)
                .Options;
            using DispatcherContext context = CreateDbContext();
            context.Database.EnsureCreated();
        }

        public DispatcherContext CreateDbContext() => new(_options);

        public Node Node(params ISecurityAlertSink[] sinks) => new(this, sinks);

        // Inserts a due delivery for SinkName, sealed like WP-6 will.
        public async Task<Guid> AddAsync(
            long? due = null,
            long? created = null,
            Guid? sealedFor = null,
            Guid? alertIdInSeal = null,
            DateTimeOffset? firstSeen = null,
            SecuritySeverity severity = SecuritySeverity.High,
            string? sink = null
        )
        {
            var id = Guid.NewGuid();
            var alertId = Guid.NewGuid();
            DateTimeOffset now = Clock.GetUtcNow();
            var alert = new SecurityAlert(
                alertIdInSeal ?? alertId,
                "rule.test",
                severity,
                firstSeen ?? now,
                now,
                1
            )
            {
                SourceAddress = "203.0.113.9",
            };
            long bucket = created ?? Crypto.Bucket(now);
            await using DispatcherContext context = CreateDbContext();
            context
                .Set<SecurityAlertDeliveryRecord>()
                .Add(
                    new SecurityAlertDeliveryRecord
                    {
                        Id = id,
                        AlertId = alertId,
                        Sink = sink ?? SinkName,
                        State = AlertDeliveryState.Pending,
                        DueUtcTicks = due ?? bucket,
                        Sealed = Crypto.Seal(
                            DetectionTableNames.Deliveries,
                            sealedFor ?? id,
                            new PlainAlertCodec().Encode(alert)
                        ),
                        CreatedBucket = bucket,
                    }
                );
            await context.SaveChangesAsync();
            return id;
        }

        public async Task<SecurityAlertDeliveryRecord> ReadAsync(Guid id)
        {
            await using DispatcherContext context = CreateDbContext();
            return await context
                .Set<SecurityAlertDeliveryRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.Id == id);
        }

        public ValueTask DisposeAsync()
        {
            foreach (
                SecurityAlertDispatcher<DispatcherContext> d in _dispatchers
            )
            {
                d.Dispose();
            }
            foreach (
                string file in new[] { Path, Path + "-wal", Path + "-shm" }
            )
            {
                try
                {
                    File.Delete(file);
                }
                catch (IOException)
                {
                    // A leftover temp file is harmless.
                }
            }
            return ValueTask.CompletedTask;
        }

        internal SecurityAlertDispatcher<DispatcherContext> Create(
            ISecurityAlertSink[] sinks
        )
        {
            var dispatcher = new SecurityAlertDispatcher<DispatcherContext>(
                this,
                sinks,
                Crypto,
                new PlainAlertCodec(),
                Options.Create(
                    new DetectionOptions
                    {
                        MaxDeliveryAge = _maxAge ?? TimeSpan.FromHours(24),
                    }
                ),
                Clock,
                NullLogger<SecurityAlertDispatcher<DispatcherContext>>.Instance
            );
            _dispatchers.Add(dispatcher);
            return dispatcher;
        }
    }

    // Waits until its call is cancelled.
    private sealed class HangingSink(string name) : ISecurityAlertSink
    {
        private int _calls;

        public string Name { get; } = name;

        public int Calls => Volatile.Read(ref _calls);

        public async Task DeliverAsync(
            SecurityAlert alert,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _calls);
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }
    }

    // The test clock's time, with every timer firing after 20 milliseconds.
    private sealed class ShortTimers(TestClock clock) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        ) => base.CreateTimer(callback, state, Short(dueTime), Short(period));

        private static TimeSpan Short(TimeSpan value) =>
            value == Timeout.InfiniteTimeSpan || value == TimeSpan.Zero
                ? value
                : TimeSpan.FromMilliseconds(20);
    }

    // Records when each UPDATE starts and fails the ones fail picks, by
    // their 1-based position.
    private sealed class FailingUpdates(Func<int, bool> fail)
        : DbCommandInterceptor
    {
        private readonly ConcurrentQueue<long> _times = new();
        private int _count;

        public long[] Times => [.. _times];

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                command.CommandText.StartsWith(
                    "UPDATE",
                    StringComparison.Ordinal
                )
            )
            {
                _times.Enqueue(Stopwatch.GetTimestamp());
                if (fail(Interlocked.Increment(ref _count)))
                {
                    throw new SqliteException("Injected failure.", 5);
                }
            }
            return base.NonQueryExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }
    }

    // Contexts over the fixture's database that run one interceptor.
    private sealed class InterceptedFactory(
        DispatcherFixture fixture,
        IInterceptor interceptor
    ) : IDbContextFactory<DispatcherContext>
    {
        private readonly DbContextOptions<DispatcherContext> _options =
            new DbContextOptionsBuilder<DispatcherContext>()
                .UseSqlite(
                    "Data Source="
                        + fixture.Path
                        + ";Pooling=False;Default Timeout=30"
                )
                .AddInterceptors(interceptor)
                .Options;

        public DispatcherContext CreateDbContext() => new(_options);
    }
}

// Fails the first matching update as the default execution strategy reports a
// SQL Server deadlock: an InvalidOperationException around the driver error.
internal sealed class DeadlockOnce(Func<string, bool> hits)
    : DbCommandInterceptor
{
    private int _failed;

    public bool Failed => Volatile.Read(ref _failed) == 1;

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        if (
            command.CommandText.StartsWith("UPDATE", StringComparison.Ordinal)
            && hits(command.CommandText)
            && Interlocked.Exchange(ref _failed, 1) == 0
        )
        {
            throw new InvalidOperationException("transient", new Deadlock());
        }
        return ValueTask.FromResult(result);
    }

    private sealed class Deadlock : DbException;
}
