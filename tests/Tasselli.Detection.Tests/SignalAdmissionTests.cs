using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Signals;

namespace Tasselli.Integrations.Tests;

public sealed class SignalAdmissionTests
{
    [Fact]
    public async Task LongAttackerTextIsClippedAtACodePointAndNeverDropsTheSignal()
    {
        await using var fixture = new SignalFixture();
        string tenKilobytes = new('é', 5_000);
        // 399 ASCII bytes then a 4-byte emoji: the emoji does not fit and is
        // dropped whole, never cut inside its sequence.
        string boundary = new string('a', 399) + "\U0001F600" + "tail";
        string lone = "x\uD800y";

        Assert.True(
            fixture.Writer.TryWrite(
                fixture.Signal(
                    source: new string('s', 300),
                    placement: new string('p', 300),
                    subject: new string('k', 300),
                    actor: new string('a', 300),
                    detail: tenKilobytes
                )
            )
        );
        Assert.True(
            fixture.Writer.TryWrite(
                fixture.Signal(rule: "test.boundary", detail: boundary)
            )
        );
        Assert.True(
            fixture.Writer.TryWrite(
                fixture.Signal(rule: "test.lone", detail: lone)
            )
        );
        Assert.Equal(3, await fixture.Flush.FlushOnceAsync());

        List<SecuritySignal> stored = await fixture.SignalsAsync();
        Assert.Equal(3, stored.Count);
        SecuritySignal big = stored.Single(s => s.Rule == "test.rule");
        Assert.Equal(400, Encoding.UTF8.GetByteCount(big.Detail!));
        Assert.Equal(64, big.SourcePartition!.Length);
        Assert.Equal(128, big.PlacementKey!.Length);
        Assert.Equal(128, big.SubjectKey!.Length);
        Assert.Equal(128, big.ActorKey!.Length);
        Assert.Equal(
            new string('a', 399),
            stored.Single(s => s.Rule == "test.boundary").Detail
        );
        Assert.Equal("x�y", stored.Single(s => s.Rule == "test.lone").Detail);
    }

    [Fact]
    public async Task AnInvalidRuleOrSeverityIsRefusedAndCounted()
    {
        await using var fixture = new SignalFixture();
        long dropped = 0;
        using var listener = new MeterListener();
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
                    if (tag is { Key: "severity", Value: "unknown" })
                    {
                        Interlocked.Add(ref dropped, value);
                    }
                }
            }
        );
        listener.Start();

        Assert.False(fixture.Writer.TryWrite(fixture.Signal(rule: "Bad Rule")));
        Assert.False(fixture.Writer.TryWrite(fixture.Signal(rule: "nodots")));
        Assert.False(
            fixture.Writer.TryWrite(
                fixture.Signal(severity: (SecuritySeverity)99)
            )
        );

        Assert.Equal(0, fixture.Writer.Pending);
        Assert.Equal(1, Interlocked.Read(ref dropped));
    }

    [Fact]
    public async Task AFullQueueRefusesOnlyItsOwnSeverityAndCriticalDrainsFirst()
    {
        await using var fixture = new SignalFixture(o => o.QueueCapacity = 2);
        Assert.True(
            fixture.Writer.TryWrite(
                fixture.Signal("test.l1", SecuritySeverity.Low)
            )
        );
        Assert.True(
            fixture.Writer.TryWrite(
                fixture.Signal("test.l2", SecuritySeverity.Low)
            )
        );
        Assert.False(
            fixture.Writer.TryWrite(
                fixture.Signal("test.l3", SecuritySeverity.Low)
            )
        );
        Assert.True(
            fixture.Writer.TryWrite(
                fixture.Signal("test.c1", SecuritySeverity.Critical)
            )
        );

        var drained = new List<SecuritySignal>();
        Assert.Equal(3, fixture.Writer.Drain(drained, 500));

        Assert.Equal(
            ["test.c1", "test.l1", "test.l2"],
            drained.Select(s => s.Rule)
        );
        Assert.Equal(0, fixture.Writer.Pending);
    }

    // The five hundredth queued signal, not one before it, wakes the flush.
    [Fact]
    public void TheFiveHundredthQueuedSignalWakesTheFlush()
    {
        var writer = new SecuritySignalWriter(
            Microsoft.Extensions.Options.Options.Create(
                new DetectionOptions { Key = DetectionTestTime.Key(1) }
            )
        );
        static SecuritySignal Signal() =>
            new(
                Guid.NewGuid(),
                "test.rule",
                SecuritySeverity.High,
                DetectionTestTime.Start
            );
        for (int i = 1; i < SecuritySignalWriter.FlushThreshold; i++)
        {
            Assert.True(writer.TryWrite(Signal()));
            Assert.False(writer.Wake.TryRead(out _));
        }

        Assert.True(writer.TryWrite(Signal()));

        Assert.True(writer.Wake.TryRead(out _));
    }

    [Fact]
    public async Task SignalsOfOneKeyInOneBatchMakeOneAlertAndCountTheRest()
    {
        await using var fixture = new SignalFixture();

        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", placement: "t1"),
            fixture.Signal(source: "ip:198.51.100.7", placement: "t1"),
            fixture.Signal(source: "ip:198.51.100.7", placement: "t1")
        );
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", placement: "t1")
        );

        Assert.Equal(4, (await fixture.SignalRowsAsync()).Count);
        SecurityAlert alert = Assert.Single(await fixture.AlertsAsync());
        Assert.Equal(1, alert.Count);
        Assert.False(alert.Update);
        SecurityAlertMarkerRecord marker = Assert.Single(
            await fixture.MarkersAsync(),
            m => m.AlertId is not null
        );
        Assert.Equal(alert.Id, marker.AlertId);
        Assert.Equal(4, marker.Count);
        Assert.Equal(1, marker.DeliveredCount);
    }

    [Fact]
    public async Task ADifferentSourcePlacementOrDecoyIsAnotherAlert()
    {
        await using var fixture = new SignalFixture();
        var decoy = Guid.NewGuid();

        await fixture.WriteAsync(
            fixture.Signal(
                source: "ip:198.51.100.7",
                placement: "t1",
                decoy: decoy
            ),
            fixture.Signal(
                source: "ip:198.51.100.8",
                placement: "t1",
                decoy: decoy
            ),
            fixture.Signal(
                source: "ip:198.51.100.7",
                placement: "t2",
                decoy: decoy
            ),
            fixture.Signal(
                source: "ip:198.51.100.7",
                placement: "t1",
                decoy: Guid.NewGuid()
            ),
            fixture.Signal(
                rule: "test.other",
                source: "ip:198.51.100.7",
                placement: "t1",
                decoy: decoy
            )
        );

        Assert.Equal(5, (await fixture.AlertsAsync()).Count);
    }

    [Fact]
    public async Task AMoreSevereSignalOfTheSameHourRaisesItsOwnAlert()
    {
        await using var fixture = new SignalFixture();

        foreach (
            SecuritySeverity severity in new[]
            {
                SecuritySeverity.High,
                SecuritySeverity.Critical,
                SecuritySeverity.High,
            }
        )
        {
            await fixture.WriteAsync(
                fixture.Signal(severity: severity, source: "ip:198.51.100.7")
            );
        }

        Assert.Equal(
            [SecuritySeverity.High, SecuritySeverity.Critical],
            (await fixture.AlertsAsync())
                .Select(alert => alert.Severity)
                .Order()
        );
    }

    [Fact]
    public async Task SignalsThatNameOnlyASubjectAreGroupedByIt()
    {
        await using var fixture = new SignalFixture();

        await fixture.WriteAsync(
            fixture.Signal(subject: "one"),
            fixture.Signal(subject: "two"),
            fixture.Signal(subject: "two")
        );
        Assert.Equal(2, (await fixture.AlertsAsync()).Count);

        // With a source the subject stays out of the key.
        await fixture.WriteAsync(
            fixture.Signal(subject: "one", source: "ip:198.51.100.7"),
            fixture.Signal(subject: "two", source: "ip:198.51.100.7")
        );
        Assert.Equal(3, (await fixture.AlertsAsync()).Count);
    }

    [Fact]
    public async Task ReportsOfManyAccountsLeaveTheAlertsOfASeverityToOthers()
    {
        await using var fixture = new SignalFixture();
        SecuritySignal[] Reports(string rule) =>
            [
                .. Enumerable
                    .Range(1, 210)
                    .Select(i => fixture.Signal(rule: rule, subject: "a" + i)),
            ];

        await fixture.WriteAsync([.. Reports("test.a"), .. Reports("test.b")]);
        await fixture.WriteAsync(
            fixture.Signal(
                rule: "decoy.login.attempt",
                source: "ip:198.51.100.7",
                placement: "t1",
                decoy: Guid.NewGuid()
            )
        );

        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        // Each rule has its own share, and one summary stands for the rest.
        Assert.Equal(20, alerts.Count(a => a.Rule == "test.a"));
        Assert.Equal(20, alerts.Count(a => a.Rule == "test.b"));
        Assert.Single(alerts, a => a.Rule == "decoy.login.attempt");
        Assert.Equal(
            "cap:subject",
            Assert
                .Single(alerts, a => a.Rule == SecurityRules.AlertsSuppressed)
                .Detail
        );
        Assert.Equal(41, await fixture.CapCountAsync("severity", "High", null));
        Assert.Equal(421, (await fixture.SignalRowsAsync()).Count);
    }

    [Fact]
    public async Task UpdatesOfManyAccountsHaveAShareOfTheirOwn()
    {
        await using var fixture = new SignalFixture();
        // Each account twice, so its alert has an update when the hour ends.
        Task TwentyAsync(string name) =>
            fixture.WriteAsync([
                .. Enumerable
                    .Range(1, 40)
                    .Select(i => fixture.Signal(subject: name + i % 20)),
            ]);
        async Task CloseAsync()
        {
            while (await fixture.Store.CloseWindowsAsync(default) > 0) { }
        }
        async Task CountAsync(int alerts, int updates, int summaries)
        {
            List<SecurityAlert> all = await fixture.AlertsAsync();
            Assert.Equal(
                (alerts, updates, summaries),
                (
                    all.Count(a => a.Rule == "test.rule" && !a.Update),
                    all.Count(a => a.Rule == "test.rule" && a.Update),
                    all.Count(a => a.Rule == SecurityRules.AlertsSuppressed)
                )
            );
        }

        await TwentyAsync("a");
        fixture.Clock.Advance(TimeSpan.FromMinutes(61));
        await CloseAsync();
        await TwentyAsync("b");
        await CountAsync(40, 20, 0);

        // The updates of two hours that close together are over their share.
        fixture.Clock.Advance(TimeSpan.FromMinutes(61));
        await TwentyAsync("c");
        fixture.Clock.Advance(TimeSpan.FromMinutes(61));
        await CloseAsync();
        await CountAsync(60, 40, 1);
    }

    [Fact]
    public async Task DedupSeparatesDrillRunsAndAbsentRunIdsFromEmptyOnes()
    {
        await using var fixture = new SignalFixture();
        var one = Guid.NewGuid();
        var two = Guid.NewGuid();

        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7"),
            fixture.Signal(source: "ip:198.51.100.7", drill: true, run: one),
            fixture.Signal(source: "ip:198.51.100.7", drill: true, run: one),
            fixture.Signal(source: "ip:198.51.100.7", drill: true, run: two),
            fixture.Signal(source: "ip:198.51.100.7", detail: "again")
        );

        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        Assert.Equal(3, alerts.Count);
        Assert.Single(alerts, a => a.DrillRunId is null);
        Assert.Single(alerts, a => a.DrillRunId == one);
        Assert.Single(alerts, a => a.DrillRunId == two);
        Assert.Contains(await fixture.MarkersAsync(), m =>
            m.DrillRunId == one && m.Count == 2
        );
    }

    [Fact]
    public async Task ASourceOverItsCapIsStoredCountedAndSummarizedOnce()
    {
        await using var fixture = new SignalFixture(o =>
            o.MaxAlertsPerSourcePerHour = 3
        );

        await fixture.WriteAsync([
            .. Enumerable
                .Range(1, 6)
                .Select(i =>
                    fixture.Signal(
                        rule: "test.r" + i,
                        source: "ip:198.51.100.7",
                        placement: "t1"
                    )
                ),
        ]);

        Assert.Equal(6, (await fixture.SignalRowsAsync()).Count);
        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        Assert.Equal(4, alerts.Count);
        SecurityAlert summary = Assert.Single(alerts, a =>
            a.Rule == SecurityRules.AlertsSuppressed
        );
        Assert.Equal(SecuritySeverity.High, summary.Severity);
        Assert.Equal("cap:source", summary.Detail);
        Assert.Equal(
            3,
            await fixture.CapCountAsync("source", "High", "ip:198.51.100.7")
        );
        // The refused signals consumed no placement quota.
        Assert.Equal(3, await fixture.CapCountAsync("placement", "High", "t1"));
        SecurityAlertMarkerRecord marker = Assert.Single(
            await fixture.MarkersAsync(),
            m => m.AlertId == summary.Id
        );
        Assert.Equal(3, marker.Count);
    }

    [Fact]
    public async Task APlacementOverItsCapIsSuppressed()
    {
        await using var fixture = new SignalFixture(o =>
            o.MaxAlertsPerPlacementPerHour = 2
        );

        await fixture.WriteAsync([
            .. Enumerable
                .Range(1, 5)
                .Select(i =>
                    fixture.Signal(
                        source: "ip:198.51.100." + i,
                        placement: "t1"
                    )
                ),
            fixture.Signal(source: "ip:198.51.100.9", placement: "t2"),
        ]);

        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        Assert.Equal(
            2,
            alerts.Count(a => a.PlacementKey == "t1" && a.Rule == "test.rule")
        );
        Assert.Single(alerts, a => a.PlacementKey == "t2");
        SecurityAlert summary = Assert.Single(alerts, a =>
            a.Rule == SecurityRules.AlertsSuppressed
        );
        Assert.Equal("cap:placement", summary.Detail);
        // One source's refused signals did not spend that source's quota.
        Assert.Null(
            await fixture.CapCountAsync("source", "High", "ip:198.51.100.3")
        );
        Assert.Equal(
            1,
            await fixture.CapCountAsync("source", "High", "ip:198.51.100.1")
        );
    }

    [Fact]
    public async Task EachDecoyHasItsOwnCapAndOneSummary()
    {
        await using var fixture = new SignalFixture(o =>
            o.MaxSourcesPerDecoyPerHour = 2
        );
        var capped = Guid.NewGuid();
        var other = Guid.NewGuid();

        await fixture.WriteAsync([
            .. Enumerable
                .Range(1, 5)
                .Select(i =>
                    fixture.Signal(
                        rule: "decoy.login.attempt",
                        source: "ip:198.51.100." + i,
                        placement: "tenant.a",
                        decoy: capped
                    )
                ),
            fixture.Signal(
                rule: "decoy.login.attempt",
                source: "ip:198.51.100.1",
                placement: "tenant.b",
                decoy: other
            ),
        ]);

        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        Assert.Equal(3, alerts.Count(a => a.Rule == "decoy.login.attempt"));
        SecurityAlert summary = Assert.Single(alerts, a =>
            a.Rule == SecurityRules.AlertsSuppressed
        );
        Assert.Equal("tenant.a", summary.PlacementKey);
        Assert.Equal("cap:decoy", summary.Detail);
    }

    [Fact]
    public async Task ASeverityOverItsCapIsSuppressedAndSummariesAreExempt()
    {
        await using var fixture = new SignalFixture();

        await fixture.WriteAsync([
            .. Enumerable
                .Range(1, 70)
                .Select(i =>
                    fixture.Signal(
                        rule: "honeypot.hits",
                        severity: SecuritySeverity.Low,
                        source: "ip:198.51.100." + i
                    )
                ),
        ]);
        // The Low cap is spent; a summary signal still gets through.
        await fixture.WriteAsync(
            fixture.Signal(
                rule: SecurityRules.AlertsSuppressed,
                severity: SecuritySeverity.Low,
                source: "ip:203.0.113.1"
            )
        );

        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        Assert.Equal(60, alerts.Count(a => a.Rule == "honeypot.hits"));
        Assert.Equal(
            2,
            alerts.Count(a => a.Rule == SecurityRules.AlertsSuppressed)
        );
        Assert.Equal(60, await fixture.CapCountAsync("severity", "Low", null));
    }

    [Fact]
    public async Task ACriticalSignalIsDeliveredUnderALowFlood()
    {
        await using var fixture = new SignalFixture();
        IEnumerable<SecuritySignal> flood = Enumerable
            .Range(1, 300)
            .Select(i =>
                fixture.Signal(
                    rule: "honeypot.hits",
                    severity: SecuritySeverity.Low,
                    source: "ip:198.51.100." + i % 200,
                    placement: "t1"
                )
            );
        await fixture.WriteAsync([.. flood]);

        await fixture.WriteAsync(
            fixture.Signal(
                rule: "decoy.login.verified",
                severity: SecuritySeverity.Critical,
                source: "ip:198.51.100.5",
                placement: "t1",
                decoy: Guid.NewGuid()
            )
        );

        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        Assert.Contains(alerts, a =>
            a.Rule == "decoy.login.verified"
            && a.Severity == SecuritySeverity.Critical
        );
        Assert.True(alerts.Count(a => a.Rule == "honeypot.hits") <= 60);
    }

    [Fact]
    public async Task ADrillRunHasItsOwnCapAndNeverTouchesProductionCounters()
    {
        await using var fixture = new SignalFixture(o =>
            o.MaxDrillAlertsPerRun = 2
        );
        var run = Guid.NewGuid();

        await fixture.WriteAsync([
            .. Enumerable
                .Range(1, 5)
                .Select(i =>
                    fixture.Signal(
                        source: "ip:198.51.100." + i,
                        placement: "t1",
                        drill: true,
                        run: run
                    )
                ),
        ]);
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.1", placement: "t1")
        );

        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        Assert.Equal(2, alerts.Count(a => a.Drill && a.Rule == "test.rule"));
        SecurityAlert cap = Assert.Single(alerts, a =>
            a.Rule == SecurityRules.DrillCap
        );
        Assert.True(cap.Drill);
        Assert.Equal(run, cap.DrillRunId);
        Assert.Equal(SecuritySeverity.Low, cap.Severity);
        Assert.Single(alerts, a => !a.Drill && a.Rule == "test.rule");
        // The production signal is the only one counted against production
        // caps.
        Assert.Equal(1, await fixture.CapCountAsync("severity", "High", null));
        Assert.All(
            (await fixture.MarkersAsync()).Where(m => m.DrillRunId == run),
            m => Assert.NotNull(m.DrillRunId)
        );
    }

    [Fact]
    public async Task AMarkerOutlivesTheDeliveryAgeLimitAndItsCreationHour()
    {
        await using var fixture = new SignalFixture(o =>
            o.MaxDeliveryAge = TimeSpan.FromDays(7)
        );
        long hour = fixture.Hour;
        // A signal from three hours ago still gets a marker that lives past
        // now, longer than the longest delivery.
        await fixture.WriteAsync(
            fixture.Signal(
                source: "ip:198.51.100.7",
                at: fixture.Clock.GetUtcNow() - TimeSpan.FromHours(3)
            )
        );

        SecurityAlertMarkerRecord marker = Assert.Single(
            await fixture.MarkersAsync(),
            m => m.AlertId is not null
        );
        Assert.True(marker.WindowEndBucket < hour);
        Assert.Equal(
            hour
                + TimeSpan.TicksPerHour
                + TimeSpan.FromDays(7).Ticks
                + TimeSpan.TicksPerHour,
            marker.ExpiresBucket
        );
        await using var defaults = new SignalFixture();
        await defaults.WriteAsync(defaults.Signal(source: "ip:198.51.100.7"));
        Assert.Equal(
            defaults.Hour + 2 * TimeSpan.TicksPerHour + TimeSpan.TicksPerDay,
            Assert
                .Single(await defaults.MarkersAsync(), m =>
                    m.AlertId is not null
                )
                .ExpiresBucket
        );
    }

    [Fact]
    public async Task AShortDeliveryAgeStillKeepsAMarkerForADay()
    {
        await using var fixture = new SignalFixture(o =>
            o.MaxDeliveryAge = TimeSpan.FromHours(1)
        );

        await fixture.WriteAsync(fixture.Signal(source: "ip:198.51.100.7"));

        Assert.Equal(
            fixture.Hour + TimeSpan.TicksPerHour + TimeSpan.TicksPerDay,
            Assert
                .Single(await fixture.MarkersAsync(), m =>
                    m.AlertId is not null
                )
                .ExpiresBucket
        );
    }

    [Fact]
    public async Task AnOldSignalStillGetsItsUpdateFromADeliveredRow()
    {
        await using var fixture = new SignalFixture();
        DateTimeOffset old = fixture.Clock.GetUtcNow() - TimeSpan.FromHours(3);
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", detail: "d", at: old),
            fixture.Signal(source: "ip:198.51.100.7", at: old)
        );
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            await context
                .Set<SecurityAlertDeliveryRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.State,
                        AlertDeliveryState.Delivered
                    )
                );
        }

        Assert.Equal(1, await fixture.Store.CloseWindowsAsync(default));

        SecurityAlert update = Assert.Single(await fixture.AlertsAsync(), a =>
            a.Update
        );
        Assert.Equal(2, update.Count);
        Assert.Equal("d", update.Detail);
        Assert.Equal(old, update.FirstSeenAt);
    }

    [Fact]
    public async Task ADrillCapHoldsAcrossAnHourBoundary()
    {
        await using var fixture = new SignalFixture(o =>
            o.MaxDrillAlertsPerRun = 2
        );
        var run = Guid.NewGuid();
        SecuritySignal[] Burst(string prefix) =>
            [
                .. Enumerable
                    .Range(1, 3)
                    .Select(i =>
                        fixture.Signal(
                            source: "ip:" + prefix + i,
                            drill: true,
                            run: run
                        )
                    ),
            ];
        await fixture.WriteAsync(Burst("198.51.100."));
        fixture.Clock.Advance(TimeSpan.FromMinutes(61));

        await fixture.WriteAsync(Burst("203.0.113."));

        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        Assert.Equal(2, alerts.Count(a => a.Rule == "test.rule"));
        Assert.All(
            (await fixture.MarkersAsync()).Where(m => m.AlertId is null),
            m => Assert.Equal(run, m.DrillRunId)
        );
    }

    [Fact]
    public async Task AnUpdateAlertIsCreatedOnceAtWindowCloseWithTheTotal()
    {
        await using var fixture = new SignalFixture();
        DateTimeOffset first = fixture.Clock.GetUtcNow();
        await fixture.WriteAsync(
            fixture.Signal(
                source: "ip:198.51.100.7",
                placement: "t1",
                detail: "first"
            ),
            fixture.Signal(source: "ip:198.51.100.7", placement: "t1"),
            fixture.Signal(source: "ip:198.51.100.7", placement: "t1")
        );
        SecurityAlert original = Assert.Single(await fixture.AlertsAsync());
        long windowEnd = fixture.Hour + TimeSpan.TicksPerHour;

        fixture.Clock.Advance(TimeSpan.FromMinutes(59));
        Assert.Equal(0, await fixture.Store.CloseWindowsAsync(default));
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(0, await fixture.Store.CloseWindowsAsync(default));
        fixture.Clock.Advance(TimeSpan.FromSeconds(31));

        Assert.Equal(1, await fixture.Store.CloseWindowsAsync(default));
        Assert.Equal(0, await fixture.Store.CloseWindowsAsync(default));

        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        SecurityAlert update = Assert.Single(alerts, a => a.Update);
        Assert.Equal(original.Id, update.Id);
        Assert.Equal(3, update.Count);
        Assert.Equal(first, update.FirstSeenAt);
        Assert.Equal(
            new DateTimeOffset(windowEnd, TimeSpan.Zero),
            update.LastSeenAt
        );
        Assert.Equal("first", update.Detail);
        SecurityAlertMarkerRecord marker = Assert.Single(
            await fixture.MarkersAsync(),
            m => m.AlertId == original.Id
        );
        Assert.Equal(3, marker.DeliveredCount);
    }

    [Fact]
    public async Task AnUpdateIsExemptFromTheSourceCapButCountsAgainstTheSeverityCap()
    {
        await using var fixture = new SignalFixture(o =>
            o.MaxAlertsPerSourcePerHour = 1
        );
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7"),
            fixture.Signal(source: "ip:198.51.100.7")
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(61));
        // The new hour: the same source spends its single source slot.
        await fixture.WriteAsync(
            fixture.Signal(rule: "test.next", source: "ip:198.51.100.7")
        );
        Assert.Equal(
            1,
            await fixture.CapCountAsync("source", "High", "ip:198.51.100.7")
        );

        Assert.Equal(1, await fixture.Store.CloseWindowsAsync(default));

        Assert.Single(await fixture.AlertsAsync(), a => a.Update);

        // Now the severity cap is spent: the next update is suppressed.
        await using var capped = new SignalFixture();
        await capped.WriteAsync(
            capped.Signal(source: "ip:198.51.100.7"),
            capped.Signal(source: "ip:198.51.100.7")
        );
        capped.Clock.Advance(TimeSpan.FromMinutes(61));
        await capped.WriteAsync([
            .. Enumerable
                .Range(1, 250)
                .Select(i =>
                    capped.Signal(
                        rule: "test.fill",
                        source: "ip:203.0.113." + i % 250,
                        placement: "p" + i
                    )
                ),
        ]);
        Assert.Equal(0, await capped.Store.CloseWindowsAsync(default));
        List<SecurityAlert> alerts = await capped.AlertsAsync();
        Assert.DoesNotContain(alerts, a => a.Update && a.Rule == "test.rule");
        Assert.Contains(await capped.MarkersAsync(), m =>
            m.AlertId is not null && m.Count == m.DeliveredCount
        );
    }

    [Fact]
    public async Task StoredRowsKeepOnlyBucketsAndRandomIds()
    {
        await using var fixture = new SignalFixture();
        fixture.Clock.Advance(
            TimeSpan.FromMinutes(23) + TimeSpan.FromSeconds(45)
        );
        DateTimeOffset now = fixture.Clock.GetUtcNow();
        SecuritySignal first = fixture.Signal(
            source: "ip:198.51.100.7",
            placement: "t1",
            subject: "acct-1"
        ) with
        {
            Id = Guid.CreateVersion7(),
        };
        await fixture.WriteAsync(first, fixture.Signal(rule: "test.other"));
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        await fixture.WriteAsync(
            fixture.Signal(placement: "t1", subject: "acct-1")
        );

        long bucket = fixture.Crypto.Bucket(now);
        List<SecuritySignalRecord> rows = await fixture.SignalRowsAsync();
        SecuritySignalRecord row = rows.Single(r =>
            fixture.Open(r).Id == first.Id
        );
        Assert.Equal(bucket, row.HourBucket);
        Assert.NotEqual(first.Id, row.Id);
        Assert.Equal(4, row.Id.Version);
        Assert.Equal(
            fixture.Crypto.Bucket(now + fixture.Options.SignalRetention)
                + fixture.Options.BucketSize.Ticks,
            row.ExpiresBucket
        );
        Assert.Equal(1052, row.Sealed.Length);
        Assert.Equal(64, row.SubjectTag!.Length);
        Assert.Contains(row.SubjectTag, SlotTags("acct-1", bucket));
        // The placement tag is random, not keyed by placement and bucket.
        Assert.Equal(64, row.PlacementTag!.Length);
        Assert.NotEqual(
            fixture.Crypto.Tag("placement", "t1", bucket),
            row.PlacementTag
        );
        // The same subject has an unrelated tag in the next hour; rows
        // without a subject get random tags that differ from each other.
        SecuritySignalRecord later = rows.Single(r =>
            r.HourBucket != bucket
            && SlotTags("acct-1", r.HourBucket).Contains(r.SubjectTag!)
        );
        // The written tag is one of the slot tags, never the slotless one.
        List<string> SlotTags(string subject, long at)
        {
            var tags = new List<string>();
            SubjectTags.AddAll(tags, fixture.Crypto, subject, at);
            tags.RemoveAt(tags.Count - 1);
            return tags;
        }
        Assert.NotEqual(row.SubjectTag, later.SubjectTag);
        Assert.NotEqual(row.PlacementTag, later.PlacementTag);
        SecuritySignalRecord[] anonymous =
        [
            .. rows.Where(r => r.Id != row.Id && r.Id != later.Id),
        ];
        Assert.Single(anonymous);
        Assert.NotEqual(anonymous[0].SubjectTag, anonymous[0].PlacementTag);

        Assert.All(await fixture.DeliveryRowsAsync(), delivery =>
        {
            Assert.Equal(delivery.CreatedBucket, delivery.DueUtcTicks);
            Assert.Equal(
                0,
                delivery.CreatedBucket % fixture.Options.BucketSize.Ticks
            );
            Assert.Equal(4124, delivery.Sealed.Length);
            Assert.Equal(AlertDeliveryState.Pending, delivery.State);
        });
        Assert.All(await fixture.MarkersAsync(), marker =>
        {
            Assert.Equal(0, marker.WindowEndBucket % TimeSpan.TicksPerHour);
            Assert.Equal(64, marker.Key.Length);
            Assert.True(marker.ExpiresBucket > marker.WindowEndBucket);
        });
    }

    [Fact]
    public async Task TheDefaultRouterMakesOneDeliveryPerSink()
    {
        await using var fixture = new SignalFixture(
            sinkNames: ["mail", "hook"]
        );

        await fixture.WriteAsync(fixture.Signal(source: "ip:198.51.100.7"));

        List<SecurityAlertDeliveryRecord> rows =
            await fixture.DeliveryRowsAsync();
        Assert.Equal(["hook", "mail"], rows.Select(r => r.Sink).Order());
        Assert.Single(rows.Select(r => r.AlertId).Distinct());
        Assert.Equal(2, rows.Select(r => r.Id).Distinct().Count());
        SecurityAlert alert = fixture.Open(rows[0]);
        Assert.Equal("test.rule", alert.Rule);
        Assert.Equal("ip:198.51.100.7", alert.SourceAddress);
        Assert.Equal(rows[0].AlertId, alert.Id);
    }

    [Fact]
    public async Task ACustomRouterPicksTheSinksAndBadNamesAreIgnored()
    {
        await using var fixture = new SignalFixture(
            router: _ => new FixedRouter([
                "mail",
                "mail",
                "",
                new string('x', 65),
                "ghost",
            ]),
            sinkNames: ["mail", "hook"]
        );

        await fixture.WriteAsync(fixture.Signal());

        Assert.Equal(
            ["ghost", "mail"],
            (await fixture.DeliveryRowsAsync()).Select(r => r.Sink).Order()
        );
    }

    [Fact]
    public async Task ASinkNameOfSixtyFourCharactersIsRouted()
    {
        string longest = new('x', 64);
        await using var fixture = new SignalFixture(
            router: _ => new FixedRouter([longest]),
            sinkNames: [longest]
        );

        await fixture.WriteAsync(fixture.Signal());

        Assert.Equal(
            [longest],
            (await fixture.DeliveryRowsAsync()).Select(r => r.Sink)
        );
    }

    [Fact]
    public async Task AThrowingRouterSendsTheAlertToEverySink()
    {
        await using var fixture = new SignalFixture(
            router: _ => new FixedRouter(null),
            sinkNames: ["mail", "hook"]
        );

        await fixture.WriteAsync(fixture.Signal());

        Assert.Equal(
            ["hook", "mail"],
            (await fixture.DeliveryRowsAsync()).Select(r => r.Sink).Order()
        );
    }

    [Theory]
    [InlineData("ip:203.0.113.77", "ip:203.0.113.0/24")]
    [InlineData("203.0.113.77", "203.0.113.0/24")]
    [InlineData("ip:2001:db8:1:2::/64", "ip:2001:db8:1:2::/64")]
    [InlineData("anonymous", "anonymous")]
    [InlineData(null, null)]
    public async Task TruncatedPrecisionCutsIPv4SourcesBeforeSealing(
        string? source,
        string? expected
    )
    {
        await using var fixture = new SignalFixture(o =>
            o.SourcePrecision = NetworkPrecision.Truncated
        );

        await fixture.WriteAsync(fixture.Signal(source: source));

        Assert.Equal(
            expected,
            (await fixture.SignalsAsync()).Single().SourcePartition
        );
        Assert.Equal(
            expected,
            (await fixture.AlertsAsync()).Single().SourceAddress
        );
    }

    [Fact]
    public async Task OneUnencodableSignalDoesNotRollBackTheBatch()
    {
        await using var fixture = new SignalFixture();
        // An OccurredAt this late overflows the retention sum.
        SecuritySignal bad = fixture.Signal(
            rule: "test.bad",
            at: DateTimeOffset.MaxValue
        );

        await fixture.WriteAsync(
            bad,
            fixture.Signal(rule: "test.good", source: "ip:198.51.100.7")
        );

        Assert.Equal(
            ["test.good"],
            (await fixture.SignalsAsync()).Select(s => s.Rule)
        );
    }

    [Theory]
    [InlineData("key")]
    [InlineData("bucket")]
    [InlineData("queue")]
    [InlineData("queuemax")]
    [InlineData("flush")]
    [InlineData("cap")]
    [InlineData("retention")]
    [InlineData("age")]
    public void OptionsOutsideTheirBoundsAreRefused(string which)
    {
        var options = new DetectionOptions { Key = DetectionTestTime.Key(1) };
        switch (which)
        {
            case "key":
                options.Key = [1, 2, 3];
                break;
            case "bucket":
                options.BucketSize = TimeSpan.FromMinutes(7);
                break;
            case "queue":
                options.QueueCapacity = 0;
                break;
            case "queuemax":
                options.QueueCapacity = 100_001;
                break;
            case "flush":
                options.FlushInterval = TimeSpan.FromMinutes(5);
                break;
            case "cap":
                options.MaxAlertsPerSourcePerHour = 0;
                break;
            case "retention":
                options.SignalRetention = TimeSpan.FromDays(3);
                break;
            default:
                options.BucketSize = TimeSpan.FromHours(1);
                options.MaxDeliveryAge = TimeSpan.FromMinutes(30);
                break;
        }

        string? problem = DetectionOptionsRules.Check(options);

        Assert.NotNull(problem);
        Assert.Equal(which == "key", problem == DetectionErrors.KeyMissing);
        Assert.Null(
            DetectionOptionsRules.Check(
                new DetectionOptions { Key = DetectionTestTime.Key(1) }
            )
        );
    }

    [Fact]
    public void OptionsAtTheirExactBoundsAreAcceptedAndOneStepPastRefused()
    {
        var tick = TimeSpan.FromTicks(1);
        Action<DetectionOptions>[] accepted =
        [
            options => options.BucketSize = TimeSpan.FromMinutes(5),
            options => options.QueueCapacity = 1,
            options => options.QueueCapacity = 100_000,
            options => options.FlushInterval = TimeSpan.FromMilliseconds(50),
            options => options.FlushInterval = TimeSpan.FromSeconds(30),
            options =>
            {
                options.MaxAlertsPerSourcePerHour = 1;
                options.MaxAlertsPerPlacementPerHour = 1;
                options.MaxSourcesPerDecoyPerHour = 1;
                options.MaxDrillAlertsPerRun = 1;
            },
            options => options.SignalRetention = TimeSpan.FromDays(7),
            options => options.SignalRetention = TimeSpan.FromDays(730),
            options => options.MaxDeliveryAge = options.BucketSize,
        ];
        Action<DetectionOptions>[] refused =
        [
            options =>
                options.FlushInterval = TimeSpan.FromMilliseconds(50) - tick,
            options => options.FlushInterval = TimeSpan.FromSeconds(30) + tick,
            options => options.MaxAlertsPerPlacementPerHour = 0,
            options => options.MaxSourcesPerDecoyPerHour = 0,
            options => options.MaxDrillAlertsPerRun = 0,
            options => options.SignalRetention = TimeSpan.FromDays(7) - tick,
            options => options.SignalRetention = TimeSpan.FromDays(730) + tick,
            options => options.MaxDeliveryAge = options.BucketSize - tick,
        ];

        foreach (Action<DetectionOptions> configure in accepted)
        {
            var options = new DetectionOptions
            {
                Key = DetectionTestTime.Key(1),
            };
            configure(options);
            Assert.Null(DetectionOptionsRules.Check(options));
        }
        foreach (Action<DetectionOptions> configure in refused)
        {
            var options = new DetectionOptions
            {
                Key = DetectionTestTime.Key(1),
            };
            configure(options);
            Assert.NotNull(DetectionOptionsRules.Check(options));
        }
    }

    private sealed class FixedRouter(string[]? names) : ISecurityAlertRouter
    {
        public ValueTask<ImmutableArray<string>> RouteAsync(
            SecurityAlert alert,
            CancellationToken cancellationToken
        ) =>
            names is null
                ? throw new InvalidOperationException("Router failure.")
                : ValueTask.FromResult(ImmutableArray.Create(names));
    }
}
