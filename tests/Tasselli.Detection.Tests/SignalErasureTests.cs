using System.Collections.Immutable;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Signals;

namespace Tasselli.Integrations.Tests;

public sealed class SignalErasureTests
{
    private static readonly AuthenticationSubject Subject = new(
        "fabricators",
        TestUserIds.Of("user-1")
    );

    private static readonly string Key = AuthenticationRules.SubjectKey(
        Subject
    );

    private static readonly ImmutableArray<string> NoActors = [];

    // Erasure computes tags for every bucket in the retention: five-minute
    // buckets over the default 180 days took 22 seconds.
    [Theory]
    [InlineData(60, 180)]
    [InlineData(5, 10)]
    public async Task ErasingASubjectDeletesItsSignalsAndRedactsTheirDeliveries(
        int bucketMinutes,
        int retentionDays
    )
    {
        await using var fixture = new SignalFixture(o =>
        {
            o.BucketSize = TimeSpan.FromMinutes(bucketMinutes);
            o.SignalRetention = TimeSpan.FromDays(retentionDays);
        });
        DateTimeOffset start = fixture.Clock.GetUtcNow();
        // Not on the hour, so hourly steps would miss a five-minute bucket.
        DateTimeOffset old =
            start
            - TimeSpan.FromDays(retentionDays - 1)
            + TimeSpan.FromMinutes(35);
        await fixture.WriteAsync(
            fixture.Signal(
                "decoy.login.attempt",
                source: "ip:198.51.100.7",
                subject: Key,
                actor: "staff-1",
                detail: "secret detail",
                at: old
            ),
            fixture.Signal(
                "test.other",
                source: "ip:198.51.100.8",
                subject: "someone-else",
                detail: "other detail"
            ),
            fixture.Signal("test.none", source: "ip:198.51.100.9")
        );
        fixture.Clock.Advance(TimeSpan.FromHours(7));
        await fixture.WriteAsync(
            fixture.Signal(
                "decoy.login.verified",
                SecuritySeverity.Critical,
                source: "ip:198.51.100.7",
                subject: Key,
                detail: "again"
            )
        );

        // Two signals deleted and the two pending deliveries of their alerts
        // redacted.
        SecuritySignalErasure erased = await fixture.Eraser.EraseSubjectAsync(
            Subject,
            NoActors,
            default
        );

        Assert.Equal(new SecuritySignalErasure(2, 2, 0), erased);
        List<SecuritySignal> signals = await fixture.SignalsAsync();
        Assert.DoesNotContain(signals, s => s.SubjectKey == Key);
        SecuritySignal other = signals.Single(s => s.Rule == "test.other");
        Assert.Equal("ip:198.51.100.8", other.SourcePartition);
        Assert.Equal("other detail", other.Detail);
        Assert.Equal(
            "ip:198.51.100.9",
            signals.Single(s => s.Rule == "test.none").SourcePartition
        );
        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        Assert.All(
            alerts.Where(a =>
                a.Rule is "decoy.login.attempt" or "decoy.login.verified"
            ),
            alert =>
            {
                Assert.Null(alert.SourceAddress);
                Assert.Null(alert.Detail);
                Assert.Equal(1, alert.Count);
            }
        );
        Assert.Equal(
            "ip:198.51.100.8",
            alerts.Single(a => a.Rule == "test.other").SourceAddress
        );

        Assert.Equal(
            new SecuritySignalErasure(0, 0, 0),
            await fixture.Eraser.EraseSubjectAsync(Subject, NoActors, default)
        );
    }

    // Test 2: an alert shared with another subject loses source and detail;
    // the other subject's signal stays byte-identical.
    // An earlier version left the severity out of the marker key.
    [Fact]
    public async Task AMarkerWithTheFormerKeyStillLeadsToItsDeliveries()
    {
        await using var fixture = new SignalFixture();
        SecuritySignal signal = fixture.Signal(
            source: "ip:198.51.100.7",
            subject: Key,
            detail: "secret detail"
        );
        await fixture.WriteAsync(signal);
        string dedup = AlertKeys.Dedup(fixture.Crypto, signal);
        string former = AlertKeys.FormerDedup(fixture.Crypto, signal);
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            SecurityAlertMarkerRecord marker = await context
                .Set<SecurityAlertMarkerRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.Key == dedup);
            context.Remove(marker);
            await context.SaveChangesAsync();
            marker.Key = former;
            context.Add(marker);
            await context.SaveChangesAsync();
        }

        Assert.Equal(
            new SecuritySignalErasure(1, 1, 0),
            await fixture.Eraser.EraseSubjectAsync(Subject, NoActors, default)
        );

        SecurityAlert alert = Assert.Single(await fixture.AlertsAsync());
        Assert.Null(alert.SourceAddress);
        Assert.Null(alert.Detail);
    }

    [Fact]
    public async Task ASharedAlertIsRedactedAndTheOtherSubjectsSignalStays()
    {
        await using var fixture = new SignalFixture();
        string other = AuthenticationRules.SubjectKey(
            new("fabricators", TestUserIds.Of("user-2"))
        );
        await fixture.WriteAsync(
            fixture.Signal(
                "test.shared",
                source: "ip:198.51.100.7",
                placement: "p1",
                subject: Key,
                detail: "a"
            ),
            fixture.Signal(
                "test.shared",
                source: "ip:198.51.100.7",
                placement: "p1",
                subject: other,
                detail: "b"
            )
        );
        SecuritySignalRecord kept = (await fixture.SignalRowsAsync()).Single(
            row => Open(fixture, row).SubjectKey == other
        );

        SecuritySignalErasure erased = await fixture.Eraser.EraseSubjectAsync(
            Subject,
            NoActors,
            default
        );

        Assert.Equal(1, erased.Deleted);
        SecuritySignalRecord after = Assert.Single(
            await fixture.SignalRowsAsync()
        );
        Assert.Equal(kept.Id, after.Id);
        Assert.Equal(kept.Sealed, after.Sealed);
        SecurityAlert alert = Assert.Single(await fixture.AlertsAsync());
        Assert.Null(alert.SourceAddress);
        Assert.Null(alert.Detail);
    }

    [Fact]
    public async Task ErasingAlsoClearsTheUpdateAlertOfTheSameAlert()
    {
        await using var fixture = new SignalFixture();
        await fixture.WriteAsync(
            fixture.Signal(
                source: "ip:198.51.100.7",
                subject: Key,
                detail: "d"
            ),
            fixture.Signal(source: "ip:198.51.100.7", subject: Key, detail: "d")
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(61));
        Assert.Equal(1, await fixture.Store.CloseWindowsAsync(default));
        Assert.All(await fixture.AlertsAsync(), alert =>
            Assert.Equal("ip:198.51.100.7", alert.SourceAddress)
        );

        // Two signals and the fresh and the update delivery.
        Assert.Equal(
            new SecuritySignalErasure(2, 2, 0),
            await fixture.Eraser.EraseSubjectAsync(Subject, NoActors, default)
        );

        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        Assert.Equal(2, alerts.Count);
        Assert.All(alerts, alert =>
        {
            Assert.Null(alert.SourceAddress);
            Assert.Null(alert.Detail);
        });
        Assert.Single(alerts, a => a.Update && a.Count == 2);
    }

    [Fact]
    public async Task ADeliveredAlertIsErasedToo()
    {
        await using var fixture = new SignalFixture();
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", subject: Key, detail: "d")
        );
        await MarkDeliveredAsync(fixture);

        Assert.Equal(
            new SecuritySignalErasure(1, 1, 0),
            await fixture.Eraser.EraseSubjectAsync(Subject, NoActors, default)
        );

        SecurityAlert alert = (await fixture.AlertsAsync()).Single();
        Assert.Null(alert.SourceAddress);
        Assert.Null(alert.Detail);
    }

    [Fact]
    public async Task ErasedDataDoesNotReturnInTheUpdateOfALaterWindowClose()
    {
        await using var fixture = new SignalFixture();
        await fixture.WriteAsync(
            fixture.Signal(
                source: "ip:198.51.100.7",
                subject: Key,
                detail: "d"
            ),
            fixture.Signal(source: "ip:198.51.100.7", subject: Key, detail: "d")
        );
        // The first alert is delivered, then the subject is erased, then
        // the window closes.
        await MarkDeliveredAsync(fixture);
        Assert.Equal(
            new SecuritySignalErasure(2, 1, 0),
            await fixture.Eraser.EraseSubjectAsync(Subject, NoActors, default)
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(61));

        Assert.Equal(1, await fixture.Store.CloseWindowsAsync(default));

        SecurityAlert update = Assert.Single(await fixture.AlertsAsync(), a =>
            a.Update
        );
        Assert.Equal(2, update.Count);
        Assert.Null(update.SourceAddress);
        Assert.Null(update.Detail);
    }

    [Fact]
    public async Task AnInterruptedErasureIsFinishedByCallingItAgain()
    {
        var interrupt = new FailNthUpdate();
        await using var fixture = new SignalFixture(customize: builder =>
            builder.AddInterceptors(interrupt)
        );
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", subject: Key, detail: "d")
        );
        // The delivery is cleared first, the signal deleted second; stop
        // between.
        interrupt.Arm(2);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Eraser.EraseSubjectAsync(Subject, NoActors, default)
        );
        Assert.Null((await fixture.AlertsAsync()).Single().SourceAddress);
        Assert.Equal(
            "ip:198.51.100.7",
            (await fixture.SignalsAsync()).Single().SourcePartition
        );

        Assert.Equal(
            new SecuritySignalErasure(1, 0, 0),
            await fixture.Eraser.EraseSubjectAsync(Subject, NoActors, default)
        );

        Assert.Empty(await fixture.SignalsAsync());
        Assert.Null((await fixture.AlertsAsync()).Single().Detail);
        Assert.Equal(
            new SecuritySignalErasure(0, 0, 0),
            await fixture.Eraser.EraseSubjectAsync(Subject, NoActors, default)
        );
    }

    [Fact]
    public async Task ASubjectWithoutSignalsChangesNothing()
    {
        await using var fixture = new SignalFixture();
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", subject: "someone-else")
        );

        Assert.Equal(
            new SecuritySignalErasure(0, 0, 0),
            await fixture.Eraser.EraseSubjectAsync(Subject, NoActors, default)
        );
        Assert.Single(await fixture.SignalsAsync());
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            fixture.Eraser.EraseSubjectAsync(null!, NoActors, default)
        );
    }

    // N-M1: erasing by a decoy's subject keeps every attempt on the decoy
    // with its rule and time, and removes only source, detail and actor.
    [Fact]
    public async Task ADecoySubjectKeepsItsSignalsAndLosesSourceDetailAndActor()
    {
        await using var fixture = new SignalFixture();
        var catalog = new FakeDecoyCatalog();
        catalog.AddAccount(Subject, "decoy@example.invalid");
        DateTimeOffset at = fixture.Clock.GetUtcNow();
        await fixture.WriteAsync(
            fixture.Signal(
                SecurityRules.DecoyLoginAttempt,
                source: "ip:198.51.100.7",
                subject: Key,
                actor: "staff-1",
                detail: "d"
            ),
            fixture.Signal(
                SecurityRules.DecoyLoginVerified,
                SecuritySeverity.Critical,
                source: "ip:198.51.100.7",
                subject: Key
            )
        );

        SecuritySignalErasure erased = await Eraser(fixture, catalog)
            .EraseSubjectAsync(Subject, NoActors, default);

        Assert.Equal(new SecuritySignalErasure(0, 4, 0), erased);
        List<SecuritySignal> signals = await fixture.SignalsAsync();
        Assert.Equal(2, signals.Count);
        Assert.All(signals, signal =>
        {
            Assert.Equal(Key, signal.SubjectKey);
            Assert.Equal(at, signal.OccurredAt);
            Assert.Null(signal.SourcePartition);
            Assert.Null(signal.Detail);
            Assert.Null(signal.ActorKey);
        });
        Assert.Contains(signals, s =>
            s.Rule == SecurityRules.DecoyLoginAttempt
        );
        Assert.Contains(signals, s =>
            s.Rule == SecurityRules.DecoyLoginVerified
        );
        Assert.Equal(1, catalog.Refreshes);
    }

    [Fact]
    public async Task ACatalogThatCannotConfirmTheSubjectStopsBeforeAnyWrite()
    {
        await using var fixture = new SignalFixture();
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", subject: Key, detail: "d")
        );
        List<SecuritySignalRecord> before = await fixture.SignalRowsAsync();

        foreach (
            IDecoyCatalog catalog in new IDecoyCatalog[]
            {
                new ThrowingDecoyCatalog(),
                new FakeDecoyCatalog { Unavailable = true },
            }
        )
        {
            InvalidOperationException error =
                await Assert.ThrowsAnyAsync<InvalidOperationException>(() =>
                    Eraser(fixture, catalog)
                        .EraseSubjectAsync(Subject, NoActors, default)
                );
            if (catalog is FakeDecoyCatalog)
            {
                Assert.Equal(
                    DetectionErrors.DecoyCheckUnavailable,
                    error.Message
                );
            }
        }

        List<SecuritySignalRecord> after = await fixture.SignalRowsAsync();
        Assert.Equal(
            before.Select(row => (row.Id, Convert.ToHexString(row.Sealed))),
            after.Select(row => (row.Id, Convert.ToHexString(row.Sealed)))
        );
        Assert.Equal(
            "ip:198.51.100.7",
            (await fixture.AlertsAsync()).Single().SourceAddress
        );
    }

    [Fact]
    public async Task NamedActorKeysAreRemovedFromOtherSignals()
    {
        await using var fixture = new SignalFixture();
        await fixture.WriteAsync(
            fixture.Signal(
                "test.staff",
                source: "ip:198.51.100.8",
                subject: "someone-else",
                actor: "staff-1",
                detail: "kept"
            ),
            fixture.Signal(
                "test.other",
                source: "ip:198.51.100.9",
                subject: "someone-else",
                actor: "staff-2"
            )
        );

        SecuritySignalErasure erased = await fixture.Eraser.EraseSubjectAsync(
            Subject,
            ["staff-1"],
            default
        );

        Assert.Equal(new SecuritySignalErasure(0, 1, 0), erased);
        List<SecuritySignal> signals = await fixture.SignalsAsync();
        SecuritySignal staff = signals.Single(s => s.Rule == "test.staff");
        Assert.Null(staff.ActorKey);
        Assert.Equal("ip:198.51.100.8", staff.SourcePartition);
        Assert.Equal("kept", staff.Detail);
        Assert.Equal(
            "staff-2",
            signals.Single(s => s.Rule == "test.other").ActorKey
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Eraser.EraseSubjectAsync(Subject, ["bad key"], default)
        );
    }

    // Test 13: more than one page of the subject's signals plus rows that
    // fail to decrypt; every readable row goes in one run, the unreadable
    // ones are counted and left, and the run ends.
    [Fact]
    public async Task KeysetPagingDeletesEveryReadableRowAndCountsTheUnreadable()
    {
        await using var fixture = new SignalFixture();
        SecuritySignal[] batch =
        [
            .. Enumerable
                .Range(0, 230)
                .Select(i =>
                    fixture.Signal(
                        "test.rule" + i % 3,
                        source: "ip:198.51.100." + i % 200,
                        subject: Key
                    )
                ),
        ];
        foreach (SecuritySignal[] chunk in batch.Chunk(50))
        {
            await fixture.WriteAsync(chunk);
        }
        Guid[] broken =
        [
            .. (await fixture.SignalRowsAsync()).Take(3).Select(row => row.Id),
        ];
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            await context
                .Set<SecuritySignalRecord>()
                .Where(row => broken.Contains(row.Id))
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Sealed, new byte[64])
                );
        }

        SecuritySignalErasure erased = await fixture.Eraser.EraseSubjectAsync(
            Subject,
            NoActors,
            default
        );

        Assert.Equal(227, erased.Deleted);
        Assert.Equal(3, erased.Unreadable);
        Assert.Equal(
            broken.Order(),
            (await fixture.SignalRowsAsync()).Select(row => row.Id).Order()
        );
    }

    // The second page starts after the last row of the first, so a row that
    // stays (unreadable) is never read twice.
    [Fact]
    public async Task KeysetPagingReadsTheRowAtAPageEdgeOnce()
    {
        await using var fixture = new SignalFixture();
        foreach (
            SecuritySignal[] chunk in Enumerable
                .Range(0, 201)
                .Select(_ => fixture.Signal(subject: Key))
                .Chunk(50)
        )
        {
            await fixture.WriteAsync(chunk);
        }
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            await context
                .Set<SecuritySignalRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Sealed, new byte[64])
                );
        }

        SecuritySignalErasure erased = await fixture.Eraser.EraseSubjectAsync(
            Subject,
            NoActors,
            default
        );

        Assert.Equal(new SecuritySignalErasure(0, 0, 201), erased);
    }

    [Fact]
    public async Task ADeliveryParkedAtTheMarkersExpiryIsRedacted()
    {
        await using var fixture = new SignalFixture();
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", subject: Key, detail: "d")
        );
        SecurityAlertMarkerRecord marker = Assert.Single(
            await fixture.MarkersAsync(),
            item => item.AlertId is not null
        );
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            await context
                .Set<SecurityAlertDeliveryRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.DueUtcTicks,
                        marker.ExpiresBucket
                    )
                );
        }

        Assert.Equal(
            new SecuritySignalErasure(1, 1, 0),
            await fixture.Eraser.EraseSubjectAsync(Subject, NoActors, default)
        );

        SecurityAlert alert = Assert.Single(await fixture.AlertsAsync());
        Assert.Null(alert.SourceAddress);
        Assert.Null(alert.Detail);
    }

    [Fact]
    public async Task MoreThanOnePageOfDeliveriesOfOneAlertAreAllRedacted()
    {
        await using var fixture = new SignalFixture();
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", subject: Key, detail: "d")
        );
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            SecurityAlertDeliveryRecord first = await context
                .Set<SecurityAlertDeliveryRecord>()
                .AsNoTracking()
                .SingleAsync();
            byte[] alert = fixture.AlertCodec.Encode(fixture.Open(first));
            for (int i = 0; i < 200; i++)
            {
                var id = Guid.NewGuid();
                context.Add(
                    new SecurityAlertDeliveryRecord
                    {
                        Id = id,
                        AlertId = first.AlertId,
                        Sink = first.Sink,
                        State = first.State,
                        DueUtcTicks = first.DueUtcTicks,
                        Sealed = fixture.Crypto.Seal(
                            DetectionTableNames.Deliveries,
                            id,
                            alert
                        ),
                        CreatedBucket = first.CreatedBucket,
                    }
                );
            }
            await context.SaveChangesAsync();
        }

        Assert.Equal(
            new SecuritySignalErasure(1, 201, 0),
            await fixture.Eraser.EraseSubjectAsync(Subject, NoActors, default)
        );

        List<SecurityAlert> alerts = await fixture.AlertsAsync();
        Assert.Equal(201, alerts.Count);
        Assert.All(alerts, item => Assert.Null(item.Detail));
    }

    [Fact]
    public async Task ADecoySignalLosesWhicheverFieldItHasAndOneWithNoneIsLeftAlone()
    {
        await using var fixture = new SignalFixture();
        var catalog = new FakeDecoyCatalog();
        catalog.AddAccount(Subject, "decoy@example.invalid");
        await fixture.WriteAsync(
            fixture.Signal("test.detail", subject: Key, detail: "d"),
            fixture.Signal("test.actor", subject: Key, actor: "staff-1"),
            fixture.Signal("test.bare", subject: Key)
        );
        SecuritySignalRecord bare = (await fixture.SignalRowsAsync()).Single(
            row => fixture.Open(row).Rule == "test.bare"
        );

        SecuritySignalErasure erased = await Eraser(fixture, catalog)
            .EraseSubjectAsync(Subject, NoActors, default);

        // Two signals and the delivery that carried the detail.
        Assert.Equal(new SecuritySignalErasure(0, 3, 0), erased);
        List<SecuritySignal> signals = await fixture.SignalsAsync();
        Assert.Equal(3, signals.Count);
        Assert.All(signals, signal =>
        {
            Assert.Equal(Key, signal.SubjectKey);
            Assert.Null(signal.Detail);
            Assert.Null(signal.ActorKey);
        });
        Assert.Equal(
            bare.Sealed,
            (await fixture.SignalRowsAsync())
                .Single(row => row.Id == bare.Id)
                .Sealed
        );
    }

    [Fact]
    public async Task ADeliveryThatNoLongerOpensIsSkippedAndTheSignalStillErased()
    {
        await using var fixture = new SignalFixture();
        await fixture.WriteAsync(
            fixture.Signal(source: "ip:198.51.100.7", subject: Key, detail: "d")
        );
        await using (SignalTestContext context = fixture.CreateDbContext())
        {
            SecurityAlertDeliveryRecord row = await context
                .Set<SecurityAlertDeliveryRecord>()
                .SingleAsync();
            byte[] tampered = [.. row.Sealed];
            tampered[^1] ^= 1;
            row.Sealed = tampered;
            await context.SaveChangesAsync();
        }

        Assert.Equal(
            new SecuritySignalErasure(1, 0, 0),
            await fixture.Eraser.EraseSubjectAsync(Subject, NoActors, default)
        );

        Assert.Empty(await fixture.SignalsAsync());
    }

    private static SecuritySignal Open(
        SignalFixture fixture,
        SecuritySignalRecord row
    ) =>
        fixture.SignalCodec.Decode(
            fixture.Crypto.Unseal(
                DetectionTableNames.Signals,
                row.Id,
                row.Sealed
            )
        );

    private static EfSecuritySignalEraser<SignalTestContext> Eraser(
        SignalFixture fixture,
        IDecoyCatalog catalog
    ) =>
        new(
            fixture,
            fixture.Crypto,
            fixture.SignalCodec,
            fixture.AlertCodec,
            Microsoft.Extensions.Options.Options.Create(fixture.Options),
            fixture.Clock,
            catalog
        );

    private static async Task MarkDeliveredAsync(SignalFixture fixture)
    {
        await using SignalTestContext context = fixture.CreateDbContext();
        await context
            .Set<SecurityAlertDeliveryRecord>()
            .ExecuteUpdateAsync(update =>
                update.SetProperty(
                    row => row.State,
                    AlertDeliveryState.Delivered
                )
            );
    }

    private sealed class FailNthUpdate : DbCommandInterceptor
    {
        private int _remaining;

        public void Arm(int nth) => _remaining = nth;

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        ) =>
            _remaining > 0 && --_remaining == 0
                ? throw new InvalidOperationException("Interrupted.")
                : base.NonQueryExecutingAsync(
                    command,
                    eventData,
                    result,
                    cancellationToken
                );
    }
}
