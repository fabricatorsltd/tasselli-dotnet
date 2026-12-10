using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The detection stage of the subject erasure (design 3.3, tests 1, 6 and 9
// for signals).
public sealed class DetectionErasureTests
{
    // G-1: the first run owes a rerun, so it is Incomplete and says when; a
    // rerun before the delay asks for the time left, and a rerun after it
    // asks for nothing more and completes.
    [Fact]
    public async Task TheSubjectsSignalsAreDeletedAndARerunIsAsked()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using var signals = new SignalFixture();
        string key = AuthenticationRules.SubjectKey(h.A);
        await signals.WriteAsync(
            signals.Signal(
                source: "ip:198.51.100.7",
                subject: key,
                detail: "d"
            ),
            signals.Signal(
                "test.other",
                source: "ip:198.51.100.8",
                subject: "x"
            )
        );
        TimeSpan flush = signals.Options.FlushInterval;
        var id = Guid.NewGuid();

        SubjectErasureReport report = await h.Eraser(stores: [Store(signals)])
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.Equal(flush, report.RerunAfter);
        Assert.True(report.EventWritten);
        SubjectErasureStoreReport stored = report.Stores.Single(store =>
            store.Store == "security_signals"
        );
        Assert.Equal(SubjectErasureOutcome.Done, stored.Outcome);
        Assert.Equal(1, stored.Deleted);
        Assert.Equal(flush, stored.RerunAfter);
        Assert.Equal(
            1,
            report
                .Stores.Single(store =>
                    store.Store == "security_alert_deliveries"
                )
                .Redacted
        );
        Assert.Equal(
            "test.other",
            Assert.Single(await signals.SignalsAsync()).Rule
        );

        h.F.Clock.Advance(flush / 2);
        SubjectErasureReport early = await h.Eraser(stores: [Store(signals)])
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Incomplete, early.Status);
        Assert.Equal(flush - flush / 2, early.RerunAfter);
        Assert.False(early.EventWritten);

        h.F.Clock.Advance(flush);
        SubjectErasureReport rerun = await h.Eraser(stores: [Store(signals)])
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Completed, rerun.Status);
        Assert.Null(rerun.RerunAfter);
        Assert.All(rerun.Stores, store => Assert.Null(store.RerunAfter));
        Assert.False(rerun.EventWritten);
    }

    // A rerun one tick before the delay ends still asks for that tick; one
    // exactly at its end asks for nothing more.
    [Fact]
    public async Task ARerunExactlyAtTheFlushDelayAsksForNothingMore()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using var signals = new SignalFixture();
        TimeSpan flush = signals.Options.FlushInterval;
        var id = Guid.NewGuid();

        await h.Eraser(stores: [Store(signals)])
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);
        h.F.Clock.Advance(flush - TimeSpan.FromTicks(1));
        SubjectErasureReport early = await h.Eraser(stores: [Store(signals)])
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);
        h.F.Clock.Advance(TimeSpan.FromTicks(1));
        SubjectErasureReport rerun = await h.Eraser(stores: [Store(signals)])
            .EraseAsync(new(h.A, "staff-1") { ErasureId = id }, default);

        Assert.Equal(TimeSpan.FromTicks(1), early.RerunAfter);
        Assert.Equal(SubjectErasureStatus.Completed, rerun.Status);
        Assert.Null(rerun.RerunAfter);
        Assert.Null(
            rerun
                .Stores.Single(store => store.Store == "security_signals")
                .RerunAfter
        );
    }

    [Fact]
    public async Task ADecoyRunReadsTheSignalsAndChangesNone()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using var signals = new SignalFixture();
        string key = AuthenticationRules.SubjectKey(h.A);
        await signals.WriteAsync(
            signals.Signal(
                SecurityRules.DecoyLoginAttempt,
                source: "ip:198.51.100.7",
                subject: key,
                detail: "d"
            )
        );
        var catalog = new FakeDecoyCatalog();
        catalog.AddAccount(h.A, "decoy@example.invalid");
        List<SecuritySignalRecord> before = await signals.SignalRowsAsync();

        SubjectErasureReport report = await h.Eraser(
                catalog: catalog,
                stores: [Store(signals)]
            )
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.Equal(signals.Options.FlushInterval, report.RerunAfter);
        Assert.All(report.Stores, store =>
            Assert.Equal(0, store.Deleted + store.Redacted)
        );
        Assert.Equal(
            signals.Options.FlushInterval,
            report
                .Stores.Single(store => store.Store == "security_signals")
                .RerunAfter
        );
        Assert.Equal(
            before.Select(row => Convert.ToHexString(row.Sealed)),
            (await signals.SignalRowsAsync()).Select(row =>
                Convert.ToHexString(row.Sealed)
            )
        );
        Assert.Equal(
            "ip:198.51.100.7",
            Assert.Single(await signals.AlertsAsync()).SourceAddress
        );
    }

    // L-1: a decoy run makes the detection stage's fresh catalog lookup too,
    // so it does the same reads as a real subject.
    [Fact]
    public async Task ADecoyRunMakesTheSameFreshLookups()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await using var signals = new SignalFixture();
        var catalog = new FakeDecoyCatalog();
        catalog.AddAccount(h.A, "decoy@example.invalid");
        var eraser = new EfSecuritySignalEraser<SignalTestContext>(
            signals,
            signals.Crypto,
            signals.SignalCodec,
            signals.AlertCodec,
            Options.Create(signals.Options),
            signals.Clock,
            catalog
        );
        ISubjectErasureStore[] stores =
        [
            new EfDetectionErasure<SignalTestContext>(
                eraser,
                Options.Create(signals.Options)
            ),
        ];

        foreach (AuthenticationSubject subject in new[] { h.A, h.B })
        {
            int before = catalog.Refreshes;
            SubjectErasureReport report = await h.Eraser(
                    catalog: catalog,
                    stores: stores
                )
                .EraseAsync(new(subject, "staff-1"), default);

            Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
            Assert.NotNull(report.RerunAfter);
            Assert.Equal(2, catalog.Refreshes - before);
        }
    }

    [Fact]
    public async Task AnEraserThatCannotConfirmTheSubjectFailsItsStageOnly()
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(false);
        await h.SeedAsync();
        await using var signals = new SignalFixture();
        string key = AuthenticationRules.SubjectKey(h.A);
        await signals.WriteAsync(
            signals.Signal(source: "ip:198.51.100.7", subject: key)
        );
        var eraser = new EfSecuritySignalEraser<SignalTestContext>(
            signals,
            signals.Crypto,
            signals.SignalCodec,
            signals.AlertCodec,
            Options.Create(signals.Options),
            signals.Clock,
            new FakeDecoyCatalog { Unavailable = true }
        );

        SubjectErasureReport report = await h.Eraser(
                stores:
                [
                    new EfDetectionErasure<SignalTestContext>(
                        eraser,
                        Options.Create(signals.Options)
                    ),
                ]
            )
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.All(
            report.Stores.Where(store =>
                store.Participant == "tasselli.detection"
            ),
            store =>
            {
                Assert.Equal(SubjectErasureOutcome.Failed, store.Outcome);
                Assert.Equal(
                    DetectionErrors.DecoyCheckUnavailable,
                    store.ErrorCode
                );
            }
        );
        Assert.True(report.EventWritten);
        Assert.Equal(0, await h.AccountRowsAsync(h.KeyA));
        Assert.Single(await signals.SignalsAsync());
    }

    // G-3: the detection stage registers only over the alerts' context, so
    // it can never report Done for a context that holds no signals.
    [Fact]
    public void RegistrationNeedsTheAlertsContext()
    {
        var missing = new ServiceCollection();
        InvalidOperationException first =
            Assert.Throws<InvalidOperationException>(() =>
                missing.AddTasselliDetectionErasure<SignalTestContext>()
            );
        Assert.Contains("AddTasselliSecurityAlerts", first.Message);
        Assert.DoesNotContain(missing, descriptor =>
            descriptor.ServiceType == typeof(ISubjectErasureStore)
        );

        var other = new ServiceCollection();
        other.AddTasselliSecurityAlerts<SignalTestContext>(options =>
            options.Key = DetectionTestTime.Key(1)
        );
        Assert.Throws<InvalidOperationException>(() =>
            other.AddTasselliDetectionErasure<ErasureContext>()
        );
        Assert.DoesNotContain(other, descriptor =>
            descriptor.ServiceType == typeof(ISubjectErasureStore)
        );

        var valid = new ServiceCollection();
        valid.AddTasselliSecurityAlerts<SignalTestContext>(options =>
            options.Key = DetectionTestTime.Key(1)
        );
        valid.AddTasselliDetectionErasure<SignalTestContext>();
        Assert.Contains(valid, descriptor =>
            descriptor.ServiceType == typeof(ISubjectErasureStore)
            && descriptor.ImplementationType
                == typeof(EfDetectionErasure<SignalTestContext>)
        );
    }

    private static EfDetectionErasure<SignalTestContext> Store(
        SignalFixture signals
    ) => new(signals.Eraser, Options.Create(signals.Options));
}
