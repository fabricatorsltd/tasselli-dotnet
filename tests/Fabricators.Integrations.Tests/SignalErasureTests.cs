using System.Data.Common;
using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Detection;
using Fabricators.Detection.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Fabricators.Integrations.Tests;

public sealed class SignalErasureTests
{
    private static readonly AuthenticationSubject Subject = new(
        "fabricators",
        "user-1"
    );

    private static readonly string Key = AuthenticationRules.SubjectKey(
        Subject
    );

    [Theory]
    [InlineData(60)]
    [InlineData(5)]
    public async Task ErasingASubjectRemovesSourceDetailAndActorAndKeepsRuleAndTime(
        int bucketMinutes
    )
    {
        await using var fixture = new SignalFixture(o =>
            o.BucketSize = TimeSpan.FromMinutes(bucketMinutes)
        );
        DateTimeOffset start = fixture.Clock.GetUtcNow();
        DateTimeOffset old = start - TimeSpan.FromDays(170);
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
        DateTimeOffset later = fixture.Clock.GetUtcNow();
        await fixture.WriteAsync(
            fixture.Signal(
                "decoy.login.verified",
                SecuritySeverity.Critical,
                source: "ip:198.51.100.7",
                subject: Key,
                detail: "again"
            )
        );

        // Two signals and the two pending deliveries of their alerts.
        int changed = await fixture.Eraser.EraseSubjectAsync(Subject, default);

        Assert.Equal(4, changed);
        List<SecuritySignal> signals = await fixture.SignalsAsync();
        SecuritySignal first = signals.Single(s =>
            s.Rule == "decoy.login.attempt"
        );
        Assert.Null(first.SourcePartition);
        Assert.Null(first.Detail);
        Assert.Null(first.ActorKey);
        Assert.Equal(Key, first.SubjectKey);
        Assert.Equal(old, first.OccurredAt);
        Assert.Equal(SecuritySeverity.High, first.Severity);
        SecuritySignal second = signals.Single(s =>
            s.Rule == "decoy.login.verified"
        );
        Assert.Null(second.SourcePartition);
        Assert.Null(second.Detail);
        Assert.Equal(later, second.OccurredAt);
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
            0,
            await fixture.Eraser.EraseSubjectAsync(Subject, default)
        );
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
            4,
            await fixture.Eraser.EraseSubjectAsync(Subject, default)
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
            2,
            await fixture.Eraser.EraseSubjectAsync(Subject, default)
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
            3,
            await fixture.Eraser.EraseSubjectAsync(Subject, default)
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
        // The delivery is cleared first, the signal second; stop between.
        interrupt.Arm(2);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.Eraser.EraseSubjectAsync(Subject, default)
        );
        Assert.Null((await fixture.AlertsAsync()).Single().SourceAddress);
        Assert.Equal(
            "ip:198.51.100.7",
            (await fixture.SignalsAsync()).Single().SourcePartition
        );

        Assert.Equal(
            1,
            await fixture.Eraser.EraseSubjectAsync(Subject, default)
        );

        Assert.Null((await fixture.SignalsAsync()).Single().SourcePartition);
        Assert.Null((await fixture.AlertsAsync()).Single().Detail);
        Assert.Equal(
            0,
            await fixture.Eraser.EraseSubjectAsync(Subject, default)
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
            0,
            await fixture.Eraser.EraseSubjectAsync(Subject, default)
        );
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            fixture.Eraser.EraseSubjectAsync(null!, default)
        );
    }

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
