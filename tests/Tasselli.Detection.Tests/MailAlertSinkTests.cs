using System.Collections.Concurrent;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection;
using Tasselli.Detection.Sinks;

namespace Tasselli.Integrations.Tests;

// The mail sink's settings check, its digest memory and its timer, on a
// clock whose timers fire only when the test says so.
public sealed class MailAlertSinkTests
{
    [Fact]
    public void ASenderDomainOutsideLettersDigitsDotsAndHyphensIsRefused()
    {
        ArgumentException refused = Assert.Throws<ArgumentException>(() =>
            MailSinkSettings.From(
                new MailSinkOptions
                {
                    Recipients = ["security@example.test"],
                    Sender = "alerts@mail_relay.example.test",
                }
            )
        );

        Assert.Equal("options", refused.ParamName);
        Assert.StartsWith(
            "The mail sink sender domain must be at most 180 ASCII letters, digits, dots and hyphens.",
            refused.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void ASenderDomainOfOneHundredEightyCharactersIsTheLongestAccepted()
    {
        var settings = MailSinkSettings.From(
            new MailSinkOptions
            {
                Recipients = ["security@example.test"],
                Sender = "a@" + Domain(180),
            }
        );
        Assert.Equal(Domain(180), settings.MessageIdDomain);

        ArgumentException refused = Assert.Throws<ArgumentException>(() =>
            MailSinkSettings.From(
                new MailSinkOptions
                {
                    Recipients = ["security@example.test"],
                    Sender = "a@" + Domain(181),
                }
            )
        );
        Assert.StartsWith(
            "The mail sink sender domain must be at most 180 ASCII letters, digits, dots and hyphens.",
            refused.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void AMailboxOfThreeHundredTwentyCharactersIsTheLongestAccepted()
    {
        string longest = "o@" + Domain(318);
        Assert.Equal(320, longest.Length);
        var settings = MailSinkSettings.From(
            new MailSinkOptions
            {
                Recipients = [longest],
                Sender = "alerts@example.test",
            }
        );
        Assert.Equal([longest], [.. settings.Recipients]);

        ArgumentException refused = Assert.Throws<ArgumentException>(() =>
            MailSinkSettings.From(
                new MailSinkOptions
                {
                    Recipients = ["o@" + Domain(319)],
                    Sender = "alerts@example.test",
                }
            )
        );
        Assert.StartsWith(
            "Every mail sink recipient must be a bare mailbox",
            refused.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void AThousandMailsPerHourIsTheHighestLimitAccepted()
    {
        var settings = MailSinkSettings.From(
            new MailSinkOptions
            {
                Recipients = ["security@example.test"],
                Sender = "alerts@example.test",
                MaxMailsPerHour = 1000,
            }
        );
        Assert.Equal(1000, settings.MaxMailsPerHour);
    }

    // A digest that leaves nothing held arms no timer of its own.
    [Fact]
    public async Task ADigestThatEmptiesTheHoldArmsTheTimerNoMore()
    {
        using var harness = new Harness();
        await harness.Sink.DeliverAsync(Alert(1), default);
        await Hold(harness, Alert(2));

        await harness.Sink.FlushDigestAsync(default);

        Assert.Equal(2, harness.Transport.Sent.Count);
        Assert.Equal(
            TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1),
            Assert.Single(harness.Clock.Dues)
        );
    }

    // A digest line carries no empty part, and no overflow line is added
    // while every held alert is listed.
    [Fact]
    public async Task ADigestOfOneHundredAlertsListsThemAllWithoutAnOverflowLine()
    {
        using var harness = new Harness();
        await harness.Sink.DeliverAsync(Alert(1), default);
        for (int i = 2; i <= 101; i++)
        {
            await Hold(harness, Alert(i));
        }

        await harness.Sink.FlushDigestAsync(default);

        string[] lines = harness.Transport.Sent.Last().TextBody.Split('\n');
        Assert.Equal(
            "[High] decoy.login.attempt x2 2026-11-24 10:00 UTC admin-panel",
            lines.First(line => line.StartsWith('['))
        );
        Assert.Equal(100, lines.Count(line => line.StartsWith('[')));
        Assert.DoesNotContain(lines, line => line.StartsWith('+'));
    }

    [Fact]
    public async Task ADigestOfOneHundredAndOneAlertsCountsTheOneLeftOut()
    {
        using var harness = new Harness();
        await harness.Sink.DeliverAsync(Alert(1), default);
        for (int i = 2; i <= 102; i++)
        {
            await Hold(harness, Alert(i));
        }

        await harness.Sink.FlushDigestAsync(default);

        string[] lines = harness.Transport.Sent.Last().TextBody.Split('\n');
        Assert.Equal(100, lines.Count(line => line.StartsWith('[')));
        Assert.Equal("+1", Assert.Single(lines, line => line.StartsWith('+')));
    }

    // Ten thousand alerts are held at most; the next one is retried later
    // and left out of the digest.
    [Fact]
    public async Task TenThousandAlertsAreHeldAndTheNextIsNot()
    {
        using var harness = new Harness();
        await harness.Sink.DeliverAsync(Alert(1), default);
        for (int i = 2; i <= 10_002; i++)
        {
            await Hold(harness, Alert(i));
        }

        await harness.Sink.FlushDigestAsync(default);

        Assert.Equal(
            "Security alerts digest: 10000 alerts",
            harness.Transport.Sent.Last().Subject
        );
    }

    // The memory of a digested alert lasts its hour and the next one.
    [Fact]
    public async Task ADigestedAlertIsMailedAgainTwoHoursLater()
    {
        using var harness = new Harness();
        await harness.Sink.DeliverAsync(Alert(1), default);
        await Hold(harness, Alert(2));
        await harness.Sink.FlushDigestAsync(default);
        Assert.Equal(2, harness.Transport.Sent.Count);

        harness.Clock.Advance(TimeSpan.FromHours(1));
        await harness.Sink.DeliverAsync(Alert(2), default);
        Assert.Equal(2, harness.Transport.Sent.Count);

        harness.Clock.Advance(TimeSpan.FromHours(1));
        await harness.Sink.DeliverAsync(Alert(2), default);
        Assert.Equal(3, harness.Transport.Sent.Count);
        Assert.StartsWith(
            "Security alert [High]",
            harness.Transport.Sent.Last().Subject,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task TheTimerSendsTheDigest()
    {
        using var harness = new Harness();
        await harness.Sink.DeliverAsync(Alert(1), default);
        await Hold(harness, Alert(2));
        var digest = new TaskCompletionSource<OutgoingMail>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        harness.Transport.OnSubmit = mail =>
        {
            digest.TrySetResult(mail);
            return Task.CompletedTask;
        };

        Assert.Equal(
            TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1),
            Assert.Single(harness.Clock.Dues)
        );
        harness.Clock.Fire();

        OutgoingMail sent = await digest.Task.WaitAsync(
            TimeSpan.FromSeconds(10)
        );
        Assert.Equal("Security alerts digest: 1 alerts", sent.Subject);
    }

    // An alert held while the digest is being sent waits for the next one:
    // the timer is armed again for the end of the hour.
    [Fact]
    public async Task AnAlertHeldDuringTheDigestArmsTheTimerAgain()
    {
        using var harness = new Harness();
        await harness.Sink.DeliverAsync(Alert(1), default);
        await Hold(harness, Alert(2));
        harness.Clock.Advance(TimeSpan.FromMinutes(20));
        harness.Transport.OnSubmit = async _ =>
        {
            harness.Transport.OnSubmit = null;
            await Hold(harness, Alert(3));
        };

        await harness.Sink.FlushDigestAsync(default);

        Assert.Equal(
            [
                TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1),
                TimeSpan.FromMinutes(40) + TimeSpan.FromSeconds(1),
            ],
            [.. harness.Clock.Dues]
        );
        harness.Clock.Fire();
        await WaitAsync(() => harness.Transport.Sent.Count == 3);
        Assert.Equal(
            "Security alerts digest: 1 alerts",
            harness.Transport.Sent.Last().Subject
        );
    }

    // The hour ends between the digest's two clock reads: the timer still
    // waits a second, never less.
    [Fact]
    public async Task ADigestThatEndsPastTheHourArmsTheTimerForAtLeastASecond()
    {
        using var harness = new Harness();
        await harness.Sink.DeliverAsync(Alert(1), default);
        await Hold(harness, Alert(2));
        harness.Transport.OnSubmit = async _ =>
        {
            harness.Transport.OnSubmit = null;
            await Hold(harness, Alert(3));
            harness.Clock.Advance(
                TimeSpan.FromHours(1) - TimeSpan.FromMilliseconds(500)
            );
            harness.Clock.Step = TimeSpan.FromSeconds(1);
        };

        await harness.Sink.FlushDigestAsync(default);

        Assert.Equal(TimeSpan.FromSeconds(1), harness.Clock.Dues.Last());
    }

    // Critical alerts have an hourly count of their own: lower ones do not
    // hold them back, and they do not spend the count of the lower ones.
    [Fact]
    public async Task ACriticalAlertGoesOutWhenLowerOnesFilledTheHour()
    {
        using var harness = new Harness();
        await harness.Sink.DeliverAsync(Alert(1), default);
        await Hold(harness, Alert(2));

        await harness.Sink.DeliverAsync(Critical(3), default);

        Assert.Equal(2, harness.Transport.Sent.Count);
        Assert.StartsWith(
            "Security alert [Critical]",
            harness.Transport.Sent.Last().Subject,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task CriticalAlertsAreBoundedByACountOfTheirOwn()
    {
        using var harness = new Harness();
        await harness.Sink.DeliverAsync(Critical(1), default);
        await Hold(harness, Critical(2));
        await harness.Sink.DeliverAsync(Alert(3), default);
        await Hold(harness, Alert(4));
        Assert.Equal(2, harness.Transport.Sent.Count);

        await harness.Sink.FlushDigestAsync(default);

        OutgoingMail digest = harness.Transport.Sent.Last();
        Assert.Equal("Security alerts digest: 2 alerts", digest.Subject);
        Assert.Equal(
            ["[Critical]", "[High]"],
            digest
                .TextBody.Split('\n')
                .Where(line => line.StartsWith('['))
                .Select(line => line[..(line.IndexOf(']') + 1)])
        );

        harness.Clock.Advance(TimeSpan.FromHours(1));
        await harness.Sink.DeliverAsync(Critical(5), default);
        await harness.Sink.DeliverAsync(Alert(6), default);
        Assert.Equal(5, harness.Transport.Sent.Count);
    }

    // A mail that fails gives its place back to the count it came from.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AFailedMailReturnsItsPlaceToItsOwnCount(bool critical)
    {
        using var harness = new Harness();
        Func<int, SecurityAlert> failing = critical ? Critical : Alert;
        Func<int, SecurityAlert> other = critical ? Alert : Critical;
        await harness.Sink.DeliverAsync(other(1), default);
        harness.Transport.OnSubmit = _ =>
            throw new InvalidOperationException("transport down");
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            harness.Sink.DeliverAsync(failing(2), default)
        );
        harness.Transport.OnSubmit = null;

        await Hold(harness, other(3));
        await harness.Sink.DeliverAsync(failing(2), default);
        await Hold(harness, failing(4));
    }

    // At least once: a mail that may not have arrived is sent again.
    [Theory]
    [InlineData(MailFailure.Unavailable)]
    [InlineData(MailFailure.Throttled)]
    [InlineData(MailFailure.UnknownOutcome)]
    public async Task AMailThatMayNotHaveArrivedIsSentAgain(MailFailure failure)
    {
        using var harness = new Harness();
        harness.Transport.OnSubmit = _ =>
            throw new MailSubmissionException(failure);
        await Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
            harness.Sink.DeliverAsync(Alert(1), default)
        );
    }

    // A mail that may have arrived waits longer before each copy.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CopiesOfAnAlertThatMayHaveArrivedAreSpaced(bool drill)
    {
        using var harness = new Harness();
        SecurityAlert alert = Alert(1) with { Drill = drill };
        harness.Transport.OnSubmit = _ =>
            throw new MailSubmissionException(MailFailure.UnknownOutcome);
        foreach (int minutes in new[] { 1, 2, 4, 8, 16, 32, 60, 60 })
        {
            var wait = TimeSpan.FromMinutes(minutes);
            Assert.Equal(wait, (await Hold(harness, alert)).RetryAfter);
            harness.Clock.Advance(wait);
        }
        harness.Transport.OnSubmit = null;
        await harness.Sink.DeliverAsync(alert, default);

        // Another alert, and the same one after a success, start again.
        harness.Clock.Advance(TimeSpan.FromHours(1));
        harness.Transport.OnSubmit = _ =>
            throw new MailSubmissionException(MailFailure.UnknownOutcome);
        Assert.Equal(
            TimeSpan.FromMinutes(1),
            (await Hold(harness, alert)).RetryAfter
        );
        Assert.Equal(
            TimeSpan.FromMinutes(1),
            (await Hold(harness, Alert(2))).RetryAfter
        );
    }

    [Fact]
    public async Task CopiesOfADigestThatMayHaveArrivedAreSpaced()
    {
        using var harness = new Harness();
        await harness.Sink.DeliverAsync(Alert(1), default);
        await Hold(harness, Alert(2));
        harness.Clock.Advance(TimeSpan.FromHours(1));
        harness.Transport.OnSubmit = mail =>
            mail.Subject.Contains("digest", StringComparison.Ordinal)
                ? throw new MailSubmissionException(MailFailure.UnknownOutcome)
                : Task.CompletedTask;
        foreach (int minutes in new[] { 5, 10, 20, 40, 60, 60 })
        {
            await Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
                harness.Sink.FlushDigestAsync(default)
            );
            Assert.Equal(
                TimeSpan.FromMinutes(minutes) + TimeSpan.FromSeconds(1),
                harness.Clock.Dues.Last()
            );
            harness.Clock.Advance(TimeSpan.FromMinutes(minutes));
        }

        // Another alert does not send the digest before its time.
        harness.Clock.Advance(-TimeSpan.FromSeconds(1));
        int sent = harness.Transport.Sent.Count;
        await harness.Sink.DeliverAsync(Critical(3), default);
        Assert.Equal(sent + 1, harness.Transport.Sent.Count);

        // After a success the next digest starts again from 5 minutes.
        harness.Clock.Advance(TimeSpan.FromHours(1));
        harness.Transport.OnSubmit = null;
        await harness.Sink.DeliverAsync(Alert(4), default);
        Assert.Equal(sent + 3, harness.Transport.Sent.Count);
        await Hold(harness, Alert(5));
        harness.Transport.OnSubmit = _ =>
            throw new MailSubmissionException(MailFailure.UnknownOutcome);
        await Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
            harness.Sink.FlushDigestAsync(default)
        );
        Assert.Equal(
            TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1),
            harness.Clock.Dues.Last()
        );
    }

    // A flush that waited for one whose digest may have arrived sends nothing.
    [Fact]
    public async Task AFlushBehindADigestThatMayHaveArrivedSendsNoCopy()
    {
        using var harness = new Harness();
        await harness.Sink.DeliverAsync(Alert(1), default);
        await Hold(harness, Alert(2));
        var fail = new TaskCompletionSource();
        harness.Transport.OnSubmit = _ => fail.Task;
        Task first = harness.Sink.FlushDigestAsync(default);
        Task second = harness.Sink.FlushDigestAsync(default);
        fail.SetException(
            new MailSubmissionException(MailFailure.UnknownOutcome)
        );

        await Assert.ThrowsAsync<AlertDeliveryRetryException>(() => first);
        await second;

        Assert.Equal(2, harness.Transport.Sent.Count);
        Assert.Equal(
            TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1),
            harness.Clock.Dues.Last()
        );
    }

    private static Task<AlertDeliveryRetryException> Hold(
        Harness harness,
        SecurityAlert alert
    ) =>
        Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
            harness.Sink.DeliverAsync(alert, default)
        );

    // Letters with a dot after every 49, so no label is longer than a DNS
    // label may be.
    private static string Domain(int length) =>
        string.Concat(
            Enumerable
                .Range(0, length)
                .Select(index => index % 50 == 49 ? '.' : 'd')
        );

    private static async Task WaitAsync(Func<bool> condition)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(10);
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "Timed out.");
            await Task.Delay(10);
        }
    }

    private static SecurityAlert Alert(int n) =>
        new(
            new Guid(n, 1, 2, [1, 2, 3, 4, 5, 6, 7, 8]),
            "decoy.login.attempt",
            SecuritySeverity.High,
            DetectionTestTime.Start,
            DetectionTestTime.Start.AddMinutes(5),
            n
        )
        {
            PlacementKey = "admin-panel",
            Detail = "wrong password",
        };

    private static SecurityAlert Critical(int n) =>
        Alert(n) with
        {
            Severity = SecuritySeverity.Critical,
        };

    // One mail per hour, so the second alert of an hour is held.
    private sealed class Harness : IDisposable
    {
        private readonly ServiceProvider _provider;

        public HeldClock Clock { get; } = new(DetectionTestTime.Start);

        public Transport Transport { get; } = new();

        public MailAlertSink Sink { get; }

        public Harness()
        {
            var services = new ServiceCollection();
            services.AddSingleton<IMailTransport>(Transport);
            _provider = services.BuildServiceProvider();
            Sink = new MailAlertSink(
                "ops.mail",
                MailSinkSettings.From(
                    new MailSinkOptions
                    {
                        Recipients = ["security@example.test"],
                        Sender = "alerts@example.test",
                        MaxMailsPerHour = 1,
                    }
                ),
                _provider.GetRequiredService<IServiceScopeFactory>(),
                Clock
            );
        }

        public void Dispose()
        {
            Sink.Dispose();
            _provider.Dispose();
        }
    }

    private sealed class Transport : IMailTransport
    {
        public ConcurrentQueue<OutgoingMail> Sent { get; } = new();

        public Func<OutgoingMail, Task>? OnSubmit { get; set; }

        public async Task<MailSubmission> SubmitAsync(
            OutgoingMail message,
            CancellationToken cancellationToken = default
        )
        {
            Sent.Enqueue(message);
            if (OnSubmit is { } submit)
            {
                await submit(message);
            }
            return new(message.MessageId, DateTimeOffset.UnixEpoch);
        }
    }

    // Each read returns the time, then moves it on by Step. Timers record
    // every due time and fire on Fire only.
    private sealed class HeldClock(DateTimeOffset start) : TimeProvider
    {
        private long _ticks = start.UtcTicks;
        private Action? _fire;

        public TimeSpan Step { get; set; }

        public ConcurrentQueue<TimeSpan> Dues { get; } = new();

        public override DateTimeOffset GetUtcNow() =>
            new(
                Interlocked.Add(ref _ticks, Step.Ticks) - Step.Ticks,
                TimeSpan.Zero
            );

        public void Advance(TimeSpan by) =>
            Interlocked.Add(ref _ticks, by.Ticks);

        public void Fire() => _fire!();

        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        )
        {
            Dues.Enqueue(dueTime);
            _fire = () => callback(state);
            return new HeldTimer(Dues);
        }

        private sealed class HeldTimer(ConcurrentQueue<TimeSpan> dues) : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                dues.Enqueue(dueTime);
                return true;
            }

            public void Dispose() { }

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}
