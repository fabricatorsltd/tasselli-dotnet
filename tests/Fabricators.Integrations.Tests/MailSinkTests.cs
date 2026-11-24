using System.Collections.Immutable;
using Fabricators.Application.Mailing;
using Fabricators.Application.Security.Detection;
using Fabricators.Detection;
using Fabricators.Detection.Sinks;
using Fabricators.Infrastructure.Mailing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Integrations.Tests;

public sealed class MailSinkTests
{
    [Fact]
    public async Task AnAlertGoesThroughTheTransportInEnglish()
    {
        using Harness harness = Build();
        Assert.Equal("ops.mail", harness.Sink.Name);
        await harness.Sink.DeliverAsync(Alert(3), default);

        OutgoingMail mail = Assert.Single(harness.Transport.Sent);
        Assert.Equal("alerts@example.test", mail.From);
        Assert.Equal(
            ["security@example.test", "oncall@example.test"],
            [.. mail.To]
        );
        Assert.Equal(
            "Security alert [High]: decoy.login.attempt",
            mail.Subject
        );
        Assert.EndsWith(
            "@example.test",
            mail.MessageId,
            StringComparison.Ordinal
        );
        Assert.Null(mail.HtmlBody);
        Assert.Contains(
            "Rule: decoy.login.attempt",
            mail.TextBody,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Occurrences: 3",
            mail.TextBody,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "First seen: 2026-11-24 10:00 UTC",
            mail.TextBody,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Last seen: 2026-11-24 10:05 UTC",
            mail.TextBody,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Placement: admin-panel",
            mail.TextBody,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Detail: wrong password",
            mail.TextBody,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("{{", mail.TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain("Drill", mail.TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheItalianTemplateIsPackaged()
    {
        using Harness harness = Build(options => options.Culture = "it");
        await harness.Sink.DeliverAsync(Alert(), default);
        await harness.Sink.DeliverAsync(
            Alert() with
            {
                Update = true,
                Count = 8,
            },
            default
        );

        OutgoingMail[] sent = [.. harness.Transport.Sent];
        Assert.Equal(
            "Allarme di sicurezza [High]: decoy.login.attempt",
            sent[0].Subject
        );
        Assert.Contains(
            "Gravità: High",
            sent[0].TextBody,
            StringComparison.Ordinal
        );
        Assert.Equal(
            "Aggiornamento allarme di sicurezza [High]: decoy.login.attempt",
            sent[1].Subject
        );
        Assert.Contains(
            "Occorrenze: 8",
            sent[1].TextBody,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AnUpdateIsAnnouncedAsOne()
    {
        using Harness harness = Build();
        await harness.Sink.DeliverAsync(
            Alert() with
            {
                Update = true,
                Count = 8,
            },
            default
        );
        OutgoingMail mail = Assert.Single(harness.Transport.Sent);
        Assert.Equal(
            "Security alert update [High]: decoy.login.attempt",
            mail.Subject
        );
        Assert.Contains(
            "Last seen before:",
            mail.TextBody,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task TheSourceAddressIsOffByDefault()
    {
        using Harness hidden = Build();
        await hidden.Sink.DeliverAsync(Alert(), default);
        OutgoingMail without = Assert.Single(hidden.Transport.Sent);
        Assert.DoesNotContain(
            "203.0.113.7",
            without.TextBody,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "Source:",
            without.TextBody,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "203.0.113.7",
            without.Subject,
            StringComparison.Ordinal
        );

        using Harness shown = Build(options =>
            options.IncludeSourceAddress = true
        );
        await shown.Sink.DeliverAsync(Alert(), default);
        Assert.Contains(
            "Source: 203.0.113.7",
            Assert.Single(shown.Transport.Sent).TextBody,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ADrillAlertIsPrefixedAndNeverCountsAgainstTheLimit()
    {
        var run = Guid.Parse("0a1b2c3d-0000-4000-8000-000000000001");
        using Harness harness = Build(options => options.MaxMailsPerHour = 1);
        for (int i = 0; i < 5; i++)
        {
            await harness.Sink.DeliverAsync(
                Alert() with
                {
                    Drill = true,
                    DrillRunId = run,
                },
                default
            );
        }
        Assert.Equal(5, harness.Transport.Sent.Count);
        Assert.All(harness.Transport.Sent, mail =>
        {
            Assert.StartsWith(
                "[DRILL] Security alert",
                mail.Subject,
                StringComparison.Ordinal
            );
            Assert.Contains(
                "Drill run: " + run.ToString("D"),
                mail.TextBody,
                StringComparison.Ordinal
            );
        });
        // The production quota is untouched.
        await harness.Sink.DeliverAsync(Alert(), default);
        Assert.Equal(6, harness.Transport.Sent.Count);
        Assert.DoesNotContain(
            "[DRILL]",
            harness.Transport.Sent.Last().Subject,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task PastTheHourlyLimitAlertsAreHeldForOneDigest()
    {
        using Harness harness = Build(options => options.MaxMailsPerHour = 2);
        for (int i = 1; i <= 5; i++)
        {
            await harness.Sink.DeliverAsync(
                Alert(i) with
                {
                    Detail = "attempt " + i,
                },
                default
            );
        }
        Assert.Equal(2, harness.Transport.Sent.Count);

        harness.Clock.Advance(TimeSpan.FromMinutes(59));
        await harness.Sink.DeliverAsync(Alert(6), default);
        Assert.Equal(2, harness.Transport.Sent.Count);

        await harness.Flush();
        OutgoingMail digest = harness.Transport.Sent.Last();
        Assert.Equal(3, harness.Transport.Sent.Count);
        Assert.Equal("Security alerts digest: 4 alerts", digest.Subject);
        Assert.Contains("Alerts: 4", digest.TextBody, StringComparison.Ordinal);
        Assert.Equal(
            4,
            digest
                .TextBody.Split('\n')
                .Count(line =>
                    line.StartsWith(
                        "[High] decoy.login.attempt",
                        StringComparison.Ordinal
                    )
                )
        );
        Assert.DoesNotContain(
            "203.0.113.7",
            digest.TextBody,
            StringComparison.Ordinal
        );

        // Nothing is left to send, and the next hour has its own quota.
        await harness.Flush();
        Assert.Equal(3, harness.Transport.Sent.Count);
        harness.Clock.Advance(TimeSpan.FromMinutes(2));
        await harness.Sink.DeliverAsync(Alert(), default);
        Assert.Equal(4, harness.Transport.Sent.Count);
    }

    [Fact]
    public async Task TheNextHoursFirstAlertFlushesTheDigestOfTheHourBefore()
    {
        using Harness harness = Build(options => options.MaxMailsPerHour = 1);
        await harness.Sink.DeliverAsync(Alert(), default);
        await harness.Sink.DeliverAsync(Alert(2), default);
        await harness.Sink.DeliverAsync(Alert(3), default);
        Assert.Single(harness.Transport.Sent);

        harness.Clock.Advance(TimeSpan.FromHours(1));
        await harness.Sink.DeliverAsync(Alert(4), default);

        OutgoingMail[] sent = [.. harness.Transport.Sent];
        Assert.Equal(3, sent.Length);
        Assert.Equal("Security alerts digest: 2 alerts", sent[1].Subject);
        Assert.StartsWith(
            "Security alert [High]",
            sent[2].Subject,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AFailedDigestKeepsItsAlertsForTheRetry()
    {
        using Harness harness = Build(options => options.MaxMailsPerHour = 1);
        await harness.Sink.DeliverAsync(Alert(), default);
        await harness.Sink.DeliverAsync(Alert(2), default);
        await harness.Sink.DeliverAsync(Alert(3), default);
        harness.Clock.Advance(TimeSpan.FromHours(1));

        harness.Transport.Behavior = (_, _) =>
            throw new MailSubmissionException(MailFailure.Unavailable);
        await Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
            harness.Flush()
        );
        harness.Transport.Behavior = null;
        await harness.Flush();

        Assert.Equal(
            "Security alerts digest: 2 alerts",
            harness.Transport.Sent.Last().Subject
        );
    }

    [Fact]
    public async Task AFailedDigestDoesNotFailTheAlertThatTriggeredIt()
    {
        using Harness harness = Build(options => options.MaxMailsPerHour = 1);
        await harness.Sink.DeliverAsync(Alert(), default);
        await harness.Sink.DeliverAsync(Alert(2), default);
        harness.Clock.Advance(TimeSpan.FromHours(1));

        int calls = 0;
        harness.Transport.Behavior = (mail, _) =>
            ++calls == 1
                ? throw new MailSubmissionException(MailFailure.Unavailable)
                : Task.FromResult(
                    new MailSubmission(mail.MessageId, DateTimeOffset.UnixEpoch)
                );
        await harness.Sink.DeliverAsync(Alert(3), default);
        Assert.Equal(3, harness.Transport.Sent.Count);
        Assert.StartsWith(
            "Security alert [High]",
            harness.Transport.Sent.Last().Subject,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task OverflowBeyondTheDigestCapIsCounted()
    {
        using Harness harness = Build(options => options.MaxMailsPerHour = 1);
        for (int i = 0; i < 1 + 130; i++)
        {
            await harness.Sink.DeliverAsync(Alert(i + 1), default);
        }
        await harness.Flush();
        OutgoingMail digest = harness.Transport.Sent.Last();
        Assert.Equal("Security alerts digest: 130 alerts", digest.Subject);
        Assert.Equal(
            100,
            digest
                .TextBody.Split('\n')
                .Count(line =>
                    line.StartsWith("[High]", StringComparison.Ordinal)
                )
        );
        Assert.Contains("+30", digest.TextBody, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(MailFailure.Unavailable, true)]
    [InlineData(MailFailure.Throttled, true)]
    [InlineData(MailFailure.UnknownOutcome, true)]
    [InlineData(MailFailure.Rejected, false)]
    [InlineData(MailFailure.AccessDenied, false)]
    [InlineData(MailFailure.InvalidConfiguration, false)]
    [InlineData(MailFailure.MessageTooLarge, false)]
    public async Task TransportFailuresAreClassified(
        MailFailure failure,
        bool retried
    )
    {
        using Harness harness = Build(options => options.MaxMailsPerHour = 1);
        harness.Transport.Behavior = (_, _) =>
            throw new MailSubmissionException(
                failure,
                TimeSpan.FromSeconds(42),
                451
            );
        if (retried)
        {
            AlertDeliveryRetryException error =
                await Assert.ThrowsAsync<AlertDeliveryRetryException>(() =>
                    harness.Sink.DeliverAsync(Alert(), default)
                );
            Assert.Equal(TimeSpan.FromSeconds(42), error.RetryAfter);
            Assert.Equal(451, error.StatusCode);
        }
        else
        {
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                harness.Sink.DeliverAsync(Alert(), default)
            );
        }

        // A mail that was not sent does not use up the quota.
        harness.Transport.Behavior = null;
        await harness.Sink.DeliverAsync(Alert(), default);
        Assert.Equal(2, harness.Transport.Sent.Count);
    }

    [Fact]
    public async Task AValueCannotAddAHeaderOrALine()
    {
        using Harness harness = Build();
        await harness.Sink.DeliverAsync(
            Alert() with
            {
                Rule = "decoy.x\r\nBcc: attacker@example.test",
                Detail = "a\r\nBcc: attacker@example.test\n{{detail}}",
                PlacementKey = "p\u0000q",
            },
            default
        );
        OutgoingMail mail = Assert.Single(harness.Transport.Sent);
        Assert.DoesNotContain('\r', mail.Subject);
        Assert.DoesNotContain('\n', mail.Subject);
        Assert.DoesNotContain(mail.TextBody.Split('\n'), line =>
            line.StartsWith("Bcc:", StringComparison.Ordinal)
        );
        Assert.DoesNotContain('\u0000', mail.TextBody);
        Assert.Empty(mail.Bcc);
        Assert.Empty(mail.Cc);
    }

    [Fact]
    public async Task ItWorksWithAnyTransportRegistration()
    {
        // Provider neutral: only IMailTransport is used. A transient
        // transport, as AddFabricatorsMail registers, works under scope
        // validation.
        var transport = new RecordingTransport();
        using Harness harness = Build(register: services =>
            services.AddTransient<IMailTransport>(_ => transport)
        );
        await harness.Sink.DeliverAsync(Alert(), default);
        Assert.Single(transport.Sent);
    }

    [Fact]
    public async Task WithoutATransportTheDeliveryFailsClearly()
    {
        using Harness harness = Build(register: _ => { });
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                harness.Sink.DeliverAsync(Alert(), default)
            );
        Assert.Contains(
            "IMailTransport",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task NothingIsWrittenToTheMailOutbox()
    {
        await using var fixture = new MailOutboxFixture();
        await fixture.InitializeAsync();
        var transport = new RecordingTransport();
        await using ServiceProvider services = fixture.Services(
            transport,
            extra: collection =>
                new SecurityAlertsBuilder(collection).AddMailSink(
                    "ops.mail",
                    options =>
                    {
                        options.Recipients = ["security@example.test"];
                        options.Sender = "alerts@example.test";
                        options.MaxMailsPerHour = 1;
                    }
                )
        );
        ISecurityAlertSink sink = services
            .GetServices<ISecurityAlertSink>()
            .Single();
        await sink.DeliverAsync(Alert(), default);
        await sink.DeliverAsync(Alert(2), default);
        await sink.DeliverAsync(
            Alert() with
            {
                Drill = true,
                DrillRunId = Guid.NewGuid(),
            },
            default
        );

        Assert.Equal(2, transport.Sent.Count);
        await using MailOutboxContext context = fixture.CreateDbContext();
        Assert.Equal(0, await context.Set<MailOutboxRecord>().CountAsync());
        Assert.Equal(
            0,
            await context.Set<MailOutboxMarkerRecord>().CountAsync()
        );
        Assert.Equal(
            0,
            await context.Set<MailDeliveryLogRecord>().CountAsync()
        );
    }

    [Fact]
    public void OptionsAreValidatedAtRegistration()
    {
        void Reject(Action<MailSinkOptions> configure) =>
            Assert.ThrowsAny<ArgumentException>(() =>
                new SecurityAlertsBuilder(new ServiceCollection()).AddMailSink(
                    "bad",
                    options =>
                    {
                        options.Recipients = ["security@example.test"];
                        options.Sender = "alerts@example.test";
                        configure(options);
                    }
                )
            );

        Reject(o => o.Recipients = []);
        Reject(o => o.Recipients = ["not-an-address"]);
        Reject(o => o.Recipients = ["Ops <ops@example.test>"]);
        Reject(o =>
            o.Recipients = [
                "ok@example.test",
                "x@example.test\r\nBcc: y@example.test",
            ]
        );
        Reject(o => o.Sender = "");
        Reject(o => o.Sender = "Alerts <alerts@example.test>");
        Reject(o => o.Culture = "de");
        Reject(o => o.MaxMailsPerHour = 0);
        Reject(o => o.MaxMailsPerHour = 1001);
        Assert.Equal("[mail sink options]", new MailSinkOptions().ToString());
    }

    [Fact]
    public void SettingsDoNotPrintAddresses()
    {
        var settings = MailSinkSettings.From(
            new MailSinkOptions
            {
                Recipients = ["security@example.test"],
                Sender = "alerts@example.test",
            }
        );
        string text = settings.ToString();
        Assert.DoesNotContain("example.test", text, StringComparison.Ordinal);
    }

    private static SecurityAlert Alert(int n = 1) =>
        new(
            Guid.Parse("6f1c1f0e-5b1c-4a52-9a3f-0d3c2a9b7e11"),
            "decoy.login.attempt",
            SecuritySeverity.High,
            DetectionTestTime.Start,
            DetectionTestTime.Start.AddMinutes(5),
            n
        )
        {
            PlacementKey = "admin-panel",
            SourceAddress = "203.0.113.7",
            Detail = "wrong password",
        };

    private static Harness Build(
        Action<MailSinkOptions>? configure = null,
        Action<IServiceCollection>? register = null
    )
    {
        var harness = new Harness();
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(harness.Clock);
        if (register is null)
        {
            services.AddSingleton<IMailTransport>(harness.Transport);
        }
        else
        {
            register(services);
        }
        new SecurityAlertsBuilder(services).AddMailSink("ops.mail", options =>
        {
            options.Recipients =
            [
                "security@example.test",
                "oncall@example.test",
            ];
            options.Sender = "alerts@example.test";
            configure?.Invoke(options);
        });
        harness.Start(services.BuildServiceProvider(validateScopes: true));
        return harness;
    }

    private sealed class Harness : IDisposable
    {
        private ServiceProvider? _provider;

        public RecordingTransport Transport { get; } = new();

        public TestClock Clock { get; } = DetectionTestTime.Clock();

        public ISecurityAlertSink Sink =>
            (_provider ?? throw new InvalidOperationException())
                .GetServices<ISecurityAlertSink>()
                .Single();

        public void Start(ServiceProvider provider) => _provider = provider;

        public Task Flush() =>
            ((MailAlertSink)Sink).FlushDigestAsync(CancellationToken.None);

        public void Dispose() => _provider?.Dispose();
    }
}
