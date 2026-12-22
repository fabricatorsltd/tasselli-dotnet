using System.Collections.Concurrent;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Serilog.Core;
using Serilog.Events;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;
using Tasselli.Observability;
using Tasselli.Templating.Scriban;

namespace Tasselli.Integrations.Tests;

[Collection("Process-wide Serilog")]
public sealed class HostCompatibilityTests
{
    [Fact]
    public async Task ExplicitTemplateEscapingRunsOnceAndDoesNotChangeAutomaticMode()
    {
        using var renderer = new ScribanTemplateRenderer();
        const string source = "<b>{{ name | html.escape }}</b>";
        const string value = "a&b <img src=x onerror=alert(1)> ' \" è";
        JsonElement data = JsonSerializer.SerializeToElement(
            new { name = value }
        );
        string explicitResult = await renderer.RenderAsync(
            source,
            data,
            TemplateOutputKind.HtmlExplicitEscaping
        );
        Assert.Equal(
            "<b>" + HtmlEncoder.Default.Encode(value) + "</b>",
            explicitResult
        );
        Assert.DoesNotContain("<img", explicitResult);
        Assert.DoesNotContain("&amp;amp;", explicitResult);
        string automaticResult = await renderer.RenderAsync(
            "<b>{{ name }}</b>",
            data,
            TemplateOutputKind.Html
        );
        Assert.DoesNotContain("<img", automaticResult);
        Assert.Contains("a&amp;b", automaticResult);
        Assert.Equal(2, renderer.CacheStatistics.ParseCount);
        string doubleEncoded = await renderer.RenderAsync(
            source,
            data,
            TemplateOutputKind.Html
        );
        Assert.Contains("&amp;amp;", doubleEncoded);
        Assert.Equal(2, renderer.CacheStatistics.ParseCount);
        Assert.Equal(
            explicitResult,
            await renderer.RenderAsync(
                source,
                data,
                TemplateOutputKind.HtmlExplicitEscaping
            )
        );
        Assert.Equal(2, renderer.CacheStatistics.ParseCount);
    }

    [Fact]
    public async Task ClassicWorkerAndModernHostCanConfigureTheirOwnSinks()
    {
        var classicSink = new CaptureSink();
        IHostBuilder builder = new HostBuilder().AddTasselliObservability(
            (_, options) =>
            {
                options.ServiceName = "classic-worker";
                options.EnableConsoleSink = false;
            },
            (_, logger) => logger.WriteTo.Sink(classicSink)
        );
        using (IHost host = builder.Build())
        {
            await host.StartAsync();
            host.Services.GetRequiredService<ILogger<HostCompatibilityTests>>()
                .LogInformation("Classic worker fixture");
            host.Services.GetRequiredService<ILoggerFactory>()
                .CreateLogger("Microsoft.EntityFrameworkCore.Database.Command")
                .LogInformation("Sensitive SQL canary");
            await host.StopAsync();
        }
        Assert.Single(classicSink.Events, value =>
            value.MessageTemplate.Text == "Classic worker fixture"
        );
        Assert.DoesNotContain(classicSink.Events, value =>
            value.Properties.TryGetValue(
                "SourceContext",
                out LogEventPropertyValue? source
            )
            && source
                .ToString()
                .Contains("Database.Command", StringComparison.Ordinal)
        );

        var modernSink = new CaptureSink();
        HostApplicationBuilder modern = Host.CreateApplicationBuilder();
        modern.AddTasselliObservability(
            options =>
            {
                options.ServiceName = "modern-worker";
                options.EnableConsoleSink = false;
            },
            logger => logger.WriteTo.Sink(modernSink)
        );
        using (IHost host = modern.Build())
        {
            host.Services.GetRequiredService<ILogger<HostCompatibilityTests>>()
                .LogInformation("Modern worker fixture");
        }
        Assert.Single(modernSink.Events);
    }

    [Fact]
    public async Task ExplicitPlaintextRelayAcceptsHostnamesForProbeAndSubmission()
    {
        foreach (string hostname in new[] { "smtp", "example-dev-smtp-1" })
        {
            Assert.False(
                new SmtpOptions
                {
                    Host = hostname,
                    Security = SmtpSecurity.UnencryptedLoopback,
                }.IsValid()
            );
            Assert.True(
                new SmtpOptions
                {
                    Host = hostname,
                    Security = SmtpSecurity.UnencryptedTrustedRelay,
                }.IsValid()
            );
        }
        await using var probeServer = new MailTests.SmtpFixture(false);
        SmtpMailTransport probe = Relay(probeServer.Port);
        await probe.VerifyConnectionAsync();
        Assert.DoesNotContain(probeServer.Commands, command =>
            command.StartsWith("MAIL", StringComparison.Ordinal)
            || command.StartsWith("RCPT", StringComparison.Ordinal)
            || command == "DATA"
        );
        await using var submissionServer = new MailTests.SmtpFixture(false);
        MailSubmission sent = await Relay(submissionServer.Port)
            .SubmitAsync(Message());
        Assert.Equal(Message().MessageId, sent.MessageId);
        Assert.Contains("Body", await submissionServer.Body.Task);
    }

    [Fact]
    public async Task DirectSubmissionSanitizesAuthenticationAndAmbiguousFailures()
    {
        await using var rejected = new MailTests.SmtpFixture(
            false,
            requiredAuthentication: "different-proof"
        );
        var authenticated = new SmtpMailTransport(
            Options.Create(
                new SmtpOptions
                {
                    Host = "127.0.0.1",
                    Port = rejected.Port,
                    Security = SmtpSecurity.UnencryptedLoopback,
                    Username = "fixture",
                    Password = "password-canary",
                    AllowCredentialsOverUnencryptedConnection = true,
                }
            ),
            TimeProvider.System
        );
        MailSubmissionException authentication =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                authenticated.SubmitAsync(Message())
            );
        Assert.Equal(
            MailFailure.AuthenticationRequired,
            authentication.Failure
        );
        Assert.Null(authentication.InnerException);
        Assert.DoesNotContain("canary", authentication.ToString());

        await using var aborted = new MailTests.SmtpFixture(false, abort: true);
        MailSubmissionException ambiguous =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                Relay(aborted.Port).SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.UnknownOutcome, ambiguous.Failure);
        Assert.Null(ambiguous.InnerException);
    }

    [Fact]
    public async Task NamedPhasesAggregateConcurrentlyAndRemainRequestLocal()
    {
        var measurements = new RequestMeasurements();
        using (measurements.Activate())
        {
            await Task.WhenAll(
                Enumerable
                    .Range(0, 20)
                    .Select(_ =>
                        Task.Run(() =>
                            RequestMeasurements.Current!.RecordPhase(
                                "domain",
                                TimeSpan.FromMilliseconds(2)
                            )
                        )
                    )
            );
            using (measurements.MeasurePhase("calculation"))
            {
                await Task.Yield();
            }
            measurements.CompletePhase("auth");
            TimingPhase domain = measurements.Snapshot.Phases.Single(value =>
                value.Name == "domain"
            );
            Assert.Equal(20, domain.Count);
            Assert.Equal(40, domain.Milliseconds);
            Assert.Contains(measurements.Snapshot.Phases, value =>
                value.Name == "calculation"
            );
        }
        Assert.Null(RequestMeasurements.Current);
        Assert.Empty(new RequestMeasurements().Snapshot.Phases);
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            measurements.RecordPhase("valid", TimeSpan.FromTicks(-1))
        );
        for (int index = 3; index < 32; index++)
        {
            measurements.RecordPhase("phase" + index, TimeSpan.Zero);
        }
        Assert.Throws<InvalidOperationException>(() =>
            measurements.RecordPhase("over-limit", TimeSpan.Zero)
        );
    }

    [Theory]
    [InlineData("")]
    [InlineData("auth\r\nX-Leak")]
    [InlineData("unsafe;dur=1")]
    [InlineData("total")]
    [InlineData("endpoint")]
    [InlineData("backend")]
    [InlineData("db")]
    [InlineData("cache")]
    public void UnsafeOrReservedPhaseNamesAreRejected(string name) =>
        Assert.Throws<ArgumentException>(() =>
            new RequestMeasurements().MeasurePhase(name)
        );

    private static OutgoingMail Message() =>
        new(
            "compatibility@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Fixture",
            "Body"
        );

    private static SmtpMailTransport Relay(int port) =>
        new(
            Options.Create(
                new SmtpOptions
                {
                    Host = "localhost",
                    Port = port,
                    Security = SmtpSecurity.UnencryptedTrustedRelay,
                    TimeoutMilliseconds = 60_000,
                }
            ),
            TimeProvider.System
        );

    private sealed class CaptureSink : ILogEventSink
    {
        public ConcurrentQueue<LogEvent> Events { get; } = new();

        public void Emit(LogEvent logEvent) => Events.Enqueue(logEvent);
    }
}
