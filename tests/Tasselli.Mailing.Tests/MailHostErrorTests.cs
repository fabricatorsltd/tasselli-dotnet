using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.Google;
using Tasselli.Mailing.MailKit;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

public sealed class MailHostErrorTests
{
    // Every moment at which a transport asks the host before a mail leaves.
    [Theory]
    [InlineData(MailProvider.MicrosoftGraph, "resolve")]
    [InlineData(MailProvider.MicrosoftGraph, "token")]
    [InlineData(MailProvider.MicrosoftGraph, "check 1")]
    [InlineData(MailProvider.Gmail, "resolve")]
    [InlineData(MailProvider.Gmail, "check 1")]
    [InlineData(MailProvider.Gmail, "token")]
    [InlineData(MailProvider.Gmail, "check 2")]
    [InlineData(MailProvider.Smtp, "resolve")]
    [InlineData(MailProvider.Smtp, "check 1")]
    [InlineData(MailProvider.Smtp, "settings")]
    [InlineData(MailProvider.Smtp, "token")]
    [InlineData(MailProvider.Smtp, "check 2")]
    public async Task AnErrorOfTheHostBeforeASendMeansThatNothingWasSent(
        MailProvider provider,
        string moment
    )
    {
        await using GraphServer graph = await GraphServer.StartAsync();
        await using GoogleServer google = await GoogleServer.StartAsync();
        await using var smtp = new MailTests.SmtpFixture(false);
        MailAuthority host = Host(provider, smtp.Port);
        await using ServiceProvider services = Services(host, graph, google);
        IConnectedMailTransport transport =
            services.GetRequiredService<IConnectedMailTransport>();
        (Func<Exception> Error, MailFailure Failure, bool Timeout)[] cases =
        [
            (
                () => new InvalidOperationException("canary"),
                MailFailure.Unavailable,
                false
            ),
            (() => new TimeoutException(), MailFailure.Unavailable, true),
            (
                () => new OperationCanceledException(),
                MailFailure.Unavailable,
                true
            ),
            (
                () => new MailSubmissionException(MailFailure.UnknownOutcome),
                MailFailure.Unavailable,
                false
            ),
            (
                () => new MailSubmissionException(MailFailure.AccessDenied),
                MailFailure.AccessDenied,
                false
            ),
        ];

        foreach (
            (Func<Exception> error, MailFailure expected, bool slow) in cases
        )
        {
            int first = host.Rechecks;
            bool failed = false;
            void Fail(string at)
            {
                if (at == moment)
                {
                    failed = true;
                    throw error();
                }
            }
            host.OnToken = () => Fail("token");
            host.OnHost = at =>
                Fail(
                    at.StartsWith("check ", StringComparison.Ordinal)
                        ? "check " + (host.Rechecks - first)
                        : at
                );

            MailSubmissionException met =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    transport.SubmitAsync("fixture", null, Message())
                );

            Assert.True(failed);
            Assert.Equal(expected, met.Failure);
            Assert.Equal(
                slow ? MailTransportCause.Timeout : null,
                met.Diagnostics?.Cause
            );
            Assert.Equal(
                expected == MailFailure.AccessDenied
                    ? null
                    : error().GetType().Name,
                met.HostErrorType
            );
            Assert.DoesNotContain("canary", met.ToString());
        }
        Assert.Empty(graph.Requests);
        Assert.Empty(google.Uploads);
        Assert.False(smtp.Body.Task.IsCompleted);

        host.OnToken = null;
        host.OnHost = null;
        await transport.SubmitAsync("fixture", null, Message());
    }

    [Theory]
    [InlineData(MailProvider.MicrosoftGraph)]
    [InlineData(MailProvider.Gmail)]
    [InlineData(MailProvider.Smtp)]
    public async Task ANullTokenMeansThatNothingWasSent(MailProvider provider)
    {
        await using GraphServer graph = await GraphServer.StartAsync();
        await using GoogleServer google = await GoogleServer.StartAsync();
        await using var smtp = new MailTests.SmtpFixture(false);
        MailAuthority host = Host(provider, smtp.Port);
        host.NullToken = true;
        await using ServiceProvider services = Services(host, graph, google);

        MailSubmissionException met =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                services
                    .GetRequiredService<IConnectedMailTransport>()
                    .SubmitAsync("fixture", null, Message())
            );

        Assert.Equal(MailFailure.Unavailable, met.Failure);
        Assert.Equal(MailTransportCause.Configuration, met.Diagnostics?.Cause);
        Assert.Empty(graph.Requests);
        Assert.Empty(google.Uploads);
        Assert.Empty(smtp.Commands);
    }

    // The host answers, but only after the caller stopped waiting.
    [Theory]
    [InlineData(MailProvider.MicrosoftGraph, "token")]
    [InlineData(MailProvider.MicrosoftGraph, "check 1")]
    [InlineData(MailProvider.Gmail, "token")]
    [InlineData(MailProvider.Gmail, "check 2")]
    [InlineData(MailProvider.Smtp, "check 2")]
    public async Task AnAnswerAfterTheCallerStoppedMeansThatNothingWasSent(
        MailProvider provider,
        string moment
    )
    {
        await using GraphServer graph = await GraphServer.StartAsync();
        await using GoogleServer google = await GoogleServer.StartAsync();
        await using var smtp = new MailTests.SmtpFixture(false);
        MailAuthority host = Host(provider, smtp.Port);
        await using ServiceProvider services = Services(host, graph, google);
        using var caller = new CancellationTokenSource();
        void Stop(string at)
        {
            if (at == moment)
            {
                caller.Cancel();
            }
        }
        host.OnToken = () => Stop("token");
        host.OnHost = Stop;

        MailSubmissionException met =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                services
                    .GetRequiredService<IConnectedMailTransport>()
                    .SubmitAsync("fixture", null, Message(), caller.Token)
            );

        Assert.True(caller.IsCancellationRequested);
        Assert.Equal(MailFailure.Unavailable, met.Failure);
        Assert.Equal(MailTransportCause.Timeout, met.Diagnostics?.Cause);
        Assert.Empty(graph.Requests);
        Assert.Empty(google.Uploads);
        Assert.False(smtp.Body.Task.IsCompleted);
    }

    private static MailAuthority Host(MailProvider provider, int port) =>
        new()
        {
            Connection = new(
                "fixture",
                1,
                provider,
                MailboxOwnership.User,
                MailAuthentication.DelegatedOAuth,
                "sender@example.test",
                MailCapability.Send,
                ["sender@example.test"]
            ),
            Smtp = new(
                new SmtpOptions
                {
                    Host = "127.0.0.1",
                    Port = port,
                    Security = SmtpSecurity.UnencryptedLoopback,
                    AllowCredentialsOverUnencryptedConnection = true,
                    // Wide, so a loaded machine never times out a send.
                    TimeoutMilliseconds = 60_000,
                },
                "sender@example.test"
            ),
        };

    private static ServiceProvider Services(
        MailAuthority host,
        GraphServer graph,
        GoogleServer google
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton<IMailConnectionAuthority>(host);
        services.AddSingleton<IMailAccessTokenSource>(host);
        services.AddSingleton<ISmtpConnectionSettingsSource>(host);
        services.AddTasselliConnectedSmtp();
        services.AddTasselliGraphMail(options =>
        {
            options.ServiceRoot = graph.Root;
            options.AllowUnencryptedLoopback = true;
            options.TimeoutMilliseconds = 60_000;
        });
        services.AddTasselliConnectedGmail(options =>
        {
            options.ServiceRoot = google.Root;
            options.AllowUnencryptedLoopback = true;
            options.TimeoutMilliseconds = 60_000;
        });
        return services.BuildServiceProvider();
    }

    private static OutgoingMail Message() =>
        new(
            "host@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Subject",
            "Plain body"
        );
}
