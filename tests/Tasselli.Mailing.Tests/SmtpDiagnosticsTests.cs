using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

public sealed class SmtpDiagnosticsTests
{
    [Fact]
    public async Task SocketFailureSurvivesSubmissionAndVerificationWithoutRawDetails()
    {
        // Reserve a local endpoint, then close it to provoke a real refusal.
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        var transport = new SmtpMailTransport(
            Options.Create(
                new SmtpOptions
                {
                    Host = "127.0.0.1",
                    Port = port,
                    Security = SmtpSecurity.UnencryptedLoopback,
                }
            ),
            TimeProvider.System
        );
        MailSubmissionException send =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    new(
                        "failure@example.test",
                        "sender@example.test",
                        ["recipient@example.test"],
                        "Subject",
                        "private-body-canary"
                    )
                )
            );
        MailConnectionVerificationException probe =
            await Assert.ThrowsAsync<MailConnectionVerificationException>(() =>
                transport.VerifyConnectionAsync()
            );
        Assert.Equal(MailTransportCause.Socket, send.Diagnostics!.Cause);
        Assert.Equal(
            (int)SocketError.ConnectionRefused,
            send.Diagnostics.SocketErrorCode
        );
        Assert.Equal(send.Diagnostics, probe.Diagnostics);
        Assert.Null(send.InnerException);
        Assert.Null(probe.InnerException);
        Assert.DoesNotContain("private-body-canary", send.ToString());
        Assert.DoesNotContain("127.0.0.1", probe.ToString());
    }

    [Fact]
    public async Task AServerThatNeverAnswersIsATimeoutThatSentNothing()
    {
        // The system takes the connection for the listener, and nobody greets.
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var transport = new SmtpMailTransport(
            Options.Create(
                new SmtpOptions
                {
                    Host = "127.0.0.1",
                    Port = ((IPEndPoint)listener.LocalEndpoint).Port,
                    Security = SmtpSecurity.UnencryptedLoopback,
                    TimeoutMilliseconds = 1000,
                }
            ),
            TimeProvider.System
        );
        MailSubmissionException send =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    new(
                        "failure@example.test",
                        "sender@example.test",
                        ["recipient@example.test"],
                        "Subject",
                        "Body"
                    )
                )
            );
        MailConnectionVerificationException probe =
            await Assert.ThrowsAsync<MailConnectionVerificationException>(() =>
                transport.VerifyConnectionAsync()
            );
        Assert.Equal(MailFailure.Unavailable, send.Failure);
        Assert.Equal(MailFailure.Unavailable, probe.Failure);
        Assert.Equal(new(MailTransportCause.Timeout), send.Diagnostics);
        Assert.Equal(send.Diagnostics, probe.Diagnostics);
        // On a busy machine a connection may never have reached the queue.
        while (listener.Pending())
        {
            using Socket accepted = await listener.AcceptSocketAsync();
            Assert.Equal(0, await accepted.ReceiveAsync(new byte[1]));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AServerThatDoesNotAnswerQuitPassesTheCheckUnlessCancelled(
        bool cancelled
    )
    {
        using var stop = new CancellationTokenSource();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var transport = new SmtpMailTransport(
            Options.Create(
                new SmtpOptions
                {
                    Host = "127.0.0.1",
                    Port = ((IPEndPoint)listener.LocalEndpoint).Port,
                    Security = SmtpSecurity.UnencryptedLoopback,
                    TimeoutMilliseconds = cancelled ? 60_000 : 5000,
                }
            ),
            TimeProvider.System
        );
        Task check = transport.VerifyConnectionAsync(stop.Token);
        using TcpClient client = await listener.AcceptTcpClientAsync();
        using var reader = new StreamReader(client.GetStream());
        await using var writer = new StreamWriter(client.GetStream())
        {
            AutoFlush = true,
            NewLine = "\r\n",
        };
        await writer.WriteLineAsync("220 ready");
        Assert.StartsWith("EHLO", await reader.ReadLineAsync());
        await writer.WriteLineAsync("250 ready");
        Assert.Equal("QUIT", await reader.ReadLineAsync());
        if (cancelled)
        {
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                check.WaitAsync(TimeSpan.FromSeconds(60))
            );
            return;
        }
        await check.WaitAsync(TimeSpan.FromSeconds(60));
    }

    // The server leaves at a command, or answers it, or the caller cancels
    // there. Until it has asked for the content it has no mail to deliver.
    [Theory]
    [InlineData("", "MAIL", null, MailFailure.Unavailable)]
    [InlineData("", "RCPT", null, MailFailure.Unavailable)]
    [InlineData("", "DATA", null, MailFailure.Unavailable)]
    [InlineData("", "DATA", "354 go on", MailFailure.UnknownOutcome)]
    [InlineData("", "MAIL", "530 no", MailFailure.AuthenticationRequired)]
    [InlineData("PIPELINING", "MAIL", null, MailFailure.Unavailable)]
    [InlineData("PIPELINING", "RCPT", null, MailFailure.Unavailable)]
    [InlineData("", "EHLO", null, MailFailure.Unavailable, true)]
    [InlineData("", "RCPT", null, MailFailure.Unavailable, true)]
    [InlineData("", "DATA", "354 go on", MailFailure.UnknownOutcome, true)]
    public async Task OnlyAServerThatAskedForTheContentLeavesAnUnknownOutcome(
        string extension,
        string last,
        string? answer,
        MailFailure expected,
        bool cancelled = false
    )
    {
        using var stop = new CancellationTokenSource();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var transport = new SmtpMailTransport(
            Options.Create(
                new SmtpOptions
                {
                    Host = "127.0.0.1",
                    Port = ((IPEndPoint)listener.LocalEndpoint).Port,
                    Security = SmtpSecurity.UnencryptedLoopback,
                    TimeoutMilliseconds = 60_000,
                }
            ),
            TimeProvider.System
        );
        Task<MailSubmission> send = transport.SubmitAsync(
            new(
                "failure@example.test",
                "sender@example.test",
                ["recipient@example.test"],
                "Subject",
                "Body"
            ),
            stop.Token
        );
        using (TcpClient client = await listener.AcceptTcpClientAsync())
        {
            using var reader = new StreamReader(client.GetStream());
            await using var writer = new StreamWriter(client.GetStream())
            {
                AutoFlush = true,
                NewLine = "\r\n",
            };
            await writer.WriteLineAsync("220 ready");
            string command;
            while (
                !(command = (await reader.ReadLineAsync())!).StartsWith(
                    last,
                    StringComparison.Ordinal
                )
            )
            {
                await writer.WriteLineAsync(
                    command.StartsWith("EHLO", StringComparison.Ordinal)
                    && extension.Length > 0
                        ? "250-ready\r\n250 " + extension
                        : "250 ok"
                );
            }
            if (answer is not null)
            {
                await writer.WriteLineAsync(answer);
                await reader.ReadLineAsync();
            }
            if (cancelled)
            {
                await stop.CancelAsync();
                // The connection stays open until the client has given up.
                await Task.WhenAny(send, Task.Delay(TimeSpan.FromSeconds(60)));
            }
        }

        MailSubmissionException met =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                send.WaitAsync(TimeSpan.FromSeconds(60))
            );

        Assert.Equal(expected, met.Failure);
    }

    // Over TLS the timeout arrives inside an IOException.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ATimeoutAfterTheContentLeavesAnUnknownOutcome(
        bool encrypted
    )
    {
        Exception timeout = new TimeoutException();
        MailSubmissionException send =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                SmtpOperation.RunAsync<bool>(
                    submitting =>
                    {
                        submitting();
                        throw encrypted
                            ? new IOException("Read failed.", timeout)
                            : timeout;
                    },
                    CancellationToken.None
                )
            );
        Assert.Equal(MailFailure.UnknownOutcome, send.Failure);
        Assert.Equal(new(MailTransportCause.Timeout), send.Diagnostics);
    }
}
