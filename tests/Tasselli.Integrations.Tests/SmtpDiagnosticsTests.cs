using System.Net;
using System.Net.Sockets;
using Fabricators.Application.Mailing;
using Fabricators.Mailing.MailKit;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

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
}
