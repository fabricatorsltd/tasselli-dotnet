using System.Net;
using System.Net.Sockets;
using MailKit.Net.Smtp;
using MailKit.Security;
using Tasselli.Application.Mailing;
using Tasselli.Kernel.Net;

namespace Tasselli.Mailing.MailKit;

// Connects connected mail under ConnectedSmtpOptions.AllowAddress, and the
// IMAP reader under its own rule. The server is resolved once and the socket
// goes to an address the rule allowed, while MailKit keeps the name for TLS to
// check. Every failure but the refusal is the one a connection by name reports.
internal sealed class MailAddressRule(
    Func<IPAddress, bool> allow,
    Func<string, CancellationToken, Task<IPAddress[]>> resolve
)
{
    public static MailAddressRule? From(ConnectedSmtpOptions? options) =>
        options?.AllowAddress is { } allow ? new(allow, options.Resolve) : null;

    public async Task ConnectAsync(
        SmtpClient client,
        string host,
        int port,
        SecureSocketOptions security,
        CancellationToken cancellationToken
    )
    {
        Socket socket = await OpenAsync(
            host,
            port,
            client.Timeout,
            cancellationToken
        );
        try
        {
            // The socket and not its stream, whose asynchronous reads have no
            // timeout; MailKit's own stream takes it from the socket. Set here,
            // since MailKit sets it only after the handshake of implicit TLS.
            socket.SendTimeout = client.Timeout;
            socket.ReceiveTimeout = client.Timeout;
            await client.ConnectAsync(
                socket,
                host,
                port,
                security,
                cancellationToken
            );
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    // One timeout for the resolution, the rule and the connection, as MailKit
    // has one for the resolution and the connection.
    public async Task<Socket> OpenAsync(
        string host,
        int port,
        int timeout,
        CancellationToken cancellationToken
    )
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        deadline.CancelAfter(timeout);
        CancellationToken token = deadline.Token;
        // Task.Run, so that the timeout also holds for a rule that blocks.
        Task<Stream> opening = Task.Run(
            () => OpenAllowedAsync(host, port, token),
            CancellationToken.None
        );
        try
        {
            return ((NetworkStream)await opening.WaitAsync(token)).Socket;
        }
        catch (OperationCanceledException)
        {
            // The resolver or the rule may still end after the timeout.
            _ = opening.ContinueWith(
                static late =>
                {
                    if (late.IsCompletedSuccessfully)
                    {
                        late.Result.Dispose();
                    }
                    else
                    {
                        _ = late.Exception;
                    }
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default
            );
            // A timeout for SmtpOperation, unless the caller cancelled.
            throw;
        }
    }

    private async Task<Stream> OpenAllowedAsync(
        string host,
        int port,
        CancellationToken cancellationToken
    )
    {
        SocketException? last = null;
        return await GuardedConnector.ConnectAsync(
            new GuardedConnectSettings
            {
                Admit = Allows,
                Resolve = resolve,
                Connect = async (socket, endpoint, token) =>
                {
                    try
                    {
                        await socket.ConnectAsync(endpoint, token);
                    }
                    catch (SocketException error)
                    {
                        last = error;
                        throw;
                    }
                },
                Refuse = reason =>
                    reason == GuardedRefusal.NonPublicAddress
                        ? new MailSubmissionException(
                            MailFailure.InvalidConfiguration
                        )
                        {
                            Diagnostics = new(MailTransportCause.Configuration),
                        }
                        : last
                            ?? new SocketException(
                                (int)SocketError.HostNotFound
                            ),
            },
            new DnsEndPoint(host, port),
            cancellationToken
        );
    }

    // An IPv4-mapped address is asked as IPv4, and a rule that throws refuses.
    private bool Allows(IPAddress address)
    {
        try
        {
            return allow(
                address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address
            );
        }
        catch (Exception)
        {
            return false;
        }
    }
}
