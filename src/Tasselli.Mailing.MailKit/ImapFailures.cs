using System.Diagnostics.CodeAnalysis;
using System.Net.Sockets;
using MailKit;
using MailKit.Net.Imap;
using MailKit.Security;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MailKit;

internal static class ImapFailures
{
    /// <summary>
    /// A server that did not keep to the protocol or to a limit.
    /// </summary>
    public static MailboxReadException Protocol() =>
        new(MailFailure.Unavailable)
        {
            Diagnostics = new(MailTransportCause.Protocol),
        };

    public static MailboxReadException Timeout() =>
        new(MailFailure.Unavailable)
        {
            Diagnostics = new(MailTransportCause.Timeout),
        };

    /// <summary>
    /// Any error of MailKit as a read failure. The original is dropped, also
    /// as an inner exception: its text holds words of the server.
    /// </summary>
    public static Exception From(Exception error) =>
        error switch
        {
            MailboxReadException or MailSubmissionException => error,
            AuthenticationException or SaslException =>
                new MailboxReadException(MailFailure.AuthenticationRequired)
                {
                    Diagnostics = new(MailTransportCause.Authentication),
                },
            FolderNotFoundException => new MailboxReadException(
                MailFailure.InvalidConfiguration
            )
            {
                Diagnostics = new(MailTransportCause.Configuration),
            },
            SslHandshakeException => new MailboxReadException(
                MailFailure.Unavailable
            )
            {
                Diagnostics = new(MailTransportCause.Tls),
            },
            // A timer of our own, such as the one of the connection.
            OperationCanceledException or TimeoutException => Timeout(),
            ImapProtocolException or ImapCommandException => Protocol(),
            IOException or SocketException => new MailboxReadException(
                MailFailure.Unavailable
            )
            {
                Diagnostics = Diagnose(error),
            },
            // MailKit fails in many ways on an answer it did not expect.
            _ => Protocol(),
        };

    private static MailFailureDiagnostics Diagnose(Exception error)
    {
        Exception? current = error;
        for (int depth = 0; current is not null && depth < 8; depth++)
        {
            if (current is SocketException socket)
            {
                return new(
                    MailTransportCause.Socket,
                    (int)socket.SocketErrorCode
                );
            }
            current = current.InnerException;
        }
        return new(MailTransportCause.Io);
    }
}

/// <summary>The folder has another UIDVALIDITY than the one this call began with or was asked for.</summary>
[SuppressMessage(
    "Design",
    "CA1064:Exceptions should be public",
    Justification = "The reader turns it into a result."
)]
internal sealed class ImapFolderReplacedException()
    : Exception("The IMAP folder was numbered again.");
