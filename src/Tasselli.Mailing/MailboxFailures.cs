using System.Net.Sockets;
using System.Security.Authentication;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

internal static class MailboxFailures
{
    /// <summary>
    /// The error as a read failure, without the original, whose text can hold
    /// words of the server; null for one that is not about the mailbox.
    /// </summary>
    public static MailboxReadException? From(Exception error) =>
        error switch
        {
            MailboxReadException known => known,
            MailSubmissionException shared => new(
                // A read has no outcome that could be unknown.
                shared.Failure == MailFailure.UnknownOutcome
                    ? MailFailure.Unavailable
                    : shared.Failure,
                shared.RetryAfter
            )
            {
                StatusCode = shared.StatusCode,
                Diagnostics = shared.Diagnostics,
                ProviderErrorCode = shared.ProviderErrorCode,
            },
            OperationCanceledException
            or TimeoutException
            or IOException
            or SocketException
            or HttpRequestException
            or AuthenticationException => new(MailFailure.Unavailable)
            {
                Diagnostics = Diagnose(error),
            },
            _ => null,
        };

    private static MailFailureDiagnostics Diagnose(Exception error)
    {
        Exception? current = error;
        for (int depth = 0; current is not null && depth < 8; depth++)
        {
            switch (current)
            {
                case OperationCanceledException or TimeoutException:
                    return new(MailTransportCause.Timeout);
                case AuthenticationException:
                    return new(MailTransportCause.Tls);
                case SocketException socket:
                    return new(
                        MailTransportCause.Socket,
                        (int)socket.SocketErrorCode
                    );
                default:
                    current = current.InnerException;
                    break;
            }
        }
        return new(MailTransportCause.Io);
    }
}
