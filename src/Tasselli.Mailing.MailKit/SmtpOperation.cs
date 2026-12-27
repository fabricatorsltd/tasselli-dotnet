using MailKit.Net.Smtp;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MailKit;

internal static class SmtpOperation
{
    // A check that the caller cancels ends with that cancellation. A send
    // passes no token: cancelled before the content it sent nothing, and says
    // so, or the outbox could not try it again.
    public static async Task<T> RunAsync<T>(
        Func<Action, Task<T>> operation,
        CancellationToken cancellationToken
    )
    {
        bool submitting = false;
        try
        {
            return await operation(() => submitting = true);
        }
        catch (SmtpCommandException error)
        {
            int status = (int)error.StatusCode;
            throw new MailSubmissionException(
                status is 530 or 535 ? MailFailure.AuthenticationRequired
                    : status >= 500 ? MailFailure.Rejected
                    : MailFailure.Throttled,
                statusCode: status
            )
            {
                Diagnostics = new(MailTransportCause.Protocol),
            };
        }
        // The second one is the answer 530 to MAIL FROM or RCPT TO.
        catch (Exception error)
            when (error is global::MailKit.Security.AuthenticationException
                || error is global::MailKit.ServiceNotAuthenticatedException
                    && !submitting
            )
        {
            throw new MailSubmissionException(
                MailFailure.AuthenticationRequired
            )
            {
                Diagnostics = new(MailTransportCause.Authentication),
            };
        }
        catch (NotSupportedException)
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration)
            {
                Diagnostics = new(MailTransportCause.Configuration),
            };
        }
        catch (ArgumentException)
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration)
            {
                Diagnostics = new(MailTransportCause.Configuration),
            };
        }
        catch (OperationCanceledException)
            when (!submitting && cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
            when (error
                    is IOException
                        // MailKit throws it when SmtpClient.Timeout passes.
                        or TimeoutException
                        or System.Net.Sockets.SocketException
                        or SmtpProtocolException
                        or global::MailKit.ServiceNotConnectedException
                        or global::MailKit.ServiceNotAuthenticatedException
                        or global::MailKit.Security.SslHandshakeException
                        or OperationCanceledException
            )
        {
            throw new MailSubmissionException(
                submitting
                    ? MailFailure.UnknownOutcome
                    : MailFailure.Unavailable
            )
            {
                Diagnostics = Diagnose(error),
            };
        }
    }

    private static MailFailureDiagnostics Diagnose(Exception error)
    {
        // Over TLS the timeout arrives inside another exception.
        if (error is TimeoutException or { InnerException: TimeoutException })
        {
            return new(MailTransportCause.Timeout);
        }
        if (error is global::MailKit.Security.SslHandshakeException)
        {
            return new(MailTransportCause.Tls);
        }
        Exception? current = error;
        for (int depth = 0; current is not null && depth < 8; depth++)
        {
            if (current is System.Net.Sockets.SocketException socket)
            {
                return new(
                    MailTransportCause.Socket,
                    (int)socket.SocketErrorCode
                );
            }
            current = current.InnerException;
        }
        return new(
            error switch
            {
                OperationCanceledException => MailTransportCause.Timeout,
                SmtpProtocolException => MailTransportCause.Protocol,
                global::MailKit.ServiceNotAuthenticatedException =>
                    MailTransportCause.Authentication,
                IOException => MailTransportCause.Io,
                _ => MailTransportCause.Protocol,
            }
        );
    }
}
