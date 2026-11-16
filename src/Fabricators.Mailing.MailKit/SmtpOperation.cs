using Fabricators.Application.Mailing;
using MailKit.Net.Smtp;

namespace Fabricators.Mailing.MailKit;

internal static class SmtpOperation
{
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
            );
        }
        catch (global::MailKit.Security.AuthenticationException)
        {
            throw new MailSubmissionException(
                MailFailure.AuthenticationRequired
            );
        }
        catch (NotSupportedException)
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration);
        }
        catch (ArgumentException)
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration);
        }
        catch (OperationCanceledException)
            when (!submitting && cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
            when (error
                    is IOException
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
            );
        }
    }
}
