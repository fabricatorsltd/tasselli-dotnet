using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

internal static class MailHostCall
{
    /// <summary>
    /// Runs code of the host before a mail is sent. Whatever goes wrong
    /// there, a cancellation included, nothing was sent: an error that does
    /// not say so already becomes Unavailable, which the outbox tries again.
    /// So does an answer that comes after the caller stopped waiting.
    /// </summary>
    public static async Task<T> RunAsync<T>(
        Func<Task<T>> call,
        CancellationToken cancellationToken
    )
    {
        try
        {
            T answer = await call();
            cancellationToken.ThrowIfCancellationRequested();
            return answer;
        }
        catch (Exception error)
            when (error
                    is not MailSubmissionException
                        or MailSubmissionException
                        {
                            Failure: MailFailure.UnknownOutcome
                        }
            )
        {
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = error
                    is OperationCanceledException
                        or TimeoutException
                    ? new(MailTransportCause.Timeout)
                    : null,
                HostErrorType = error.GetType().Name,
            };
        }
    }

    public static Task RunAsync(
        Func<Task> call,
        CancellationToken cancellationToken
    ) =>
        RunAsync(
            async () =>
            {
                await call();
                return true;
            },
            cancellationToken
        );
}
