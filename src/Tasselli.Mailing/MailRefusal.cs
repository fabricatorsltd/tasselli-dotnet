using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

/// <summary>
/// Runs a check or a step on a mail before anything is sent. An
/// ArgumentException there is about the mail itself, which will never pass, so
/// it becomes Rejected: the outbox then knows that nothing was sent.
/// </summary>
internal static class MailRefusal
{
    public static T Run<T>(OutgoingMail message, Func<T> step)
    {
        ArgumentNullException.ThrowIfNull(message);
        try
        {
            return step();
        }
        catch (ArgumentException)
        {
            throw Rejected();
        }
    }

    public static void Run(OutgoingMail message, Action step) =>
        Run(message, () =>
        {
            step();
            return true;
        });

    public static async Task<T> RunAsync<T>(
        OutgoingMail message,
        Func<Task<T>> step
    )
    {
        ArgumentNullException.ThrowIfNull(message);
        try
        {
            return await step();
        }
        catch (ArgumentException)
        {
            throw Rejected();
        }
    }

    private static MailSubmissionException Rejected() =>
        new(MailFailure.Rejected);
}
