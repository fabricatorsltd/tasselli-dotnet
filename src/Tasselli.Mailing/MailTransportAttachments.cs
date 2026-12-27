using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

/// <summary>The attachment step every Tasselli adapter runs before it composes a mail.</summary>
public static class MailTransportAttachments
{
    /// <summary>
    /// Resolves the references of a direct send. Attachments outside the
    /// shape rules or the bounds are ArgumentException. A source that fails
    /// or a budget that stays full for SourceTimeout is
    /// MailFailure.Unavailable; every other failure stays a
    /// MailAttachmentException. Dispose the result after the transport call.
    /// </summary>
    public static async Task<MailAttachmentResolution> ResolveAsync(
        OutgoingMail message,
        IMailAttachmentSource? source,
        MailAttachmentPolicy policy,
        short? databaseIndex,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(policy);
        if (!policy.TryValidate(message.Attachments, true, out _))
        {
            throw new ArgumentException("Invalid mail attachment.");
        }
        try
        {
            return await MailAttachments.ResolveAsync(
                message,
                source,
                policy,
                databaseIndex,
                cancellationToken
            );
        }
        catch (MailAttachmentException error)
            when (error.Failure == MailAttachmentFailure.Unavailable)
        {
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                HostErrorType = error.InnerException?.GetType().Name,
            };
        }
    }
}
