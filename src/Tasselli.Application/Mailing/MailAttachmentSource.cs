namespace Tasselli.Application.Mailing;

/// <summary>
/// What the host source needs to find one stored revision. DatabaseIndex is
/// the database of the item being sent, never a value from a payload; the
/// OutboxItemId and AppId are null outside the outbox.
/// </summary>
public sealed record MailAttachmentRequest(
    MailAttachmentReference Reference,
    short? DatabaseIndex,
    Guid? OutboxItemId,
    string? AppId
)
{
    public override string ToString() => "[mail attachment request]";
}

/// <summary>Returns the bytes of a stored record revision when a mail is sent.</summary>
public interface IMailAttachmentSource
{
    /// <summary>
    /// The bytes of the referenced revision in the named database, or null
    /// when that database holds no such revision. Never look the reference up
    /// in another database. The caller disposes the stream.
    /// </summary>
    Task<Stream?> OpenAsync(
        MailAttachmentRequest request,
        CancellationToken cancellationToken
    );
}

public enum MailAttachmentFailure
{
    NotAllowed,
    Missing,
    Mismatch,
    TooLarge,
    Unavailable,
}

/// <summary>
/// An attachment that cannot be sent as declared. Unavailable keeps the
/// source's error as InnerException; no other member carries file data.
/// </summary>
public sealed class MailAttachmentException(
    MailAttachmentFailure failure,
    Exception? innerException = null
) : Exception("Mail attachment failed: " + failure, innerException)
{
    public MailAttachmentFailure Failure { get; } = failure;

    /// <summary>
    /// True when Missing means no IMailAttachmentSource is registered, which
    /// waiting cannot fix.
    /// </summary>
    public bool NoSource { get; init; }
}

/// <summary>
/// The node's attachment memory budget stayed full for the whole wait the
/// caller allowed. Nothing was read; the caller may try again later.
/// </summary>
public sealed class MailAttachmentBusyException()
    : Exception("The mail attachment budget is full.");
