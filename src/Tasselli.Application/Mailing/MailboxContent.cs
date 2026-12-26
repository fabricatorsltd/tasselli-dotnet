using System.Collections.Immutable;

namespace Tasselli.Application.Mailing;

/// <summary>
/// Everything of one message but its files. Incomplete says that a part could
/// not be read or was too large; store such a message like any other.
/// </summary>
public sealed record MailboxContent(
    ImmutableArray<MailboxAddressLine> To,
    ImmutableArray<MailboxAddressLine> Cc,
    ImmutableArray<MailboxAddressLine> ReplyTo,
    MailboxBody? Text,
    MailboxBody? Html,
    ImmutableArray<MailboxAttachment> Attachments,
    bool AttachmentsTruncated,
    MailboxReplyHeaders Headers,
    bool Incomplete
)
{
    public override string ToString() => "[mailbox content]";
}

/// <summary>
/// A name and an address as the message states them; neither proves who wrote
/// it. Address is empty when the message has none or a longer one than SMTP
/// allows.
/// </summary>
public sealed record MailboxAddressLine(string? Name, string Address)
{
    public override string ToString() => "[mailbox address]";
}

/// <summary>
/// A decoded body, cut at MaximumLength characters. HTML is not safe: sanitize
/// it, show it in a frame without scripts and load no remote images.
/// </summary>
public sealed record MailboxBody(string Content, bool Truncated)
{
    public const int MaximumLength = 1_000_000;

    public override string ToString() => "[mailbox body]";
}

/// <summary>What an attachment is.</summary>
public enum MailboxAttachmentKind
{
    /// <summary>A file; the download gives its decoded bytes.</summary>
    File,

    /// <summary>A message inside the message; the download gives its MIME form.</summary>
    Message,

    /// <summary>A calendar event or contact of Outlook; the download gives the form of Graph.</summary>
    Item,

    /// <summary>A file in the sender's cloud storage. It has no download and its address is not returned.</summary>
    Link,
}

/// <summary>
/// One attachment as the sender describes it. The name has no path, control
/// or direction characters, and is null when nothing is left of it. Never
/// decide from the name or the type that a file is safe. Size is what the
/// server states and may be wrong.
/// </summary>
public sealed record MailboxAttachment(
    string Id,
    MailboxAttachmentKind Kind,
    string? Name,
    string? MediaType,
    long? Size,
    string? ContentId,
    bool IsInline
)
{
    /// <summary>The most attachments of one message; more set AttachmentsTruncated.</summary>
    public const int MaximumCount = 200;
    public const int MaximumNameLength = 255;

    public override string ToString() => "[mailbox attachment]";
}

/// <summary>
/// The headers a reply needs. InReplyTo and References hold ids without angle
/// brackets, the last MaximumReferences ones. ReturnPath is null when the
/// header is missing, and empty or a pair of angle brackets when it is empty.
/// IsAutomatic is true for an automatic message or a delivery report and null
/// when the headers cannot tell: answer by yourself only when it is false.
/// </summary>
public sealed record MailboxReplyHeaders(
    ImmutableArray<string> InReplyTo,
    ImmutableArray<string> References,
    string? AutoSubmitted,
    string? ListId,
    string? ReturnPath,
    bool? IsAutomatic
)
{
    public const int MaximumReferences = 100;

    public override string ToString() => "[mailbox reply headers]";
}

/// <summary>
/// An open download. It holds a connection to the server until it is disposed,
/// for 10 minutes at most.
/// </summary>
public sealed class MailboxDownload(
    Stream content,
    IAsyncDisposable? owner = null
) : IAsyncDisposable
{
    /// <summary>The highest maximumBytes a caller may ask for.</summary>
    public const long MaximumBytes = 150_000_000;

    /// <summary>
    /// The bytes, readable once. A read fails with MailboxReadException:
    /// MessageTooLarge past the maximumBytes of the call, whatever size the
    /// server declared, and Unavailable when the server stops sending.
    /// </summary>
    public Stream Content { get; } = content;

    public async ValueTask DisposeAsync()
    {
        try
        {
            await Content.DisposeAsync();
        }
        finally
        {
            if (owner is not null)
            {
                await owner.DisposeAsync();
            }
        }
    }
}
