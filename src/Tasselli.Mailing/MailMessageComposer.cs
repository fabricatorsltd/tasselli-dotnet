using System.Collections.Immutable;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using MimeKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

public static partial class MailMessageComposer
{
    public static MimeMessage Create(OutgoingMail message) =>
        Create(message, MailAttachmentPolicy.Default);

    /// <summary>
    /// Composes the mail. Attachments must be by value: a reference is
    /// refused with ArgumentException, so a custom transport that composes
    /// by itself cannot send a file nobody verified.
    /// </summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The message owns its parts; Create disposes it on failure."
    )]
    public static MimeMessage Create(
        OutgoingMail message,
        MailAttachmentPolicy policy
    )
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(policy);
        Check(message.MessageId, 200);
        Check(message.Subject, LocalizedMailTemplates.MaximumSubjectLength);
        if (
            message.To.IsDefault
            || message.Cc.IsDefault
            || message.Bcc.IsDefault
            || message.ReplyTo.IsDefault
            || message.References.IsDefault
            || message.To.Length + message.Cc.Length + message.Bcc.Length
                is < 1
                    or > 50
            || message.ReplyTo.Length > 10
            || message.References.Length > 50
            || message.TextBody is null
            || message.InlineImages.IsDefault
            || message.InlineImages.Length > MailInlineImage.MaximumCount
            || message.InlineImages.Length > 0 && message.HtmlBody is null
            || message.Attachments.IsDefault
        )
        {
            throw new ArgumentException("Mail exceeds its submission bounds.");
        }
        if (
            !policy.TryValidate(
                message.Attachments,
                false,
                out ImmutableArray<string> fileNames
            )
        )
        {
            throw new ArgumentException("Invalid mail attachment.");
        }
        var mime = new MimeMessage();
        try
        {
            mime.MessageId = message.MessageId;
            mime.Subject = message.Subject;
            mime.From.Add(Address(message.From));
            Add(mime.To, message.To);
            Add(mime.Cc, message.Cc);
            Add(mime.Bcc, message.Bcc);
            Add(mime.ReplyTo, message.ReplyTo);
            if (message.InReplyTo is not null)
            {
                Check(message.InReplyTo, 200);
                mime.InReplyTo = message.InReplyTo;
            }
            foreach (string reference in message.References)
            {
                Check(reference, 200);
                mime.References.Add(reference);
            }
            if (message.ListUnsubscribe is { } unsubscribe)
            {
                AddListUnsubscribe(mime, unsubscribe);
            }
            MimeEntity body = message.InlineImages.IsEmpty
                ? new BodyBuilder
                {
                    TextBody = Lines(message.TextBody),
                    HtmlBody = message.HtmlBody is { } html
                        ? Lines(html)
                        : null,
                }.ToMessageBody()
                : Related(message);
            mime.Body = message.Attachments.IsEmpty
                ? body
                : Mixed(body, message.Attachments, fileNames, policy);
            return mime;
        }
        catch
        {
            mime.Dispose();
            throw;
        }
    }

    public static void RequireConnection(
        MailConnection connection,
        MailProvider provider,
        OutgoingMail message
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(message);
        RequireConnectionSnapshot(connection, provider, MailCapability.Send);
        RequireSender(connection.AllowedSenders, message);
    }

    public static void RequireSender(
        ImmutableArray<string> allowedSenders,
        OutgoingMail message
    )
    {
        ArgumentNullException.ThrowIfNull(message);
        if (allowedSenders.IsDefaultOrEmpty || allowedSenders.Length > 50)
        {
            throw new MailSubmissionException(MailFailure.AccessDenied);
        }
        string sender = Address(message.From).Address;
        if (
            !allowedSenders.Any(allowed =>
                string.Equals(
                    Allowed(allowed),
                    sender,
                    StringComparison.OrdinalIgnoreCase
                )
            )
        )
        {
            throw new MailSubmissionException(MailFailure.AccessDenied);
        }
    }

    public static void RequireConnectionSnapshot(
        MailConnection connection,
        MailProvider provider,
        MailCapability capability
    )
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (
            connection.Provider != provider
            || !Enum.IsDefined(provider)
            || capability == MailCapability.None
            || (
                capability
                & ~(
                    MailCapability.Send
                    | MailCapability.Read
                    | MailCapability.VerifyConnection
                    | MailCapability.ListFolders
                )
            ) != 0
            || connection.Revision < 0
            || connection.MaximumMimeBytes <= 0
            || string.IsNullOrWhiteSpace(connection.Id)
            || connection.Id.Length > 200
            || connection.Id.Any(char.IsControl)
            || !Enum.IsDefined(connection.Ownership)
            || !Enum.IsDefined(connection.Authentication)
            || !connection.Capabilities.HasFlag(capability)
        )
        {
            throw new MailSubmissionException(MailFailure.AccessDenied);
        }
    }

    // Before the token counts as used: it is good, only not for this.
    public static void RequireConsent(
        MailAccessToken? token,
        MailCapability capability
    )
    {
        if (
            token?.Consented is { } consented
            && !MailboxCapabilities.Cover(consented, capability)
        )
        {
            throw new MailSubmissionException(
                MailFailure.AuthenticationRequired
            );
        }
    }

    public static void RequireToken(
        MailAccessToken? token,
        MailConnection connection,
        MailTokenAudience audience,
        DateTimeOffset now
    )
    {
        if (token is null)
        {
            // Like a source that throws: nothing was sent.
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = new(MailTransportCause.Configuration),
            };
        }
        if (token.DatabaseIndex != connection.DatabaseIndex)
        {
            // A token cache keyed by connection id alone would hand one
            // tenant's token to another: a host bug, not an expired token.
            throw new MailSubmissionException(MailFailure.InvalidConfiguration);
        }
        if (
            token.ConnectionId != connection.Id
            || token.ConnectionRevision != connection.Revision
            || token.Audience != audience
            || token.ExpiresAt <= now.AddSeconds(30)
            || string.IsNullOrWhiteSpace(token.Reveal())
            || token.Reveal().Length > 16384
            || token.Reveal().Any(char.IsWhiteSpace)
            || token.Reveal().Any(char.IsControl)
        )
        {
            throw new MailSubmissionException(
                MailFailure.AuthenticationRequired
            );
        }
    }

    // The root is multipart/mixed: today's tree first, then one part per file.
    private static Multipart Mixed(
        MimeEntity body,
        ImmutableArray<MailAttachment> attachments,
        ImmutableArray<string> fileNames,
        MailAttachmentPolicy policy
    )
    {
        var mixed = new Multipart("mixed") { body };
        try
        {
            for (int index = 0; index < attachments.Length; index++)
            {
                mixed.Add(
                    AttachmentPart(
                        attachments[index],
                        fileNames[index],
                        policy.AllowedMediaType(attachments[index].MediaType)!
                    )
                );
            }
            return mixed;
        }
        catch
        {
            mixed.Dispose();
            throw;
        }
    }

    // Base64 for every type, so line length and dot-stuffing never change the
    // bytes. The disposition is fixed and no other header is written.
    private static MimePart AttachmentPart(
        MailAttachment attachment,
        string fileName,
        string mediaType
    )
    {
        string[] type = mediaType.Split('/');
        var part = new MimePart(type[0], type[1])
        {
            Content = new MimeContent(
                new MemoryStream(
                    ImmutableCollectionsMarshal.AsArray(attachment.Content)!,
                    false
                )
            ),
            ContentDisposition = new ContentDisposition(
                ContentDisposition.Attachment
            ),
            ContentTransferEncoding = ContentEncoding.Base64,
            FileName = fileName,
        };
        if (type[0] == "text")
        {
            part.ContentType.Charset = "utf-8";
        }
        return part;
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The message owns its parts; Create disposes it on failure."
    )]
    private static MultipartAlternative Related(OutgoingMail message)
    {
        string html = message.HtmlBody!;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long total = 0;
        string[] subtypes = new string[message.InlineImages.Length];
        for (int index = 0; index < subtypes.Length; index++)
        {
            MailInlineImage image = message.InlineImages[index];
            if (
                image is null
                || !IsContentId(image.ContentId)
                || !seen.Add(image.ContentId)
                || !IsReferenced(html, image.ContentId)
                || image.Content.IsDefaultOrEmpty
                || image.Content.Length > MailInlineImage.MaximumContentBytes
                || (total += image.Content.Length)
                    > MailInlineImage.MaximumTotalContentBytes
                || MediaSubtype(image) is not { } subtype
                || image.FileName is { } name && !IsFileName(name)
            )
            {
                throw new ArgumentException("Invalid inline image.");
            }
            subtypes[index] = subtype;
        }
        var related = new MultipartRelated
        {
            Root = new TextPart("html") { Text = Lines(html) },
        };
        try
        {
            AddImages(related, message.InlineImages, subtypes);
        }
        catch (ArgumentException)
        {
            related.Dispose();
            throw new ArgumentException("Invalid inline image.");
        }
        return
        [
            new TextPart("plain") { Text = Lines(message.TextBody) },
            related,
        ];
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The related multipart owns each added part."
    )]
    private static void AddImages(
        MultipartRelated related,
        ImmutableArray<MailInlineImage> images,
        string[] subtypes
    )
    {
        for (int index = 0; index < subtypes.Length; index++)
        {
            MailInlineImage image = images[index];
            var disposition = new ContentDisposition(ContentDisposition.Inline);
            if (image.FileName is not null)
            {
                disposition.FileName = image.FileName;
            }
            related.Add(
                new MimePart("image", subtypes[index])
                {
                    Content = new MimeContent(
                        new MemoryStream(
                            ImmutableCollectionsMarshal.AsArray(image.Content)!,
                            false
                        )
                    ),
                    ContentId = image.ContentId,
                    ContentDisposition = disposition,
                    ContentTransferEncoding = ContentEncoding.Base64,
                }
            );
        }
    }

    // The bounds keep "List-Unsubscribe: <url>, <mailto:address>" under 998 octets on one line.
    private static void AddListUnsubscribe(
        MimeMessage mime,
        MailListUnsubscribe unsubscribe
    )
    {
        if (
            unsubscribe is not { Url.IsAbsoluteUri: true }
            || unsubscribe.Url.Scheme != Uri.UriSchemeHttps
            || unsubscribe.Url.UserInfo.Length > 0
            || unsubscribe.Url.AbsoluteUri.Length
                > MailListUnsubscribe.MaximumUrlLength
            || !unsubscribe.Url.AbsoluteUri.All(character =>
                character is > ' ' and < '\x7F' and not ('<' or '>' or ',')
            )
            || unsubscribe.MailTo is { } mailTo
                && (
                    mailTo.Length > MailListUnsubscribe.MaximumMailToLength
                    || !mailTo.All(character =>
                        char.IsAsciiLetterOrDigit(character)
                        || character is '.' or '-' or '_' or '+' or '@'
                    )
                    || mailTo.Count(character => character == '@') != 1
                    || !MailboxAddress.TryParse(
                        mailTo,
                        out MailboxAddress? address
                    )
                    || address.Address != mailTo
                )
        )
        {
            throw new ArgumentException("Invalid list unsubscribe.");
        }
        string url = "<" + unsubscribe.Url.AbsoluteUri + ">";
        var header = new Header("List-Unsubscribe", string.Empty);
        // MimeKit would fold the list at its spaces; keep it on one line.
        header.SetRawValue(
            System.Text.Encoding.ASCII.GetBytes(
                unsubscribe.MailTo is null
                    ? $" {url}\r\n"
                    : $" {url}, <mailto:{unsubscribe.MailTo}>\r\n"
            )
        );
        mime.Headers.Add(header);
        if (unsubscribe.OneClick)
        {
            mime.Headers.Add(
                "List-Unsubscribe-Post",
                "List-Unsubscribe=One-Click"
            );
        }
    }

    private static string? MediaSubtype(MailInlineImage image)
    {
        ReadOnlySpan<byte> content = image.Content.AsSpan();
        return image.MediaType switch
        {
            "image/png"
                when content.StartsWith(
                    (ReadOnlySpan<byte>)
                        [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
                ) => "png",
            "image/jpeg"
                when content.StartsWith(
                    (ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]
                ) => "jpeg",
            "image/gif"
                when content.StartsWith("GIF87a"u8)
                    || content.StartsWith("GIF89a"u8) => "gif",
            _ => null,
        };
    }

    private static bool IsContentId(string value) =>
        !string.IsNullOrEmpty(value)
        && value.Length <= MailInlineImage.MaximumContentIdLength
        && value[0] is not ('.' or '@')
        && value[^1] is not ('.' or '@')
        && value.Count(character => character == '@') <= 1
        && !value.Contains("..", StringComparison.Ordinal)
        && !value.Contains(".@", StringComparison.Ordinal)
        && !value.Contains("@.", StringComparison.Ordinal)
        && value.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || character is '.' or '-' or '_' or '@'
        );

    private static bool IsReferenced(string html, string contentId)
    {
        for (
            int index = html.IndexOf(
                "cid:",
                StringComparison.OrdinalIgnoreCase
            );
            index >= 0;
            index = html.IndexOf(
                    "cid:",
                    index + 1,
                    StringComparison.OrdinalIgnoreCase
                )
        )
        {
            int end = index + 4 + contentId.Length;
            if (
                (index == 0 || !IsReferenceCharacter(html[index - 1]))
                && html.AsSpan(index + 4)
                    .StartsWith(contentId, StringComparison.Ordinal)
                && (end == html.Length || !IsReferenceCharacter(html[end]))
            )
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsReferenceCharacter(char character) =>
        char.IsAsciiLetterOrDigit(character)
        || character is '.' or '-' or '_' or '@' or ':';

    private static bool IsFileName(string value) =>
        value.Length is > 0 and <= 100
        && value[0] != '.'
        && value.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || character is '.' or '-' or '_'
        );

    // Every line of a body ends with CR LF: servers do not agree on what a CR
    // or an LF alone means. Attachments and images keep their bytes.
    private static string Lines(string text) =>
        LineBreak().Replace(text, "\r\n");

    [GeneratedRegex("\r\n|\r|\n")]
    private static partial Regex LineBreak();

    // An entry nobody can read is an error of the connection, not of the mail.
    private static string Allowed(string sender)
    {
        try
        {
            return Address(sender).Address;
        }
        catch (ArgumentException)
        {
            throw new MailSubmissionException(MailFailure.InvalidConfiguration);
        }
    }

    private static MailboxAddress Address(string value)
    {
        Check(value, 320);
        if (
            !MailboxAddress.TryParse(value, out MailboxAddress? address)
            || address.Route.Count > 0
        )
        {
            throw new ArgumentException("Invalid mailbox address.");
        }
        return address;
    }

    private static void Add(
        InternetAddressList target,
        ImmutableArray<string> source
    )
    {
        foreach (string address in source)
        {
            target.Add(Address(address));
        }
    }

    private static void Check(string value, int maximum)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        if (value.Length > maximum || value.Any(char.IsControl))
        {
            throw new ArgumentException("Invalid mail header.");
        }
    }
}
