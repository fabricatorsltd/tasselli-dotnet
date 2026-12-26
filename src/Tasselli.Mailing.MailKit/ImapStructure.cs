using System.Collections.Immutable;
using System.Globalization;
using System.Text.RegularExpressions;
using MailKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing.MailKit;

/// <summary>One part that is not a multipart, with the number that asks for it.</summary>
internal sealed record ImapPart(string Number, BodyPartBasic Body);

/// <summary>
/// The parts of one message: the two bodies and everything else as an
/// attachment, so that nothing of the message is hidden. Complete is false
/// when a limit left parts out.
/// </summary>
internal sealed partial record ImapStructure(
    ImapPart? Text,
    ImapPart? Html,
    ImmutableArray<ImapPart> Files,
    bool Complete
)
{
    private const int MaximumDepth = 30;
    private const int MaximumParts = 1000;

    // 30 levels of a multipart with up to 1,000 parts each.
    private const int MaximumNumberLength = 150;

    /// <summary>
    /// A part number and nothing else. MailKit writes it into the command as
    /// it is, so any other text could add a command of its own.
    /// </summary>
    public static bool IsNumber(string value) =>
        value.Length <= MaximumNumberLength && PartNumber().IsMatch(value);

    // A stack of its own, since the depth of the tree is the server's choice.
    // The numbers are counted here: MailKit leaves the one of a message with a
    // single part empty, and that would ask for the whole message.
    public static ImapStructure Read(BodyPart root)
    {
        ImapPart? text = null;
        ImapPart? html = null;
        List<ImapPart> files = [];
        bool complete = true;
        int seen = 0;
        var waiting = new Stack<(BodyPart Part, string Number, int Depth)>();
        waiting.Push((root, string.Empty, 1));
        while (waiting.TryPop(out (BodyPart Part, string Number, int Depth) at))
        {
            if (++seen > MaximumParts)
            {
                complete = false;
                break;
            }
            if (at.Part is BodyPartMultipart multipart)
            {
                if (at.Depth == MaximumDepth)
                {
                    complete = false;
                    continue;
                }
                // The last one first, so that they come off in their order.
                for (
                    int index = multipart.BodyParts.Count - 1;
                    index >= 0;
                    index--
                )
                {
                    waiting.Push(
                        (
                            multipart.BodyParts[index],
                            Child(at.Number, index + 1),
                            at.Depth + 1
                        )
                    );
                }
                continue;
            }
            if (at.Part is not BodyPartBasic body)
            {
                complete = false;
                continue;
            }
            var part = new ImapPart(
                at.Number.Length == 0 ? "1" : at.Number,
                body
            );
            bool shown =
                body is BodyPartText
                && !body.IsAttachment
                && string.IsNullOrEmpty(body.FileName);
            if (shown && text is null && IsText(body, "plain"))
            {
                text = part;
            }
            else if (shown && html is null && IsText(body, "html"))
            {
                html = part;
            }
            else
            {
                files.Add(part);
            }
        }
        return new(text, html, [.. files], complete);
    }

    public static MailboxAttachment Describe(ImapPart part) =>
        new(
            part.Number,
            part.Body is BodyPartMessage
                ? MailboxAttachmentKind.Message
                : MailboxAttachmentKind.File,
            part.Body.FileName,
            part.Body.ContentType.MimeType,
            Size(part.Body),
            part.Body.ContentId,
            part.Body.ContentDisposition is { } disposition
                ? !disposition.IsAttachment
                : part.Body.ContentId is not null
        );

    // The server counts the encoded bytes. In base64 a line of 76 characters
    // and its end hold 57 bytes; the size of other encodings is not known.
    private static long? Size(BodyPartBasic body) =>
        ImapSection.IsPlain(body.ContentTransferEncoding) ? body.Octets
        : string.Equals(
            body.ContentTransferEncoding,
            "base64",
            StringComparison.OrdinalIgnoreCase
        )
            ? body.Octets * 57L / 78
        : null;

    private static bool IsText(BodyPartBasic body, string subtype) =>
        body.ContentType.IsMimeType("text", subtype);

    private static string Child(string parent, int index)
    {
        string number = index.ToString(CultureInfo.InvariantCulture);
        return parent.Length == 0 ? number : parent + "." + number;
    }

    [GeneratedRegex(
        @"\A[1-9][0-9]{0,8}(\.[1-9][0-9]{0,8}){0,29}\z",
        RegexOptions.CultureInvariant
    )]
    private static partial Regex PartNumber();
}
