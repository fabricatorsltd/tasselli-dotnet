using System.Text;
using MimeKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

/// <summary>Reads the reply headers from the header list of a message, which both IMAP and Graph give.</summary>
internal static class MailboxHeaders
{
    public const int MaximumBytes = 256 * 1024;

    /// <summary>
    /// complete is false when the reader already cut the list. Headers past
    /// MaximumBytes are not read.
    /// </summary>
    public static MailboxReplyHeaders Read(
        IEnumerable<KeyValuePair<string, string>> headers,
        bool complete = true
    )
    {
        List<string> inReplyTo = [];
        List<string> references = [];
        string? autoSubmitted = null;
        string? listId = null;
        string? returnPath = null;
        bool automatic = false;
        long bytes = 0;
        foreach ((string name, string value) in headers)
        {
            bytes +=
                Encoding.UTF8.GetByteCount(name)
                + Encoding.UTF8.GetByteCount(value);
            if (bytes > MaximumBytes)
            {
                complete = false;
                break;
            }
            switch (name.ToUpperInvariant())
            {
                case "IN-REPLY-TO":
                    inReplyTo.AddRange(MailboxText.MessageIds(value));
                    break;
                case "REFERENCES":
                    references.AddRange(MailboxText.MessageIds(value));
                    break;
                case "AUTO-SUBMITTED":
                    autoSubmitted ??= value;
                    automatic |= !WithoutComments(value)
                        .Split(';')[0]
                        .Trim()
                        .Equals("no", StringComparison.OrdinalIgnoreCase);
                    break;
                case "LIST-ID":
                    listId ??= value;
                    break;
                case "RETURN-PATH":
                    // The server that delivered the message writes the first.
                    returnPath ??= value;
                    automatic |= WithoutComments(value)
                        .All(character =>
                            char.IsWhiteSpace(character)
                            || character is '<' or '>'
                        );
                    break;
                case "CONTENT-TYPE":
                    automatic |= IsDeliveryReport(value);
                    break;
            }
        }
        return new(
            [.. inReplyTo.TakeLast(MailboxReplyHeaders.MaximumReferences)],
            [.. references.TakeLast(MailboxReplyHeaders.MaximumReferences)],
            MailboxText.Line(autoSubmitted),
            MailboxText.Line(listId),
            MailboxText.Line(returnPath),
                // What was read can prove that a message is automatic. That it is
                // not needs all of the headers.
                automatic ? true
                : complete && bytes > 0 ? false
                : null
        );
    }

    private static bool IsDeliveryReport(string value) =>
        ContentType.TryParse(value, out ContentType? type)
        && type.IsMimeType("multipart", "report")
        && string.Equals(
            type.Parameters["report-type"],
            "delivery-status",
            StringComparison.OrdinalIgnoreCase
        );

    private static string WithoutComments(string value)
    {
        var text = new StringBuilder(value.Length);
        int depth = 0;
        foreach (char character in value)
        {
            if (character == '(')
            {
                depth++;
            }
            else if (character == ')' && depth > 0)
            {
                depth--;
            }
            else if (depth == 0)
            {
                text.Append(character);
            }
        }
        return text.ToString();
    }
}
