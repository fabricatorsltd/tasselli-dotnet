using System.Text;
using MimeKit.Utils;
using Tasselli.Application.Mailing;

namespace Tasselli.Mailing;

/// <summary>Bounds and cleans the texts a sender or a server controls.</summary>
internal static class MailboxText
{
    public const int MaximumIdLength = 2048;

    // The longest line of a header, and the longest address of SMTP.
    public const int MaximumLineLength = 998;
    public const int MaximumAddressLength = 320;

    // A longer ending is no file extension.
    private const int MaximumExtensionLength = 16;

    public static bool IsId(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= MaximumIdLength
        && !value.Any(char.IsControl);

    /// <summary>One line without control characters.</summary>
    public static string? Line(string? value, int maximum = MaximumLineLength)
    {
        if (value is null)
        {
            return null;
        }
        var line = new StringBuilder(Math.Min(value.Length, maximum + 1));
        foreach (char character in value)
        {
            if (character is '\t' or '\r' or '\n' or '\u2028' or '\u2029')
            {
                line.Append(' ');
            }
            else if (!char.IsControl(character))
            {
                line.Append(character);
            }
        }
        return Cut(Repair(line.ToString()).Trim(), maximum);
    }

    /// <summary>The last part of the name, or null when nothing is left.</summary>
    public static string? FileName(string? value)
    {
        if (value is null)
        {
            return null;
        }
        string name = Repair(
            string.Concat(
                value.Where(character =>
                    !char.IsControl(character) && !IsDirection(character)
                )
            )
        );
        // Both separators on every platform: the sender's system is unknown.
        name = name[(name.LastIndexOfAny(['/', '\\']) + 1)..].Trim();
        if (name.All(character => character == '.'))
        {
            return null;
        }
        if (name.Length <= MailboxAttachment.MaximumNameLength)
        {
            return name;
        }
        // The extension stays, or a long name could hide it.
        string extension = Path.GetExtension(name);
        return extension.Length > MaximumExtensionLength
            ? Cut(name, MailboxAttachment.MaximumNameLength)
            : Cut(
                name[..^extension.Length],
                MailboxAttachment.MaximumNameLength - extension.Length
            ) + extension;
    }

    /// <summary>
    /// A message or content id without angle brackets, the form of
    /// OutgoingMail.MessageId; null when it is empty or too long, since part
    /// of an id would be another id.
    /// </summary>
    public static string? MessageId(string? value)
    {
        string? id = Line(value, int.MaxValue - 1);
        if (id is ['<', .., '>'])
        {
            id = id[1..^1].Trim();
        }
        return id is { Length: > 0 and <= MaximumLineLength } ? id : null;
    }

    /// <summary>The ids of an In-Reply-To or References header, in their order.</summary>
    public static IEnumerable<string> MessageIds(string value) =>
        MimeUtils.EnumerateReferences(value).Select(MessageId).OfType<string>();

    public static MailboxBody? Body(MailboxBody? body)
    {
        if (body is null)
        {
            return null;
        }
        string content = Repair(
            Cut(body.Content, MailboxBody.MaximumLength).Replace('\0', '\uFFFD')
        );
        return new(
            content,
            body.Truncated || body.Content.Length > MailboxBody.MaximumLength
        );
    }

    // Never between the two halves of a character.
    private static string Cut(string value, int maximum) =>
        value.Length <= maximum ? value
        : char.IsHighSurrogate(value[maximum - 1]) ? value[..(maximum - 1)]
        : value[..maximum];

    // Half a surrogate pair cannot be stored as UTF-8 and would stop the
    // import at this message.
    private static string Repair(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            if (!char.IsSurrogate(value[index]))
            {
                continue;
            }
            if (!char.IsSurrogatePair(value, index))
            {
                return string.Concat(value.EnumerateRunes());
            }
            index++;
        }
        return value;
    }

    // The marks, embeddings, overrides and isolates of the Unicode
    // bidirectional algorithm.
    private static bool IsDirection(char character) =>
        character
            is '\u061C'
                or '\u200E'
                or '\u200F'
                or >= '\u202A'
                and <= '\u202E'
                or >= '\u2066'
                and <= '\u2069';
}
