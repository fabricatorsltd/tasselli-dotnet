using System.Net.Mail;
using System.Text;

namespace Tasselli.Infrastructure.Mailing;

// Matches mail entries against a subject's addresses without trusting one
// parser. The writer stores any non-blank entry and the composer's parser
// accepts forms System.Net.Mail rejects or reads differently (a trailing
// dot, an unbalanced angle bracket, whitespace inside the address, a quoted
// local part, a comment), so an entry is compared as normalized text:
// upper-cased, every whitespace, quote and comment removed, and the address
// found with no address character on either side (trailing dots after it
// allowed). An entry the parser cannot read that still carries the
// subject's local part (comments kept) is a doubt: the caller must not
// report it handled.
internal static class MailAddressMatch
{
    private const string AddressCharacters = "._%+-'!#$&*/=?^`{|}~";

    public static Result Of(string entry, IEnumerable<string> addresses)
    {
        string text = Normalize(entry);
        string raw = Normalize(entry, comments: true);
        bool readable = MailAddress.TryCreate(entry, out _);
        Result result = Result.No;
        foreach (string value in addresses)
        {
            string address = Address(value);
            if (address.Length == 0)
            {
                continue;
            }
            if (Contains(text, address))
            {
                return Result.Yes;
            }
            int at = address.LastIndexOf('@');
            if (!readable && at > 0 && Contains(raw, address[..at], true))
            {
                result = Result.Doubt;
            }
        }
        return result;
    }

    // The address an entry most likely names, for masking: the text inside
    // its last angle brackets, or the whole entry, normalized.
    public static string Candidate(string entry)
    {
        string text = Normalize(entry);
        int open = text.LastIndexOf('<');
        if (open >= 0)
        {
            text = text[(open + 1)..];
        }
        return text.Trim('<', '>', '"').TrimEnd('.');
    }

    private static string Address(string value) =>
        Normalize(value).Trim('<', '>').TrimEnd('.');

    // Comments in parentheses, quotes and backslashes go with the
    // whitespace: "ada"@x and ada(c)@x name the same mailbox as ada@x.
    private static string Normalize(string value, bool comments = false)
    {
        var text = new StringBuilder(value.Length);
        int depth = 0;
        foreach (char c in value)
        {
            if (c == '(' && !comments)
            {
                depth++;
            }
            else if (c == ')' && depth > 0)
            {
                depth--;
            }
            else if (
                depth == 0
                && c is not '"' and not '\\'
                && !char.IsWhiteSpace(c)
                && !char.IsControl(c)
            )
            {
                text.Append(char.ToUpperInvariant(c));
            }
        }
        return text.ToString();
    }

    private static bool Contains(string text, string value, bool part = false)
    {
        for (
            int index = text.IndexOf(value, StringComparison.Ordinal);
            index >= 0;
            index = text.IndexOf(value, index + 1, StringComparison.Ordinal)
        )
        {
            if (index > 0 && IsAddressCharacter(text[index - 1]))
            {
                continue;
            }
            int end = index + value.Length;
            if (part)
            {
                if (end == text.Length || !IsAddressCharacter(text[end]))
                {
                    return true;
                }
                continue;
            }
            while (end < text.Length && text[end] == '.')
            {
                end++;
            }
            if (end == text.Length || !IsAddressCharacter(text[end]))
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsAddressCharacter(char value) =>
        char.IsLetterOrDigit(value)
        || AddressCharacters.Contains(value, StringComparison.Ordinal);

    public enum Result
    {
        No = 0,
        Yes = 1,
        Doubt = 2,
    }
}
