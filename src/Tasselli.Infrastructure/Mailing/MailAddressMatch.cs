using System.Net.Mail;

namespace Tasselli.Infrastructure.Mailing;

// Matches mail entries against a subject's addresses without trusting one
// parser. The writer stores any non-blank entry and the composer's parser
// accepts forms System.Net.Mail rejects or reads differently (a trailing
// dot, an unbalanced angle bracket, whitespace inside the address), so an
// entry is compared as normalized text: upper-cased, every whitespace
// removed, and the address found with no address character on either side
// (trailing dots after it allowed). An entry the parser cannot read that
// still carries the subject's local part is a doubt: the caller must not
// report it handled.
internal static class MailAddressMatch
{
    private const string AddressCharacters = "._%+-'!#$&*/=?^`{|}~";

    public static Result Of(string entry, IEnumerable<string> addresses)
    {
        string text = Normalize(entry);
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
            if (!readable && at > 0 && Contains(text, address[..at], true))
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

    private static string Normalize(string value) =>
        string.Concat(
                value.Where(c => !char.IsWhiteSpace(c) && !char.IsControl(c))
            )
            .ToUpperInvariant();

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
