using System.Buffers;
using System.Globalization;
using System.Text;

namespace Tasselli.Application.Notifications;

// Value and output rules of the formatter (NT 6.4). Lone surrogates are
// dropped in both, so every result is valid Unicode.
internal static class InboxText
{
    public const int MaximumValueLength = 120;
    public const string Ellipsis = "...";

    // Parameter text: Cc and Cf removed (bidi controls, zero-width and other
    // format characters), then cut at a text element boundary.
    public static string CleanValue(string value) =>
        Cut(
            Filter(
                value,
                rune =>
                    Rune.GetUnicodeCategory(rune)
                        is UnicodeCategory.Control
                            or UnicodeCategory.Format,
                MaximumValueLength
            ),
            MaximumValueLength
        );

    // Formatted text: bidi embedding, override and isolate controls and Cc
    // (except newline where allowed) removed; ZWJ, ZWNJ, LRM and RLM stay.
    public static string CleanOutput(string text, InboxFormatLimits limits) =>
        Cut(
            Filter(
                text,
                rune =>
                    rune.Value
                        is >= 0x202A
                            and <= 0x202E
                            or >= 0x2066
                            and <= 0x2069
                    || Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control
                        && !(limits.AllowNewlines && rune.Value == '\n'),
                limits.MaximumLength
            ),
            limits.MaximumLength
        );

    // Scanning stops once twice the maximum is kept: the result is cut anyway,
    // so a huge input costs a bounded amount.
    private static string Filter(
        string text,
        Func<Rune, bool> remove,
        int maximum
    )
    {
        var result = new StringBuilder(Math.Min(text.Length, maximum * 2));
        int index = 0;
        while (index < text.Length && result.Length < maximum * 2)
        {
            OperationStatus status = Rune.DecodeFromUtf16(
                text.AsSpan(index),
                out Rune rune,
                out int consumed
            );
            index += Math.Max(consumed, 1);
            if (status != OperationStatus.Done || remove(rune))
            {
                continue;
            }
            result.Append(rune.ToString());
        }
        return result.ToString();
    }

    private static string Cut(string text, int maximum)
    {
        if (text.Length <= maximum)
        {
            return text;
        }
        int keep = maximum - Ellipsis.Length;
        int offset = 0;
        while (offset < text.Length)
        {
            int length = StringInfo.GetNextTextElementLength(
                text.AsSpan(offset)
            );
            if (offset + length > keep)
            {
                break;
            }
            offset += length;
        }
        return string.Concat(text.AsSpan(0, offset), Ellipsis);
    }
}
