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
        Cut(Filter(value, MapValue, MaximumValueLength), MaximumValueLength);

    // Formatted text: bidi embedding, override and isolate controls and Cc
    // (except newline where allowed), tag characters, interlinear annotation
    // controls and deprecated format characters removed; ZWJ, ZWNJ, LRM and RLM
    // stay. A
    // title has no line break, so newline, U+2028 and U+2029 become a space.
    public static string CleanOutput(string text, InboxFormatLimits limits) =>
        Cut(
            Filter(
                text,
                rune => MapOutput(rune, limits.AllowNewlines),
                limits.MaximumLength
            ),
            limits.MaximumLength
        );

    // Scanning stops once twice the maximum is kept: the result is cut anyway,
    // so a huge input costs a bounded amount.
    private static string Filter(
        string text,
        Func<Rune, Rune?> map,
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
            if (status == OperationStatus.Done && map(rune) is { } kept)
            {
                result.Append(kept.ToString());
            }
        }
        return result.ToString();
    }

    // Cc and Cf go, as do tag characters, interlinear annotation controls and
    // the deprecated format characters; line and paragraph separators become a
    // space so a value cannot break a body line.
    private static Rune? MapValue(Rune rune)
    {
        UnicodeCategory category = Rune.GetUnicodeCategory(rune);
        if (
            category
            is UnicodeCategory.LineSeparator
                or UnicodeCategory.ParagraphSeparator
        )
        {
            return new Rune(' ');
        }
        return
            category is UnicodeCategory.Control or UnicodeCategory.Format
            || IsStripped(rune)
            ? null
            : rune;
    }

    private static bool IsStripped(Rune rune) =>
        rune.Value
            is >= 0xE0000
                and <= 0xE007F
                or >= 0xFFF9
                and <= 0xFFFB
                or >= 0x206A
                and <= 0x206F;

    private static Rune? MapOutput(Rune rune, bool allowNewlines)
    {
        if (
            rune.Value is >= 0x202A and <= 0x202E or >= 0x2066 and <= 0x2069
            || IsStripped(rune)
        )
        {
            return null;
        }
        if (!allowNewlines && rune.Value is '\n' or 0x2028 or 0x2029)
        {
            return new Rune(' ');
        }
        return
            Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control
            && !(allowNewlines && rune.Value == '\n')
            ? null
            : rune;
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
