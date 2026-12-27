using System.Globalization;
using System.Text;

namespace Tasselli.Kernel.Common;

// Format characters (the soft hyphen, zero-width and bidirectional ones, the
// byte order mark, tags) and the other code points that Unicode lets a font
// leave out: the grapheme joiner, the Hangul fillers and the variation
// selectors. By code point, since some of them take two UTF-16 units.
internal static class InvisibleText
{
    internal static bool IsInvisible(Rune rune) =>
        Rune.GetUnicodeCategory(rune) == UnicodeCategory.Format
        || rune.Value
            is 0x034F
                or 0x115F
                or 0x1160
                or >= 0x180B
                and <= 0x180F
                or 0x3164
                or >= 0xFE00
                and <= 0xFE0F
                or 0xFFA0
                or >= 0xE0100
                and <= 0xE01EF;

    internal static bool IsIn(string text)
    {
        foreach (Rune rune in text.EnumerateRunes())
        {
            if (IsInvisible(rune))
            {
                return true;
            }
        }
        return false;
    }
}
