using System.Text;

namespace Tasselli.Calendars;

/// <summary>Bounds and cleans what a provider or whoever invites controls.</summary>
internal static class CalendarText
{
    public const int MaximumIdLength = 1024;
    public const int MaximumNameLength = 256;
    public const int MaximumTextLength = 1024;

    public static bool IsId(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= MaximumIdLength
        && !value.Any(char.IsControl);

    public static void RequireConnectionId(string connectionId)
    {
        if (!IsId(connectionId) || connectionId.Length > 200)
        {
            throw new ArgumentException("Invalid connection selector.");
        }
    }

    /// <summary>One line without control and direction characters; null when nothing is left.</summary>
    public static string? Line(string? value, int maximum)
    {
        if (value is null)
        {
            return null;
        }
        var line = new StringBuilder(Math.Min(value.Length, maximum + 1));
        // Runes turn half a surrogate pair, which UTF-8 cannot hold, into a
        // replacement character.
        foreach (Rune rune in value.EnumerateRunes())
        {
            if (rune.Value is '\t' or '\r' or '\n' or 0x2028 or 0x2029)
            {
                line.Append(' ');
            }
            else if (!Rune.IsControl(rune) && !IsDirection(rune.Value))
            {
                line.Append(rune.ToString());
            }
        }
        string cleaned = line.ToString().Trim();
        if (cleaned.Length > maximum)
        {
            cleaned = cleaned[
                ..(
                    char.IsHighSurrogate(cleaned[maximum - 1])
                        ? maximum - 1
                        : maximum
                )
            ];
        }
        return cleaned.Length == 0 ? null : cleaned;
    }

    // The marks, embeddings, overrides and isolates of the Unicode
    // bidirectional algorithm.
    private static bool IsDirection(int character) =>
        character
            is 0x061C
                or 0x200E
                or 0x200F
                or >= 0x202A
                and <= 0x202E
                or >= 0x2066
                and <= 0x2069;
}
