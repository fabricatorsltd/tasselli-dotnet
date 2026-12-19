using System.Globalization;
using System.Text;

namespace Tasselli.Application.Search;

/// <summary>
/// The text helpers a provider needs for accent-insensitive matching on any
/// database.
/// </summary>
public static class SearchText
{
    /// <summary>
    /// Unicode NFD, nonspacing marks removed, lowercase invariant, whitespace
    /// collapsed to one space and trimmed. Keep a folded copy of a column on
    /// save and match it against folded text.
    /// </summary>
    public static string Fold(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        StringBuilder builder = new(value.Length);
        bool space = false;
        foreach (char character in value.Normalize(NormalizationForm.FormD))
        {
            if (char.IsWhiteSpace(character))
            {
                space = builder.Length > 0;
                continue;
            }
            if (
                CharUnicodeInfo.GetUnicodeCategory(character)
                == UnicodeCategory.NonSpacingMark
            )
            {
                continue;
            }
            if (space)
            {
                builder.Append(' ');
                space = false;
            }
            builder.Append(char.ToLowerInvariant(character));
        }
        return builder.ToString();
    }
}
