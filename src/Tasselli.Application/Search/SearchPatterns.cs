using System.Text;

namespace Tasselli.Application.Search;

/// <summary>
/// LIKE patterns that treat the person's text as plain text. Use them with
/// EF.Functions.Like(column, pattern, SearchPatterns.EscapeCharacter).
/// </summary>
public static class SearchPatterns
{
    /// <summary>The escape character to pass to EF.Functions.Like.</summary>
    public const string EscapeCharacter = "\\";

    /// <summary>Escapes \, %, _ and [ ([ is a set on SQL Server).</summary>
    public static string Escape(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        StringBuilder builder = new(value.Length + 8);
        foreach (char character in value)
        {
            if (character is '\\' or '%' or '_' or '[')
            {
                builder.Append('\\');
            }
            builder.Append(character);
        }
        return builder.ToString();
    }

    /// <summary>%escaped%</summary>
    public static string Contains(string value) => "%" + Escape(value) + "%";

    /// <summary>escaped%</summary>
    public static string StartsWith(string value) => Escape(value) + "%";
}
