using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Tasselli.Infrastructure.Notifications;

// The seam between text resolution and the message formatter. Resolution
// treats a null from Parse or Format as a content failure and moves to the
// next candidate.
internal interface INotificationPatternFormatter
{
    // Null for a malformed pattern.
    INotificationPattern? Parse(string pattern);
}

internal interface INotificationPattern
{
    // Every parameter the pattern uses.
    IReadOnlyList<string> Parameters { get; }

    // Null when the values do not fit the pattern. A title is one line of at
    // most 160 characters, a text at most 1000; longer output is cut.
    string? Format(string locale, JsonElement values, bool title);
}

// Interim formatter until the reviewed message formatter lands: named
// placeholders only, "''" for an apostrophe, any other brace malformed.
internal sealed class PlaceholderPatternFormatter
    : INotificationPatternFormatter
{
    private const int MaximumValueLength = 120;
    private const string Ellipsis = "...";

    public INotificationPattern? Parse(string pattern)
    {
        if (pattern is null || pattern.Length > 8192)
        {
            return null;
        }
        var parts = new List<(bool Placeholder, string Value)>();
        var literal = new StringBuilder();
        for (int index = 0; index < pattern.Length; index++)
        {
            char character = pattern[index];
            if (
                character == '\''
                && index + 1 < pattern.Length
                && pattern[index + 1] == '\''
            )
            {
                literal.Append('\'');
                index++;
            }
            else if (character == '{')
            {
                int end = pattern.IndexOf('}', index + 1);
                if (end < 0)
                {
                    return null;
                }
                string name = pattern[(index + 1)..end].Trim();
                if (!IsName(name))
                {
                    return null;
                }
                parts.Add((false, literal.ToString()));
                literal.Clear();
                parts.Add((true, name));
                index = end;
            }
            else if (character == '}')
            {
                return null;
            }
            else
            {
                literal.Append(character);
            }
        }
        parts.Add((false, literal.ToString()));
        return new Pattern(parts);
    }

    private static bool IsName(string name) =>
        name.Length is > 0 and <= 64
        && (char.IsAsciiLetter(name[0]) || name[0] == '_')
        && name.All(character =>
            char.IsAsciiLetterOrDigit(character) || character == '_'
        );

    private static string Clean(string value, bool keepNewlines)
    {
        var builder = new StringBuilder(value.Length);
        foreach (char character in value)
        {
            UnicodeCategory category = char.GetUnicodeCategory(character);
            if (character == '\n' && keepNewlines)
            {
                builder.Append(character);
            }
            else if (
                category
                is not (UnicodeCategory.Control or UnicodeCategory.Format)
            )
            {
                builder.Append(character);
            }
        }
        return builder.ToString();
    }

    private static string Cut(string value, int maximum)
    {
        if (value.Length <= maximum)
        {
            return value;
        }
        StringInfo info = new(value);
        var builder = new StringBuilder();
        for (int element = 0; element < info.LengthInTextElements; element++)
        {
            string next = info.SubstringByTextElements(element, 1);
            if (builder.Length + next.Length > maximum - Ellipsis.Length)
            {
                break;
            }
            builder.Append(next);
        }
        return builder.Append(Ellipsis).ToString();
    }

    private sealed class Pattern(List<(bool Placeholder, string Value)> parts)
        : INotificationPattern
    {
        public IReadOnlyList<string> Parameters { get; } =
        [
            .. parts
                .Where(part => part.Placeholder)
                .Select(part => part.Value)
                .Distinct(StringComparer.Ordinal),
        ];

        public string? Format(string locale, JsonElement values, bool title)
        {
            var output = new StringBuilder();
            foreach ((bool placeholder, string value) in parts)
            {
                if (!placeholder)
                {
                    output.Append(Clean(value, keepNewlines: true));
                    continue;
                }
                if (
                    values.ValueKind != JsonValueKind.Object
                    || !values.TryGetProperty(value, out JsonElement found)
                )
                {
                    return null;
                }
                string? text = found.ValueKind switch
                {
                    JsonValueKind.String => Cut(
                        Clean(found.GetString()!, keepNewlines: false),
                        MaximumValueLength
                    ),
                    JsonValueKind.Number
                        when found.TryGetInt64(out long number) =>
                        number.ToString(CultureInfo.InvariantCulture),
                    _ => null,
                };
                if (text is null)
                {
                    return null;
                }
                output.Append(text);
            }
            string result = output.ToString();
            return title
                ? Cut(result.Replace('\n', ' '), 160)
                : Cut(result, 1000);
        }
    }
}
