using System.Globalization;

namespace Tasselli.Notifications.Cldr.Tool;

// One CLDR cardinal rule: category, the condition as alternatives of
// conjunctions, and the integer samples. Only integers are ever formatted, so
// n and i are the value and v, w, f, t, e and c are zero; Condition folds the
// constant operands away at generation time.
internal sealed record PluralRule(
    string Category,
    IReadOnlyList<IReadOnlyList<Relation>> Alternatives,
    IReadOnlyList<long> Samples
)
{
    public static PluralRule Parse(string category, string text)
    {
        int at = text.IndexOf('@', StringComparison.Ordinal);
        string condition = (at < 0 ? text : text[..at]).Trim();
        var alternatives = new List<IReadOnlyList<Relation>>();
        if (condition.Length > 0)
        {
            foreach (string alternative in condition.Split(" or "))
            {
                alternatives.Add([
                    .. alternative.Split(" and ").Select(Relation.Parse),
                ]);
            }
        }
        return new PluralRule(category, alternatives, ReadSamples(text));
    }

    // The C# condition for integers, or null when no integer can match, or
    // "true" when every integer does.
    public string? Condition()
    {
        var groups = new List<List<string>>();
        foreach (IReadOnlyList<Relation> alternative in Alternatives)
        {
            var terms = new List<string>();
            bool possible = true;
            foreach (Relation relation in alternative)
            {
                bool? constant = relation.Constant();
                if (constant is false)
                {
                    possible = false;
                    break;
                }
                if (constant is null)
                {
                    terms.Add(relation.Expression());
                }
            }
            if (!possible)
            {
                continue;
            }
            if (terms.Count == 0)
            {
                return "true";
            }
            groups.Add(terms);
        }
        return groups.Count == 0
            ? null
            : string.Join(
                " || ",
                groups.Select(terms =>
                    terms.Count > 1 && groups.Count > 1
                        ? "(" + string.Join(" && ", terms) + ")"
                        : string.Join(" && ", terms)
                )
            );
    }

    private static List<long> ReadSamples(string text)
    {
        var values = new List<long>();
        int start = text.IndexOf("@integer", StringComparison.Ordinal);
        if (start < 0)
        {
            return values;
        }
        string tail = text[(start + "@integer".Length)..];
        int decimals = tail.IndexOf('@', StringComparison.Ordinal);
        if (decimals >= 0)
        {
            tail = tail[..decimals];
        }
        foreach (string raw in tail.Split(','))
        {
            string token = raw.Trim();
            // The ellipsis ends the list; compact exponent samples (1c6) are
            // not plain integers.
            if (
                token.Length == 0
                || !token.All(character =>
                    char.IsAsciiDigit(character) || character == '~'
                )
            )
            {
                continue;
            }
            string[] ends = token.Split('~');
            long low = long.Parse(ends[0], CultureInfo.InvariantCulture);
            long high =
                ends.Length > 1
                    ? long.Parse(ends[1], CultureInfo.InvariantCulture)
                    : low;
            if (high - low > 1000)
            {
                throw new InvalidDataException("A sample range is too wide.");
            }
            for (long value = low; value <= high; value++)
            {
                values.Add(value);
            }
        }
        return values;
    }
}
