using System.Globalization;
using System.Text.RegularExpressions;

namespace Tasselli.Notifications.Cldr.Tool;

// One CLDR relation: operand, optional modulus, = or !=, and ranges.
internal sealed partial record Relation(
    char Operand,
    long? Modulus,
    bool Negated,
    IReadOnlyList<(long Low, long High)> Ranges
)
{
    public static Relation Parse(string text)
    {
        Match match = Pattern().Match(text.Trim());
        if (!match.Success)
        {
            throw new InvalidDataException(
                $"Unsupported plural relation: {text}"
            );
        }
        var ranges = new List<(long, long)>();
        foreach (string item in match.Groups[4].Value.Split(','))
        {
            string[] ends = item.Trim().Split("..");
            long low = long.Parse(ends[0], CultureInfo.InvariantCulture);
            long high =
                ends.Length > 1
                    ? long.Parse(ends[1], CultureInfo.InvariantCulture)
                    : low;
            ranges.Add((low, high));
        }
        return new Relation(
            match.Groups[1].Value[0],
            match.Groups[2].Success
                ? long.Parse(
                    match.Groups[2].Value,
                    CultureInfo.InvariantCulture
                )
                : null,
            match.Groups[3].Value == "!=",
            ranges
        );
    }

    // Non-null when the operand is constant zero for every integer.
    public bool? Constant()
    {
        if (Operand is 'n' or 'i')
        {
            return null;
        }
        bool inside = Ranges.Any(range => range.Low <= 0 && 0 <= range.High);
        return inside != Negated;
    }

    public string Expression()
    {
        string value = Modulus is null ? "n" : $"n % {Modulus}";
        if (Ranges.Count == 1 && Ranges[0].Low == Ranges[0].High)
        {
            return $"{value} {(Negated ? "!=" : "==")} {Ranges[0].Low}";
        }
        string items = string.Join(
            " or ",
            Ranges.Select(range =>
                range.Low == range.High
                    ? range.Low.ToString(CultureInfo.InvariantCulture)
                    : $">= {range.Low} and <= {range.High}"
            )
        );
        if (Ranges.Count > 1)
        {
            items = string.Join(
                " or ",
                Ranges.Select(range =>
                    range.Low == range.High
                        ? range.Low.ToString(CultureInfo.InvariantCulture)
                        : $"(>= {range.Low} and <= {range.High})"
                )
            );
        }
        return Negated ? $"{value} is not ({items})"
            : Ranges.Count > 1 ? $"{value} is ({items})"
            : $"{value} is {items}";
    }

    [GeneratedRegex(
        @"^([nivwftec])(?: % (\d+))? (=|!=) (\d+(?:\.\.\d+)?(?:,\d+(?:\.\.\d+)?)*)$",
        RegexOptions.CultureInvariant
    )]
    private static partial Regex Pattern();
}
