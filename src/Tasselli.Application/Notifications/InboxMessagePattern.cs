using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;

namespace Tasselli.Application.Notifications;

/// <summary>
/// A parsed notification message: named placeholders and plural selection, a
/// subset of ICU MessageFormat with apostrophes in DOUBLE_OPTIONAL mode (NT
/// 6.4). A pattern is plain text: values are never scanned again, and the
/// result is plain text for the UI, never markup.
/// </summary>
public sealed class InboxMessagePattern
{
    /// <summary>Patterns longer than this (UTF-16 units) are malformed.</summary>
    public const int MaximumLength = 8192;

    private readonly IReadOnlyList<Part> parts;

    /// <summary>
    /// Every parameter the pattern uses, in first-use order. The start check
    /// compares it with the declared parameters of a type: a declared one that
    /// is missing here was swallowed by an apostrophe (l'{name}).
    /// </summary>
    public IReadOnlyList<string> Parameters { get; }

    /// <summary>The parameters used as plural arguments (integers only).</summary>
    public IReadOnlySet<string> PluralParameters { get; }

    private InboxMessagePattern(
        IReadOnlyList<Part> parts,
        IReadOnlyList<string> parameters,
        IReadOnlySet<string> pluralParameters
    )
    {
        this.parts = parts;
        Parameters = parameters;
        PluralParameters = pluralParameters;
    }

    /// <exception cref="InboxPatternException">The pattern is malformed.</exception>
    public static InboxMessagePattern Parse(string pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        if (pattern.Length > MaximumLength)
        {
            throw new InboxPatternException(
                InboxPatternError.TooLong,
                pattern.Length
            );
        }
        IReadOnlyList<Part> parts = new Parser(pattern).Message();
        var names = new List<string>();
        var plurals = new HashSet<string>(StringComparer.Ordinal);
        foreach (Part part in parts)
        {
            Collect(part, names, plurals);
        }
        return new InboxMessagePattern(
            parts,
            [.. names.Distinct(StringComparer.Ordinal)],
            plurals
        );
    }

    /// <summary>
    /// Parses without throwing; false for a null or malformed pattern.
    /// </summary>
    public static bool TryParse(
        string? pattern,
        [NotNullWhen(true)] out InboxMessagePattern? result
    )
    {
        if (pattern is null)
        {
            result = null;
            return false;
        }
        try
        {
            result = Parse(pattern);
            return true;
        }
        catch (InboxPatternException)
        {
            result = null;
            return false;
        }
    }

    /// <summary>The declared names this pattern never uses.</summary>
    public IReadOnlyList<string> Unused(IEnumerable<string> declared)
    {
        ArgumentNullException.ThrowIfNull(declared);
        return
        [
            .. declared.Where(name =>
                !Parameters.Contains(name, StringComparer.Ordinal)
            ),
        ];
    }

    /// <summary>
    /// Formats the pattern for <paramref name="locale"/>. Every parameter the
    /// pattern uses must be present, even one in a branch that is not chosen;
    /// extra values are ignored. Text values lose Cc, Cf, tag, annotation and
    /// deprecated format characters and are cut at 120 characters; plural
    /// arguments and all integers must be safe integers. A pattern with a plural
    /// needs a rule for the locale. Content problems come back as a failed result, never as an
    /// exception.
    /// </summary>
    public InboxFormatResult Format(
        string locale,
        IReadOnlyDictionary<string, InboxMessageValue> values,
        InboxFormatLimits limits,
        InboxPluralRules? rules = null
    )
    {
        ArgumentNullException.ThrowIfNull(locale);
        ArgumentNullException.ThrowIfNull(values);
        ArgumentNullException.ThrowIfNull(limits);
        ArgumentOutOfRangeException.ThrowIfLessThan(
            limits.MaximumLength,
            InboxText.Ellipsis.Length + 1
        );
        var text = new Dictionary<string, string>(StringComparer.Ordinal);
        InboxFormatResult? invalid = Check(values, text);
        if (invalid is not null)
        {
            return invalid;
        }
        rules ??= InboxPluralRules.Cldr;
        // The same answer as the start check: a plural needs a locale rule,
        // even when an exact branch would match.
        if (PluralParameters.Count > 0 && !rules.Supports(locale))
        {
            return InboxFormatResult.Failure(
                InboxFormatError.MissingPluralRule,
                Parameters.First(PluralParameters.Contains)
            );
        }
        var output = new StringBuilder();
        foreach (Part part in parts)
        {
            InboxFormatResult? failure = Append(
                output,
                part,
                locale,
                values,
                text,
                rules,
                0
            );
            if (failure is not null)
            {
                return failure;
            }
        }
        return InboxFormatResult.Success(
            InboxText.CleanOutput(output.ToString(), limits)
        );
    }

    private static void Collect(
        Part part,
        List<string> names,
        HashSet<string> plurals
    )
    {
        switch (part)
        {
            case Placeholder placeholder:
                names.Add(placeholder.Name);
                break;
            case Plural plural:
                names.Add(plural.Name);
                plurals.Add(plural.Name);
                foreach (
                    Part inner in plural.Branches.SelectMany(branch => branch)
                )
                {
                    Collect(inner, names, plurals);
                }
                break;
        }
    }

    // Each text value is cleaned once, however often the pattern uses it.
    private InboxFormatResult? Check(
        IReadOnlyDictionary<string, InboxMessageValue> values,
        Dictionary<string, string> text
    )
    {
        foreach (string name in Parameters)
        {
            if (!values.TryGetValue(name, out InboxMessageValue value))
            {
                return InboxFormatResult.Failure(
                    InboxFormatError.MissingParameter,
                    name
                );
            }
            if (value.IsInteger)
            {
                if (
                    value.Number
                    is > InboxMessageValue.MaximumInteger
                        or < -InboxMessageValue.MaximumInteger
                )
                {
                    return InboxFormatResult.Failure(
                        InboxFormatError.UnsafeInteger,
                        name
                    );
                }
            }
            else if (value.Text is null || PluralParameters.Contains(name))
            {
                return InboxFormatResult.Failure(
                    InboxFormatError.WrongValueKind,
                    name
                );
            }
            else
            {
                text[name] = InboxText.CleanValue(value.Text);
            }
        }
        return null;
    }

    private static InboxFormatResult? Append(
        StringBuilder output,
        Part part,
        string locale,
        IReadOnlyDictionary<string, InboxMessageValue> values,
        Dictionary<string, string> text,
        InboxPluralRules rules,
        long hash
    )
    {
        switch (part)
        {
            case Literal literal:
                output.Append(literal.Text);
                break;
            case Hash:
                output.Append(hash.ToString(CultureInfo.InvariantCulture));
                break;
            case Placeholder placeholder:
                InboxMessageValue value = values[placeholder.Name];
                output.Append(
                    value.IsInteger
                        ? value.Number.ToString(CultureInfo.InvariantCulture)
                        : text[placeholder.Name]
                );
                break;
            case Plural plural:
                long number = values[plural.Name].Number;
                IReadOnlyList<Part> branch;
                if (
                    plural.Exact.TryGetValue(
                        number,
                        out IReadOnlyList<Part>? exact
                    )
                )
                {
                    branch = exact;
                }
                else
                {
                    if (
                        !rules.TryGet(
                            locale,
                            out Func<long, InboxPluralCategory>? rule
                        )
                    )
                    {
                        return InboxFormatResult.Failure(
                            InboxFormatError.MissingPluralRule,
                            plural.Name
                        );
                    }
                    InboxPluralCategory category = rule(Math.Abs(number));
                    branch = plural.Categories.TryGetValue(
                        category,
                        out IReadOnlyList<Part>? chosen
                    )
                        ? chosen
                        : plural.Categories[InboxPluralCategory.Other];
                }
                foreach (Part inner in branch)
                {
                    InboxFormatResult? failure = Append(
                        output,
                        inner,
                        locale,
                        values,
                        text,
                        rules,
                        number
                    );
                    if (failure is not null)
                    {
                        return failure;
                    }
                }
                break;
        }
        return null;
    }

    private abstract record Part;

    private sealed record Literal(string Text) : Part;

    private sealed record Placeholder(string Name) : Part;

    private sealed record Hash : Part;

    private sealed record Plural(
        string Name,
        IReadOnlyDictionary<long, IReadOnlyList<Part>> Exact,
        IReadOnlyDictionary<InboxPluralCategory, IReadOnlyList<Part>> Categories
    ) : Part
    {
        public IEnumerable<IReadOnlyList<Part>> Branches =>
            Exact.Values.Concat(Categories.Values);
    }

    private sealed class Parser(string text)
    {
        private int position;

        public List<Part> Message()
        {
            var parts = new List<Part>();
            var literal = new StringBuilder();
            while (position < text.Length)
            {
                char current = text[position];
                if (current == '{')
                {
                    Flush(parts, literal);
                    parts.Add(Argument());
                }
                else if (current == '}')
                {
                    throw Error(InboxPatternError.UnmatchedBrace);
                }
                else if (current == '\'')
                {
                    Apostrophe(literal, inBranch: false);
                }
                else
                {
                    literal.Append(current);
                    position++;
                }
            }
            Flush(parts, literal);
            return parts;
        }

        // '{' name '}' or '{' name ',' 'plural' ',' branch+ '}', with
        // Pattern_White_Space allowed around every token.
        private Part Argument()
        {
            int start = position;
            position++;
            string name = Name();
            Whitespace();
            if (Accept('}'))
            {
                return new Placeholder(name);
            }
            if (!Accept(','))
            {
                throw Error(InboxPatternError.InvalidArgument);
            }
            Whitespace();
            if (Word() != "plural")
            {
                throw Error(InboxPatternError.UnsupportedArgumentType);
            }
            Whitespace();
            if (!Accept(','))
            {
                throw Error(InboxPatternError.InvalidArgument);
            }
            var exact = new Dictionary<long, IReadOnlyList<Part>>();
            var categories =
                new Dictionary<InboxPluralCategory, IReadOnlyList<Part>>();
            do
            {
                Whitespace();
                if (position >= text.Length)
                {
                    throw Error(InboxPatternError.InvalidArgument);
                }
                Branch(exact, categories);
                Whitespace();
            } while (!Accept('}'));
            if (!categories.ContainsKey(InboxPluralCategory.Other))
            {
                throw Error(InboxPatternError.MissingOther, start);
            }
            return new Plural(name, exact, categories);
        }

        private void Branch(
            Dictionary<long, IReadOnlyList<Part>> exact,
            Dictionary<InboxPluralCategory, IReadOnlyList<Part>> categories
        )
        {
            int start = position;
            long? number = null;
            InboxPluralCategory? category = null;
            if (Accept('='))
            {
                number = Number();
            }
            else
            {
                category = Word() switch
                {
                    "zero" => InboxPluralCategory.Zero,
                    "one" => InboxPluralCategory.One,
                    "two" => InboxPluralCategory.Two,
                    "few" => InboxPluralCategory.Few,
                    "many" => InboxPluralCategory.Many,
                    "other" => InboxPluralCategory.Other,
                    _ => throw Error(InboxPatternError.InvalidBranch, start),
                };
            }
            Whitespace();
            if (!Accept('{'))
            {
                throw Error(InboxPatternError.InvalidBranch);
            }
            IReadOnlyList<Part> body = BranchBody();
            if (
                number is { } exactNumber
                    ? !exact.TryAdd(exactNumber, body)
                    : !categories.TryAdd(category!.Value, body)
            )
            {
                throw Error(InboxPatternError.DuplicateBranch, start);
            }
        }

        // Up to the closing brace of a branch: # is the number, a placeholder
        // may appear, a nested argument may not.
        private List<Part> BranchBody()
        {
            var parts = new List<Part>();
            var literal = new StringBuilder();
            while (position < text.Length)
            {
                char current = text[position];
                if (current == '}')
                {
                    position++;
                    Flush(parts, literal);
                    return parts;
                }
                if (current == '{')
                {
                    Flush(parts, literal);
                    position++;
                    string name = Name();
                    Whitespace();
                    if (!Accept('}'))
                    {
                        throw Error(InboxPatternError.InvalidArgument);
                    }
                    parts.Add(new Placeholder(name));
                }
                else if (current == '#')
                {
                    Flush(parts, literal);
                    parts.Add(new Hash());
                    position++;
                }
                else if (current == '\'')
                {
                    Apostrophe(literal, inBranch: true);
                }
                else
                {
                    literal.Append(current);
                    position++;
                }
            }
            throw Error(InboxPatternError.InvalidBranch);
        }

        // DOUBLE_OPTIONAL: '' is one apostrophe; a single apostrophe opens a
        // quoted span only before { or }, or # inside a branch, and the span
        // runs to the next single apostrophe ('' inside it is an apostrophe);
        // any other apostrophe is literal.
        private void Apostrophe(StringBuilder literal, bool inBranch)
        {
            int start = position;
            if (position + 1 < text.Length)
            {
                char next = text[position + 1];
                if (next == '\'')
                {
                    literal.Append('\'');
                    position += 2;
                    return;
                }
                if (next is '{' or '}' || inBranch && next == '#')
                {
                    position++;
                    while (position < text.Length)
                    {
                        char current = text[position];
                        if (current != '\'')
                        {
                            literal.Append(current);
                            position++;
                        }
                        else if (
                            position + 1 < text.Length
                            && text[position + 1] == '\''
                        )
                        {
                            literal.Append('\'');
                            position += 2;
                        }
                        else
                        {
                            position++;
                            return;
                        }
                    }
                    throw Error(InboxPatternError.UnterminatedQuote, start);
                }
            }
            literal.Append('\'');
            position++;
        }

        // [A-Za-z_][A-Za-z0-9_]{0,63}, after optional white space.
        private string Name()
        {
            Whitespace();
            int start = position;
            while (
                position < text.Length
                && position - start < 64
                && (
                    char.IsAsciiLetter(text[position])
                    || text[position] == '_'
                    || position > start && char.IsAsciiDigit(text[position])
                )
            )
            {
                position++;
            }
            if (
                position == start
                || position < text.Length
                    && (
                        char.IsAsciiLetterOrDigit(text[position])
                        || text[position] == '_'
                    )
            )
            {
                throw Error(InboxPatternError.InvalidName, start);
            }
            return text[start..position];
        }

        private string Word()
        {
            int start = position;
            while (position < text.Length && char.IsAsciiLetter(text[position]))
            {
                position++;
            }
            return text[start..position];
        }

        // Digits of '=N': at most a safe integer.
        private long Number()
        {
            int start = position;
            while (position < text.Length && char.IsAsciiDigit(text[position]))
            {
                position++;
            }
            if (
                position == start
                || position - start > 16
                || !long.TryParse(
                    text.AsSpan(start, position - start),
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out long value
                )
                || value > InboxMessageValue.MaximumInteger
            )
            {
                throw Error(InboxPatternError.InvalidBranch, start);
            }
            return value;
        }

        private bool Accept(char expected)
        {
            if (position < text.Length && text[position] == expected)
            {
                position++;
                return true;
            }
            return false;
        }

        // Pattern_White_Space: U+0009 to U+000D, U+0020, U+0085, U+200E,
        // U+200F, U+2028 and U+2029.
        private void Whitespace()
        {
            while (
                position < text.Length
                && text[position]
                    is >= '\t'
                        and <= '\r'
                        or ' '
                        or '\u0085'
                        or '\u200E'
                        or '\u200F'
                        or '\u2028'
                        or '\u2029'
            )
            {
                position++;
            }
        }

        private InboxPatternException Error(
            InboxPatternError error,
            int? at = null
        ) => new(error, at ?? Math.Min(position, text.Length));

        private static void Flush(List<Part> parts, StringBuilder literal)
        {
            if (literal.Length > 0)
            {
                parts.Add(new Literal(literal.ToString()));
                literal.Clear();
            }
        }
    }
}
