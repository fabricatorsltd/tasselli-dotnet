using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;

namespace Tasselli.Application.Notifications;

/// <summary>
/// Cardinal plural rules per locale. <see cref="Cldr"/> holds the generated
/// CLDR table for the 16 shipped languages; a product adds or replaces a locale
/// with <see cref="With"/>. A locale resolves to its own rule, then to the rule
/// of each parent (it-CH, then it), case-insensitively; a region does not pick
/// a different CLDR rule, so a product that needs one (pt-PT) registers it.
/// </summary>
public sealed class InboxPluralRules
{
    /// <summary>The CLDR release the generated table comes from.</summary>
    public const string CldrVersion = InboxCldrPlurals.CldrVersion;

    private readonly FrozenDictionary<
        string,
        Func<long, InboxPluralCategory>
    > rules;

    /// <summary>The generated CLDR rules, nothing else.</summary>
    public static InboxPluralRules Cldr { get; } = new(InboxCldrPlurals.Rules);

    /// <summary>The registered locales, sorted.</summary>
    public IReadOnlyList<string> Locales =>
        [.. rules.Keys.Order(StringComparer.OrdinalIgnoreCase)];

    private InboxPluralRules(
        IEnumerable<KeyValuePair<string, Func<long, InboxPluralCategory>>> rules
    ) =>
        this.rules = rules.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// A copy that also has <paramref name="rule"/> for
    /// <paramref name="locale"/>, replacing an earlier rule for it. The rule
    /// receives the absolute value of a safe integer.
    /// </summary>
    public InboxPluralRules With(
        string locale,
        Func<long, InboxPluralCategory> rule
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(locale);
        ArgumentNullException.ThrowIfNull(rule);
        return new InboxPluralRules(
            rules
                .Where(entry =>
                    !string.Equals(
                        entry.Key,
                        locale,
                        StringComparison.OrdinalIgnoreCase
                    )
                )
                .Append(KeyValuePair.Create(locale, rule))
        );
    }

    public bool Supports(string locale) => TryGet(locale, out _);

    /// <summary>The category of an integer; the sign is ignored.</summary>
    /// <exception cref="ArgumentException">The locale has no rule.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Beyond a safe integer.</exception>
    public InboxPluralCategory Select(string locale, long value)
    {
        if (!TryGet(locale, out Func<long, InboxPluralCategory>? rule))
        {
            throw new ArgumentException(
                "No plural rule for the locale.",
                nameof(locale)
            );
        }
        ArgumentOutOfRangeException.ThrowIfGreaterThan(
            value,
            InboxMessageValue.MaximumInteger
        );
        ArgumentOutOfRangeException.ThrowIfLessThan(
            value,
            -InboxMessageValue.MaximumInteger
        );
        return rule(Math.Abs(value));
    }

    internal bool TryGet(
        string locale,
        [NotNullWhen(true)] out Func<long, InboxPluralCategory>? rule
    )
    {
        string? candidate = locale;
        while (!string.IsNullOrEmpty(candidate))
        {
            if (rules.TryGetValue(candidate, out rule))
            {
                return true;
            }
            int dash = candidate.LastIndexOf('-');
            candidate = dash < 0 ? null : candidate[..dash];
        }
        rule = null;
        return false;
    }
}
