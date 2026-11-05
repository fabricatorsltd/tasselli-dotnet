using System.Text.RegularExpressions;

namespace Fabricators.Kernel.Validation;

/// <summary>
/// A lower-case kebab-case slug: groups of ASCII letters and digits joined by single hyphens, with no leading,
/// trailing or doubled hyphen (e.g. <c>new-dashboard</c>). Fits URL segments, keys and feature-flag names.
/// </summary>
public static partial class Slug
{
    /// <summary>Longest slug <see cref="IsValid"/> accepts unless the caller passes its own limit.</summary>
    public const int DefaultMaxLength = 64;

    /// <summary>
    /// True when <paramref name="value"/> is a slug of at most <paramref name="maxLength"/> characters. The length is
    /// checked before the pattern, so an oversized input never reaches the matcher.
    /// </summary>
    public static bool IsValid(string? value, int maxLength = DefaultMaxLength)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxLength, 1);
        return value is { Length: > 0 } && value.Length <= maxLength && Pattern().IsMatch(value);
    }

    // \z, not $: "$" also matches before a final newline. Non-backtracking keeps the nested group linear.
    [GeneratedRegex(@"\A[a-z0-9]+(?:-[a-z0-9]+)*\z", RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)]
    private static partial Regex Pattern();
}
