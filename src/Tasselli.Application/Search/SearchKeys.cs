using System.Globalization;
using System.Text.RegularExpressions;
using Tasselli.Application.Notifications;

namespace Tasselli.Application.Search;

/// <summary>Grammar and caps of provider ids, hit members and the query.</summary>
public static partial class SearchKeys
{
    public const int MaximumIdLength = 64;
    public const int MaximumHitIdLength = 128;
    public const int MaximumTextLength = 200;
    public const int MaximumLinkLength = 2048;
    public const int MaximumProviders = 32;
    public const int MaximumInterpreters = 16;
    public const int MaximumPermissionsPerProvider = 8;
    public const int MaximumTypesPerProvider = 16;

    /// <summary>1 to 64 of [a-z0-9.-] starting with a letter: provider and interpreter ids.</summary>
    public static bool IsCatalogId(string? value) =>
        value is { Length: > 0 and <= MaximumIdLength }
        && CatalogIdFormat().IsMatch(value);

    /// <summary>1 to 64 of [a-z0-9.-] starting with a letter or digit.</summary>
    public static bool IsHitType(string? value) =>
        value is { Length: > 0 and <= MaximumIdLength }
        && HitTypeFormat().IsMatch(value);

    /// <summary>1 to 128 of [A-Za-z0-9._:-].</summary>
    public static bool IsHitId(string? value) =>
        value is { Length: > 0 and <= MaximumHitIdLength }
        && HitIdFormat().IsMatch(value);

    /// <summary>1 to 64 of [a-z0-9.-].</summary>
    public static bool IsGroup(string? value) =>
        value is { Length: > 0 and <= MaximumIdLength }
        && GroupFormat().IsMatch(value);

    /// <summary>1 to 200 characters without control characters (Cc) or bidirectional format characters (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069).</summary>
    public static bool IsText(string? value) =>
        value is { Length: > 0 and <= MaximumTextLength }
        && value.All(character =>
            char.GetUnicodeCategory(character) != UnicodeCategory.Control
            && character is not ((char)0x061C or (char)0x200E or (char)0x200F)
            && character is not (>= (char)0x202A and <= (char)0x202E)
            && character is not (>= (char)0x2066 and <= (char)0x2069)
        );

    /// <summary>1 to 2048 characters, a relative path: starts with "/" and not "//" or "/\", without control characters.</summary>
    public static bool IsLink(string? value) =>
        value is { Length: > 0 and <= MaximumLinkLength }
        && value[0] == '/'
        && !value.StartsWith("//", StringComparison.Ordinal)
        && !value.StartsWith("/\\", StringComparison.Ordinal)
        && !value.Any(char.IsControl);

    /// <summary>A finite score from 0 to 1 inclusive.</summary>
    public static bool IsScore(double value) =>
        double.IsFinite(value) && value is >= 0 and <= 1;

    /// <summary>
    /// Trims the text and collapses each run of whitespace to one space.
    /// Returns null when it holds a control character that is not whitespace.
    /// </summary>
    public static string? NormalizeQuery(string? text)
    {
        if (text is null)
        {
            return null;
        }
        System.Text.StringBuilder builder = new(text.Length);
        bool space = false;
        foreach (char character in text)
        {
            if (char.IsWhiteSpace(character))
            {
                space = builder.Length > 0;
                continue;
            }
            if (char.IsControl(character))
            {
                return null;
            }
            if (space)
            {
                builder.Append(' ');
                space = false;
            }
            builder.Append(character);
        }
        return builder.ToString();
    }

    /// <summary>A valid notification subject and a non-empty session id.</summary>
    public static bool IsCaller(SearchCaller? caller) =>
        caller is not null
        && NotificationKeys.IsSubject(caller.Subject)
        && caller.SessionId != Guid.Empty
        && caller.Actor is not null;

    [GeneratedRegex("^[a-z][a-z0-9.-]*\\z")]
    private static partial Regex CatalogIdFormat();

    [GeneratedRegex("^[a-z0-9][a-z0-9.-]*\\z")]
    private static partial Regex HitTypeFormat();

    [GeneratedRegex("^[A-Za-z0-9._:-]+\\z")]
    private static partial Regex HitIdFormat();

    [GeneratedRegex("^[a-z0-9.-]+\\z")]
    private static partial Regex GroupFormat();
}
