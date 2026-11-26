using System.Globalization;
using System.Security.Cryptography;
using Tasselli.Application.Security.OneTimeIntents;

namespace Tasselli.Authentication;

/// <summary>
/// Six-character one-time codes: generation from the operating system
/// CSPRNG without modulo bias, the "123 456" display form and the input
/// normalization that accepts the code with or without separators.
/// </summary>
public static class OneTimeCodes
{
    public const int Length = 6;

    /// <summary>The longest input TryNormalize reads; longer input is rejected before any processing.</summary>
    public const int MaximumInputLength = 32;

    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    /// <summary>A new code: six digits, or six characters from A-Z and 0-9, each drawn uniformly.</summary>
    public static string Generate(OneTimeCodeFormat format)
    {
        return format switch
        {
            OneTimeCodeFormat.Numeric => RandomNumberGenerator
                .GetInt32(1_000_000)
                .ToString("D6", CultureInfo.InvariantCulture),
            OneTimeCodeFormat.Alphanumeric => RandomNumberGenerator.GetString(
                Alphabet,
                Length
            ),
            _ => throw new ArgumentOutOfRangeException(nameof(format)),
        };
    }

    /// <summary>Two groups of three separated by one ASCII space: "123 456", "ABC 123".</summary>
    public static string Display(string code)
    {
        if (!TryNormalize(code, out string value))
        {
            throw new ArgumentException(
                "A one-time code is six characters from A-Z and 0-9.",
                nameof(code)
            );
        }
        return value[..3] + " " + value[3..];
    }

    /// <summary>
    /// Reads typed or pasted input: drops spaces, tabs, no-break spaces,
    /// hyphens, underscores and dots, accepts only ASCII letters and digits,
    /// uppercases letters and requires exactly six characters. Full-width
    /// and non-Latin digits are rejected.
    /// </summary>
    public static bool TryNormalize(string? input, out string code)
    {
        code = "";
        if (input is null || input.Length > MaximumInputLength)
        {
            return false;
        }
        Span<char> value = stackalloc char[Length];
        int length = 0;
        foreach (char c in input)
        {
            if (c is ' ' or '\t' or '\u00A0' or '-' or '_' or '.')
            {
                continue;
            }
            char upper =
                c is >= 'a' and <= 'z' ? (char)(c - 'a' + 'A')
                : c is >= 'A' and <= 'Z' or >= '0' and <= '9' ? c
                : '\0';
            if (upper == '\0' || length == Length)
            {
                return false;
            }
            value[length++] = upper;
        }
        if (length != Length)
        {
            return false;
        }
        code = new string(value);
        return true;
    }
}
