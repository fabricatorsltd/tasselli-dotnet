using System.Text.RegularExpressions;

namespace Fabricators.Kernel.Validation;

/// <summary>
/// The Italian tax identifiers: the shape and check character of a personal codice fiscale and the check digit of a
/// partita IVA. Every method expects the value already normalized (trimmed, upper case, no spaces, no <c>IT</c>
/// prefix); a value is never looked up against the tax registry.
/// </summary>
public static partial class ItalianTaxIds
{
    /// <summary>Length of a personal codice fiscale.</summary>
    public const int CodiceFiscaleLength = 16;

    /// <summary>Length of a partita IVA.</summary>
    public const int PartitaIvaLength = 11;

    // DM 23 dicembre 1976: the value of 0-9 and A-Z in an odd position (1st, 3rd, ... counted from 1).
    private static readonly int[] OddDigits =
    [
        1,
        0,
        5,
        7,
        9,
        13,
        15,
        17,
        19,
        21,
    ];

    private static readonly int[] OddLetters =
    [
        1,
        0,
        5,
        7,
        9,
        13,
        15,
        17,
        19,
        21,
        2,
        4,
        18,
        20,
        11,
        3,
        6,
        8,
        12,
        14,
        16,
        10,
        22,
        25,
        24,
        23,
    ];

    /// <summary>
    /// True when <paramref name="value"/> has the 16-character shape of a personal codice fiscale, omocodia letters
    /// included. The check character is not verified; see <see cref="IsValidCodiceFiscale"/>.
    /// </summary>
    public static bool HasCodiceFiscaleFormat(string? value) =>
        value is { Length: CodiceFiscaleLength }
        && CodiceFiscalePattern().IsMatch(value);

    /// <summary>A personal codice fiscale: the <see cref="HasCodiceFiscaleFormat"/> shape with a valid check character.</summary>
    public static bool IsValidCodiceFiscale(string? value)
    {
        if (!HasCodiceFiscaleFormat(value))
        {
            return false;
        }

        int sum = 0;
        for (int i = 0; i < CodiceFiscaleLength - 1; i++)
        {
            char c = value![i];
            bool odd = i % 2 == 0;
            if (char.IsAsciiDigit(c))
            {
                sum += odd ? OddDigits[c - '0'] : c - '0';
            }
            else
            {
                sum += odd ? OddLetters[c - 'A'] : c - 'A';
            }
        }
        return value![CodiceFiscaleLength - 1] == (char)('A' + sum % 26);
    }

    /// <summary>
    /// A partita IVA (or the 11-digit codice fiscale of a legal entity): 11 digits, not all zeros, with a valid check
    /// digit.
    /// </summary>
    public static bool IsValidPartitaIva(string? value)
    {
        if (
            value is not { Length: PartitaIvaLength }
            || !value.All(char.IsAsciiDigit)
            || value.All(c => c == '0')
        )
        {
            return false;
        }

        int sum = 0;
        for (int i = 0; i < PartitaIvaLength - 1; i++)
        {
            int digit = value[i] - '0';
            if (i % 2 == 0)
            {
                sum += digit;
            }
            else
            {
                int doubled = digit * 2;
                sum += doubled > 9 ? doubled - 9 : doubled;
            }
        }
        return (sum + (value[PartitaIvaLength - 1] - '0')) % 10 == 0;
    }

    // Fixed length, anchored with \z so a trailing newline never passes. The length is checked before matching.
    [GeneratedRegex(
        @"\A[A-Z]{6}[0-9LMNPQRSTUV]{2}[A-EHLMPR-T][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z]\z",
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant
    )]
    private static partial Regex CodiceFiscalePattern();
}
