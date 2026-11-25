using System.Collections.Immutable;
using Microsoft.AspNetCore.DataProtection;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Security.DataProtection;

/// <summary>
/// Unprotects text under an allowlisted raw purpose, with no Tasselli purpose
/// prefix. It needs the key ring and application name that protected the data.
/// </summary>
public sealed class DataProtectionLegacySecretReader(
    IDataProtectionProvider provider,
    ImmutableArray<string> purposes
) : ILegacySecretReader
{
    public const int MaximumPlaintextCharacters = 2 * 1024 * 1024;

    private readonly ImmutableHashSet<string> _purposes = Allowlist(purposes);

    /// <summary>Rejects a purpose outside the allowlist and plaintext longer than the bound.</summary>
    public string Unprotect(
        string rawPurpose,
        string ciphertext,
        int maximumPlaintextCharacters
    )
    {
        ArgumentNullException.ThrowIfNull(rawPurpose);
        ArgumentNullException.ThrowIfNull(ciphertext);
        if (maximumPlaintextCharacters is < 1 or > MaximumPlaintextCharacters)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maximumPlaintextCharacters)
            );
        }
        if (!_purposes.Contains(rawPurpose))
        {
            throw new ArgumentException(
                "The purpose is not on the legacy read allowlist."
            );
        }
        // UTF-8 needs at most three bytes per UTF-16 unit; base64url adds a third.
        long bound = (3L * maximumPlaintextCharacters + 256) * 4 / 3 + 4;
        if (ciphertext.Length == 0 || ciphertext.Length > bound)
        {
            throw new ArgumentException(
                "Protected secret exceeds its size bound."
            );
        }
        string plaintext = provider
            .CreateProtector(rawPurpose)
            .Unprotect(ciphertext);
        if (plaintext.Length > maximumPlaintextCharacters)
        {
            throw new ArgumentException("Secret exceeds its size bound.");
        }
        return plaintext;
    }

    internal static bool IsValid(ImmutableArray<string> purposes) =>
        !purposes.IsDefault
        && purposes.Length <= 16
        && purposes.All(purpose =>
            !string.IsNullOrWhiteSpace(purpose)
            && purpose.Length <= 200
            && !purpose.Any(char.IsControl)
            && !purpose.StartsWith(
                // Frozen pre-rename reserved prefix: never change it.
                "foundation.",
                StringComparison.OrdinalIgnoreCase
            )
            && !purpose.StartsWith(
                "tasselli.",
                StringComparison.OrdinalIgnoreCase
            )
        );

    private static ImmutableHashSet<string> Allowlist(
        ImmutableArray<string> purposes
    ) =>
        IsValid(purposes)
            ? purposes.ToImmutableHashSet(StringComparer.Ordinal)
            : throw new ArgumentException("Invalid legacy read purposes.");
}
