using System.Text;
using Fabricators.Application.Security.Secrets;
using Microsoft.AspNetCore.DataProtection;

namespace Fabricators.Security.DataProtection;

/// <summary>Bounded text protection with separate cryptographic purpose segments.</summary>
public sealed class DataProtectionSecretProtector(
    IDataProtectionProvider provider
) : ISecretProtector
{
    private const int MaximumPlaintextLength = 262144;
    private const int MaximumCiphertextLength = 2097152;
    private static readonly UTF8Encoding StrictEncoding = new(false, true);

    /// <summary>Protects valid text without trimming or normalizing its contents.</summary>
    public string Protect(SecretProtectionScope scope, string plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        if (plaintext.Length > MaximumPlaintextLength)
        {
            throw new ArgumentException("Secret exceeds its size bound.");
        }
        if (!ValidText(plaintext))
        {
            throw new ArgumentException("Secret contains invalid text.");
        }
        return Protector(scope).Protect(plaintext);
    }

    /// <summary>Requires the original scope and a readable retained key.</summary>
    public string Unprotect(SecretProtectionScope scope, string ciphertext)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        if (ciphertext.Length is 0 or > MaximumCiphertextLength)
        {
            throw new ArgumentException(
                "Protected secret exceeds its size bound."
            );
        }
        return Protector(scope).Unprotect(ciphertext);
    }

    private IDataProtector Protector(SecretProtectionScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        if (
            !ValidSegment(scope.Authority)
            || scope.Purposes.IsDefaultOrEmpty
            || scope.Purposes.Length > 16
            || scope.Purposes.Any(segment => !ValidSegment(segment))
        )
        {
            throw new ArgumentException("Invalid secret protection scope.");
        }
        IDataProtector protector = provider
            .CreateProtector("foundation.secrets.v1")
            .CreateProtector(scope.Authority);
        foreach (string segment in scope.Purposes)
        {
            protector = protector.CreateProtector(segment);
        }
        return protector;
    }

    private static bool ValidSegment(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= 200
        && !value.Any(char.IsControl)
        && ValidText(value);

    private static bool ValidText(string value)
    {
        try
        {
            StrictEncoding.GetByteCount(value);
            return true;
        }
        catch (EncoderFallbackException)
        {
            return false;
        }
    }
}
