using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Security.DataProtection;

/// <summary>Bounded text and binary protection with separate cryptographic purpose segments.</summary>
public sealed class DataProtectionSecretProtector(
    IDataProtectionProvider provider
) : ISecretProtector, IBinarySecretProtector
{
    private const int MaximumPlaintextLength = 262144;
    private const int MaximumCiphertextLength = 2097152;

    // Data Protection adds a key id, IV, MAC and padding; this covers them.
    private const int MaximumBinaryOverhead = 256;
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

    /// <summary>Protects at most maximumPlaintextBytes, itself capped at 16 MiB.</summary>
    public byte[] Protect(
        SecretProtectionScope scope,
        ReadOnlySpan<byte> plaintext,
        int maximumPlaintextBytes
    )
    {
        RequireBinaryBound(maximumPlaintextBytes);
        if (plaintext.Length > maximumPlaintextBytes)
        {
            throw new ArgumentException("Secret exceeds its size bound.");
        }
        IDataProtector protector = Protector(scope);
        byte[] copy = plaintext.ToArray();
        try
        {
            return protector.Protect(copy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    /// <summary>Requires the original scope, a readable retained key and a plaintext within the bound.</summary>
    public byte[] Unprotect(
        SecretProtectionScope scope,
        byte[] ciphertext,
        int maximumPlaintextBytes
    )
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        RequireBinaryBound(maximumPlaintextBytes);
        if (
            ciphertext.Length == 0
            || ciphertext.Length
                > (long)maximumPlaintextBytes + MaximumBinaryOverhead
        )
        {
            throw new ArgumentException(
                "Protected secret exceeds its size bound."
            );
        }
        byte[] plaintext = Protector(scope).Unprotect(ciphertext);
        if (plaintext.Length > maximumPlaintextBytes)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new ArgumentException("Secret exceeds its size bound.");
        }
        return plaintext;
    }

    private static void RequireBinaryBound(int maximumPlaintextBytes)
    {
        if (
            maximumPlaintextBytes
            is < 1
                or > IBinarySecretProtector.MaximumPlaintextBytes
        )
        {
            throw new ArgumentOutOfRangeException(
                nameof(maximumPlaintextBytes)
            );
        }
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
            // Frozen pre-rename format label: never change it.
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
