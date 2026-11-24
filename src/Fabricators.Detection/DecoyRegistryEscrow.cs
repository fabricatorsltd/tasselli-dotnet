using System.Collections.Immutable;
using System.Security.Cryptography;
using Fabricators.Application.Security.Detection;
using Fabricators.Detection.Crypto;

namespace Fabricators.Detection;

/// <summary>
/// Operator recovery of the decoy registry escrow export, for when the decoy
/// key is lost. An escrow file is encrypted to the P-256 public keys of
/// DecoyOptions.EscrowRecipients; anyone holding those public keys can write
/// a valid file, so a file carries no sender authentication. Trust only a
/// file received over a channel you already trust, from your own export.
/// </summary>
public static class DecoyRegistryEscrow
{
    /// <summary>
    /// Decrypts an escrow file with the private key of one of its recipients
    /// and returns the registry entries, planted secrets included. Throws
    /// CryptographicException when the key opens no stanza or the file was
    /// altered, and FormatException when the registry inside is malformed.
    /// </summary>
    public static ImmutableArray<DecoyEntry> Decrypt(
        ReadOnlySpan<byte> file,
        ECDiffieHellman recipientPrivateKey
    )
    {
        ArgumentNullException.ThrowIfNull(recipientPrivateKey);
        byte[] json = RegistryEscrow.Decrypt(file, recipientPrivateKey);
        try
        {
            return RegistryPlaintext.Decode(json);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }
}
