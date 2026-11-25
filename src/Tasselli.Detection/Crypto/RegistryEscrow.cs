using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;

namespace Fabricators.Detection.Crypto;

// The operator escrow export of the plaintext registry, encrypted to the
// P-256 public keys of DecoyOptions.EscrowRecipients and never to the decoy
// key, so it stays readable when that key is lost. Layout, after age: an
// ASCII header, then the binary payload.
//
//   fab-decoy-escrow/1\n
//   -> p256 <base64 ephemeral public key>\n        one stanza per recipient
//   <base64 wrap nonce(12) || wrapped file key(32) || tag(16)>\n
//   --- <base64 header MAC(32)>\n
//   payload nonce(12) || ciphertext || tag(16)
//
// The payload plaintext is a 4-byte big-endian length, the registry JSON
// (RegistryPlaintext.Encode of every entry, which the public
// DecoyRegistryEscrow.Decrypt reads back) and random padding up to DecoyRegistryCipher.BucketOf (beyond 4 MiB, the
// next multiple of 4 MiB), so the file size tells only the size class.
// Base64 is standard with padding; public keys are uncompressed SEC1
// points (65 bytes). A random 32-byte file key encrypts the payload. Each
// stanza draws a fresh ephemeral P-256 key E for recipient R:
//   shared   = ECDH(e, R), the raw 32-byte x coordinate
//   wrap key = HKDF-SHA256(shared, salt empty,
//              info "fab-decoy-escrow/1/p256" || E || R)
//   stanza   = AES-256-GCM(wrap key, random nonce, file key)
// Then, from the file key with HKDF-SHA256 and an empty salt:
//   header MAC  = HMAC-SHA256(HKDF(info "fab-decoy-escrow/1/header"),
//                 the header bytes through "---")
//   payload key = HKDF(info "fab-decoy-escrow/1/payload"), AES-256-GCM
//                 with a random nonce and the whole header (MAC line
//                 included) as associated data.
// A reader tries every stanza with its private key; stanzas carry no
// recipient id. Key material is zeroed after use.
internal static class RegistryEscrow
{
    // Frozen pre-rename format label: never change it.
    public const string Version = "fab-decoy-escrow/1";

    // Frozen pre-rename format labels: never change them.
    private const string StanzaLabel = "fab-decoy-escrow/1/p256";
    private const string HeaderLabel = "fab-decoy-escrow/1/header";
    private const string PayloadLabel = "fab-decoy-escrow/1/payload";
    private const string MacPrefix = "--- ";
    private const int KeyBytes = 32;
    private const int PointBytes = 65;
    private const string P256Oid = "1.2.840.10045.3.1.7";

    // A PEM "PUBLIC KEY" on P-256; anything else, a private key included,
    // is refused.
    public static ECDiffieHellman Recipient(string pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        if (
            !PemEncoding.TryFind(pem, out PemFields fields)
            || !pem.AsSpan()[fields.Label].SequenceEqual("PUBLIC KEY")
        )
        {
            throw new ArgumentException(
                "An escrow recipient is not a PEM public key."
            );
        }
        var key = ECDiffieHellman.Create();
        try
        {
            key.ImportFromPem(pem);
            if (!IsP256(key))
            {
                throw new ArgumentException(
                    "An escrow recipient is not a P-256 key."
                );
            }
            return key;
        }
        catch (Exception exception)
            when (exception
                    is ArgumentException
                        or CryptographicException
                        or PlatformNotSupportedException
            )
        {
            key.Dispose();
            throw new ArgumentException(
                "An escrow recipient is not a P-256 public key."
            );
        }
    }

    public static async Task WriteAsync(
        Stream output,
        ReadOnlyMemory<byte> plaintext,
        ImmutableArray<string> recipients,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(output);
        byte[] file = Encrypt(plaintext.Span, recipients);
        await output.WriteAsync(file, cancellationToken);
    }

    public static byte[] Encrypt(
        ReadOnlySpan<byte> plaintext,
        ImmutableArray<string> recipients
    )
    {
        if (recipients.IsDefaultOrEmpty)
        {
            throw new ArgumentException("No escrow recipient is configured.");
        }
        byte[] fileKey = RandomNumberGenerator.GetBytes(KeyBytes);
        try
        {
            StringBuilder header = new StringBuilder(Version).Append('\n');
            foreach (string pem in recipients)
            {
                using ECDiffieHellman recipient = Recipient(pem);
                Stanza(header, recipient, fileKey);
            }
            header.Append("---");
            byte[] mac = HeaderMac(
                fileKey,
                Encoding.ASCII.GetBytes(header.ToString())
            );
            header.Append(' ').Append(Convert.ToBase64String(mac)).Append('\n');
            byte[] headerBytes = Encoding.ASCII.GetBytes(header.ToString());
            byte[] padded = Pad(plaintext);
            byte[] file = new byte[
                headerBytes.Length + DetectionCrypto.Overhead + padded.Length
            ];
            headerBytes.CopyTo(file, 0);
            Span<byte> body = file.AsSpan(headerBytes.Length);
            RandomNumberGenerator.Fill(body[..DetectionCrypto.NonceBytes]);
            byte[] payloadKey = Derive(fileKey, PayloadLabel);
            try
            {
                using var aes = new AesGcm(
                    payloadKey,
                    DetectionCrypto.TagBytes
                );
                aes.Encrypt(
                    body[..DetectionCrypto.NonceBytes],
                    padded,
                    body.Slice(DetectionCrypto.NonceBytes, padded.Length),
                    body[(DetectionCrypto.NonceBytes + padded.Length)..],
                    headerBytes
                );
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payloadKey);
                CryptographicOperations.ZeroMemory(padded);
            }
            return file;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
        }
    }

    // The operator side: the plaintext registry for a recipient private key.
    public static byte[] Decrypt(
        ReadOnlySpan<byte> file,
        ECDiffieHellman identity
    )
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (!IsP256(identity))
        {
            throw new CryptographicException(
                "The escrow private key is not a P-256 key."
            );
        }
        (int headerEnd, int covered) = Header(file);
        ReadOnlySpan<byte> headerBytes = file[..headerEnd];
        string[] lines = Encoding
            .ASCII.GetString(headerBytes)
            .TrimEnd('\n')
            .Split('\n');
        if (
            lines.Length < 4
            || lines[0] != Version
            || !lines[^1].StartsWith(MacPrefix, StringComparison.Ordinal)
            || (lines.Length - 2) % 2 != 0
        )
        {
            throw Rejected();
        }
        byte[] recipientPoint = Point(identity);
        byte[]? opened = null;
        for (int line = 1; line < lines.Length - 1 && opened is null; line += 2)
        {
            opened = Unwrap(
                identity,
                recipientPoint,
                lines[line],
                lines[line + 1]
            );
        }
        byte[] fileKey = opened
            ?? throw new CryptographicException(
                "No escrow stanza opens with this key."
            );
        try
        {
            byte[] expected = HeaderMac(fileKey, file[..covered]);
            byte[] presented = Base64(lines[^1][MacPrefix.Length..], 32);
            if (!CryptographicOperations.FixedTimeEquals(expected, presented))
            {
                throw Rejected();
            }
            ReadOnlySpan<byte> body = file[headerEnd..];
            if (body.Length < DetectionCrypto.Overhead)
            {
                throw Rejected();
            }
            int length = body.Length - DetectionCrypto.Overhead;
            if (length < 4)
            {
                throw Rejected();
            }
            byte[] plaintext = new byte[length];
            byte[] payloadKey = Derive(fileKey, PayloadLabel);
            try
            {
                using var aes = new AesGcm(
                    payloadKey,
                    DetectionCrypto.TagBytes
                );
                aes.Decrypt(
                    body[..DetectionCrypto.NonceBytes],
                    body.Slice(DetectionCrypto.NonceBytes, length),
                    body[(DetectionCrypto.NonceBytes + length)..],
                    plaintext,
                    headerBytes
                );
                int json = BinaryPrimitives.ReadInt32BigEndian(plaintext);
                if (json < 0 || json > length - 4)
                {
                    throw Rejected();
                }
                return plaintext.AsSpan(4, json).ToArray();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payloadKey);
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
        }
    }

    private static void Stanza(
        StringBuilder header,
        ECDiffieHellman recipient,
        byte[] fileKey
    )
    {
        using var ephemeral = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        byte[] ephemeralPoint = Point(ephemeral);
        byte[] wrapKey = WrapKey(
            ephemeral,
            recipient.PublicKey,
            ephemeralPoint,
            Point(recipient)
        );
        byte[] wrapped = new byte[DetectionCrypto.Overhead + KeyBytes];
        try
        {
            RandomNumberGenerator.Fill(
                wrapped.AsSpan(0, DetectionCrypto.NonceBytes)
            );
            using var aes = new AesGcm(wrapKey, DetectionCrypto.TagBytes);
            aes.Encrypt(
                wrapped.AsSpan(0, DetectionCrypto.NonceBytes),
                fileKey,
                wrapped.AsSpan(DetectionCrypto.NonceBytes, KeyBytes),
                wrapped.AsSpan(DetectionCrypto.NonceBytes + KeyBytes)
            );
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrapKey);
        }
        header
            .Append("-> p256 ")
            .Append(Convert.ToBase64String(ephemeralPoint))
            .Append('\n')
            .Append(Convert.ToBase64String(wrapped))
            .Append('\n');
    }

    // The file key, or null when this stanza is not for the identity.
    private static byte[]? Unwrap(
        ECDiffieHellman identity,
        byte[] recipientPoint,
        string stanza,
        string body
    )
    {
        const string Prefix = "-> p256 ";
        if (!stanza.StartsWith(Prefix, StringComparison.Ordinal))
        {
            throw Rejected();
        }
        byte[] ephemeralPoint = Base64(stanza[Prefix.Length..], PointBytes);
        byte[] wrapped = Base64(body, DetectionCrypto.Overhead + KeyBytes);
        if (ephemeralPoint[0] != 4)
        {
            throw Rejected();
        }
        using ECDiffieHellman ephemeral = Import(ephemeralPoint);
        byte[] wrapKey = WrapKey(
            identity,
            ephemeral.PublicKey,
            ephemeralPoint,
            recipientPoint
        );
        byte[] fileKey = new byte[KeyBytes];
        try
        {
            using var aes = new AesGcm(wrapKey, DetectionCrypto.TagBytes);
            aes.Decrypt(
                wrapped.AsSpan(0, DetectionCrypto.NonceBytes),
                wrapped.AsSpan(DetectionCrypto.NonceBytes, KeyBytes),
                wrapped.AsSpan(DetectionCrypto.NonceBytes + KeyBytes),
                fileKey
            );
            return fileKey;
        }
        catch (AuthenticationTagMismatchException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrapKey);
        }
    }

    private static bool IsP256(ECDiffieHellman key)
    {
        if (key.KeySize != 256)
        {
            return false;
        }
        ECCurve curve = key.ExportParameters(false).Curve;
        return curve.IsNamed
            && (
                curve.Oid.Value == P256Oid
                || curve.Oid.FriendlyName
                    is "nistP256"
                        or "ECDSA_P256"
                        or "secp256r1"
            );
    }

    // An off-curve or malformed point is a rejected file. Windows CNG reports
    // an invalid point as PlatformNotSupportedException.
    private static ECDiffieHellman Import(byte[] point)
    {
        try
        {
            return ECDiffieHellman.Create(
                new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint { X = point[1..33], Y = point[33..] },
                }
            );
        }
        catch (Exception exception)
            when (exception
                    is CryptographicException
                        or PlatformNotSupportedException
            )
        {
            throw Rejected();
        }
    }

    // The length-prefixed payload plaintext with random padding.
    private static byte[] Pad(ReadOnlySpan<byte> plaintext)
    {
        const int Cap = DecoyRegistryCipher.MaximumPlaintextBytes;
        int size =
            plaintext.Length <= Cap - 4
                ? DecoyRegistryCipher.BucketOf(plaintext.Length)
                : checked((plaintext.Length + 4 + Cap - 1) / Cap * Cap);
        byte[] padded = new byte[size];
        BinaryPrimitives.WriteInt32BigEndian(padded, plaintext.Length);
        plaintext.CopyTo(padded.AsSpan(4));
        RandomNumberGenerator.Fill(padded.AsSpan(4 + plaintext.Length));
        return padded;
    }

    private static byte[] WrapKey(
        ECDiffieHellman own,
        ECDiffieHellmanPublicKey other,
        byte[] ephemeralPoint,
        byte[] recipientPoint
    )
    {
        byte[] shared = own.DeriveRawSecretAgreement(other);
        try
        {
            byte[] info =
            [
                .. Encoding.ASCII.GetBytes(StanzaLabel),
                .. ephemeralPoint,
                .. recipientPoint,
            ];
            return HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                shared,
                KeyBytes,
                [],
                info
            );
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
        }
    }

    private static byte[] HeaderMac(byte[] fileKey, ReadOnlySpan<byte> header)
    {
        byte[] key = Derive(fileKey, HeaderLabel);
        try
        {
            return HMACSHA256.HashData(key, header);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static byte[] Derive(byte[] fileKey, string label) =>
        HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            fileKey,
            KeyBytes,
            [],
            Encoding.ASCII.GetBytes(label)
        );

    private static byte[] Point(ECDiffieHellman key)
    {
        ECParameters parameters = key.ExportParameters(false);
        return [4, .. parameters.Q.X!, .. parameters.Q.Y!];
    }

    // The offset just past the MAC line, and the length the MAC covers
    // (the header through "---"). The header is printable ASCII lines.
    private static (int End, int Covered) Header(ReadOnlySpan<byte> file)
    {
        int mac = file.IndexOf("\n--- "u8);
        int end = mac < 0 ? -1 : file[(mac + 1)..].IndexOf((byte)'\n');
        if (end < 0)
        {
            throw Rejected();
        }
        int headerEnd = mac + 1 + end + 1;
        foreach (byte value in file[..headerEnd])
        {
            if (value != (byte)'\n' && value is < 0x20 or > 0x7e)
            {
                throw Rejected();
            }
        }
        return (headerEnd, mac + 4);
    }

    private static byte[] Base64(string value, int length)
    {
        byte[] bytes = new byte[length];
        if (
            !Convert.TryFromBase64String(value, bytes, out int written)
            || written != length
        )
        {
            throw Rejected();
        }
        return bytes;
    }

    private static CryptographicException Rejected() =>
        new("The escrow file is rejected.");
}
