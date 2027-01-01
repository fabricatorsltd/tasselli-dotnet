using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Tasselli.Push;

// RFC 8291 over the aes128gcm coding of RFC 8188, always in one record.
internal static class WebPushEncryption
{
    // A service must take 4096 bytes: the header, the delimiter and the tag
    // leave this much.
    public const int LongestPlaintext =
        RecordSize - HeaderLength - DelimiterLength - TagLength;

    private const int RecordSize = 4096;
    private const int SaltLength = 16;
    private const int PointLength = 65;
    private const int HeaderLength = SaltLength + 4 + 1 + PointLength;
    private const int DelimiterLength = 1;
    private const int TagLength = 16;
    private const int PaddingStep = 256;

    private static ReadOnlySpan<byte> KeyInfo => "WebPush: info\0"u8;
    private static ReadOnlySpan<byte> ContentKeyInfo =>
        "Content-Encoding: aes128gcm\0"u8;
    private static ReadOnlySpan<byte> NonceInfo =>
        "Content-Encoding: nonce\0"u8;

    // A new key pair and salt each time, so no content key is used twice.
    public static byte[] Encrypt(
        ReadOnlySpan<byte> plaintext,
        byte[] browserKey,
        byte[] auth
    )
    {
        using var sender = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        return Encrypt(
            plaintext,
            browserKey,
            auth,
            sender,
            RandomNumberGenerator.GetBytes(SaltLength),
            Padding(plaintext.Length)
        );
    }

    public static byte[] Encrypt(
        ReadOnlySpan<byte> plaintext,
        byte[] browserKey,
        byte[] auth,
        ECDiffieHellman sender,
        byte[] salt,
        int padding
    )
    {
        byte[] senderKey = PushKeys.Point(sender.ExportParameters(false));
        byte[] record = new byte[plaintext.Length + DelimiterLength + padding];
        plaintext.CopyTo(record);
        // This value says that it is the last record.
        record[plaintext.Length] = 2;

        byte[] body = new byte[HeaderLength + record.Length + TagLength];
        salt.CopyTo(body, 0);
        BinaryPrimitives.WriteUInt32BigEndian(
            body.AsSpan(SaltLength),
            RecordSize
        );
        body[SaltLength + 4] = PointLength;
        senderKey.CopyTo(body, SaltLength + 5);

        using ECDiffieHellman browser = PushKeys.BrowserKey(browserKey)
            ?? throw new CryptographicException("The browser key is invalid.");
        using ECDiffieHellmanPublicKey browserPublic = browser.PublicKey;
        byte[] shared = sender.DeriveRawSecretAgreement(browserPublic);
        byte[] input = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            shared,
            32,
            auth,
            [.. KeyInfo, .. browserKey, .. senderKey]
        );
        byte[] key = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            input,
            16,
            salt,
            ContentKeyInfo.ToArray()
        );
        byte[] nonce = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            input,
            12,
            salt,
            NonceInfo.ToArray()
        );
        using (var aes = new AesGcm(key, TagLength))
        {
            aes.Encrypt(
                nonce,
                record,
                body.AsSpan(HeaderLength, record.Length),
                body.AsSpan(HeaderLength + record.Length)
            );
        }
        CryptographicOperations.ZeroMemory(shared);
        CryptographicOperations.ZeroMemory(input);
        CryptographicOperations.ZeroMemory(key);
        return body;
    }

    // Up to the next step, so that the length tells only its step.
    private static int Padding(int length)
    {
        int used = length + DelimiterLength;
        int steps = (used + PaddingStep - 1) / PaddingStep;
        return Math.Min(steps * PaddingStep, LongestPlaintext + DelimiterLength)
            - used;
    }
}
