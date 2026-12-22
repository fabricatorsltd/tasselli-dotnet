using System.Buffers.Text;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Authentication;

internal enum DeviceKeyMessagePurpose
{
    Enroll,
    StepUp,
    Action,
    Login,
}

// The signed message of a device key (RFC 0006): nine ASCII lines, each
// ending in LF, in a fixed order.
internal static class DeviceKeyMessage
{
    internal const string Version = "tasselli-device-key/1";

    internal static bool ValidClient(string? value) =>
        value is { Length: >= 1 and <= 128 }
        && value.All(item =>
            char.IsAsciiLetterOrDigit(item) || item is '.' or '_' or '-'
        );

    // The line 5 value: the binding the client holds, hashed under a purpose
    // prefix so it is useful for nothing else.
    internal static string BindingHash(string binding) =>
        AuthenticationRules.Hash("device-key-binding:" + binding);

    // keyId is null for Enroll; action and confirmation are set exactly for
    // Action. Throws ArgumentException for a value that cannot be a line.
    internal static byte[] Write(
        DeviceKeyMessagePurpose purpose,
        string clientId,
        string? keyId,
        string binding,
        string challengeId,
        DateTimeOffset expiresAt,
        string? action,
        string? confirmation
    )
    {
        if (!ValidClient(clientId))
        {
            throw new ArgumentException(
                "The client id is not plain ASCII.",
                nameof(clientId)
            );
        }
        bool enroll = purpose == DeviceKeyMessagePurpose.Enroll;
        bool hasKey = keyId is not null;
        if (enroll == hasKey)
        {
            throw new ArgumentException(
                "Only an enroll message has no key id.",
                nameof(keyId)
            );
        }
        if (keyId is not null && !Token(keyId, 43))
        {
            throw new ArgumentException(
                "The key id is invalid.",
                nameof(keyId)
            );
        }
        if (string.IsNullOrEmpty(binding))
        {
            throw new ArgumentException(
                "The binding is required.",
                nameof(binding)
            );
        }
        if (!Token(challengeId, 43))
        {
            throw new ArgumentException(
                "The challenge id is invalid.",
                nameof(challengeId)
            );
        }
        bool bound = purpose == DeviceKeyMessagePurpose.Action;
        bool named = action is not null;
        bool confirmed = confirmation is not null;
        if (
            bound != named
            || bound != confirmed
            || action is not null && !ValidAction(action)
            || confirmation is not null && !Token(confirmation, 22)
        )
        {
            throw new ArgumentException(
                "An action message names its action and confirmation; the others do not."
            );
        }
        string text =
            Version
            + "\npurpose:"
            + Name(purpose)
            + "\nclient:"
            + clientId
            + "\nkey:"
            + (keyId ?? "-")
            + "\nbinding:"
            + BindingHash(binding)
            + "\nchallenge:"
            + challengeId
            + "\nexpires:"
            + expiresAt.UtcDateTime.ToString(
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture
            )
            + "\naction:"
            + (action ?? "-")
            + "\nconfirmation:"
            + (confirmation ?? "-")
            + "\n";
        return Encoding.ASCII.GetBytes(text);
    }

    internal static string Name(DeviceKeyMessagePurpose purpose) =>
        purpose switch
        {
            DeviceKeyMessagePurpose.Enroll => "enroll",
            DeviceKeyMessagePurpose.StepUp => "step-up",
            DeviceKeyMessagePurpose.Action => "action",
            DeviceKeyMessagePurpose.Login => "login",
            _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
        };

    // An RFC 0001 action: 1 to 64 characters of [a-z0-9.-].
    internal static bool ValidAction(string value) =>
        value is { Length: >= 1 and <= 64 }
        && value.All(item =>
            item is >= 'a' and <= 'z' or >= '0' and <= '9' or '.' or '-'
        );

    internal static bool Token(string value, int length) =>
        value.Length == length
        && value.All(item =>
            char.IsAsciiLetterOrDigit(item) || item is '-' or '_'
        );
}

// The P-256 public key and ES256 signature encodings of a device key: strict,
// so one key has one id and one signature has one accepted byte form.
internal static class DeviceKeyEncoding
{
    internal const int PublicKeyLength = 91;

    private const int PointOffset = 26;

    // SubjectPublicKeyInfo of id-ecPublicKey over prime256v1, up to the
    // uncompressed point marker 04.
    private static readonly byte[] Header = Convert.FromHexString(
        "3059301306072a8648ce3d020106082a8648ce3d030107034200"
    );

    private static readonly BigInteger Prime = Parse(
        "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"
    );

    private static readonly BigInteger CurveB = Parse(
        "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"
    );

    private static readonly BigInteger Order = Parse(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"
    );

    // The canonical unpadded base64url form only: a text that decodes and
    // encodes back to something else is refused.
    internal static bool TryDecode(
        string? text,
        int maximumBytes,
        out byte[] bytes
    )
    {
        bytes = [];
        if (
            string.IsNullOrEmpty(text)
            || text.Length > Base64Url.GetEncodedLength(maximumBytes)
            || !text.All(item =>
                char.IsAsciiLetterOrDigit(item) || item is '-' or '_'
            )
        )
        {
            return false;
        }
        byte[] buffer = new byte[maximumBytes];
        int written;
        try
        {
            if (!Base64Url.TryDecodeFromChars(text, buffer, out written))
            {
                return false;
            }
        }
        catch (FormatException)
        {
            return false;
        }
        if (Base64Url.EncodeToString(buffer.AsSpan(0, written)) != text)
        {
            return false;
        }
        bytes = buffer[..written];
        return true;
    }

    // The 91-byte SPKI of a point on the curve: the fixed header, 04, X, Y.
    // Compressed points, other curves and other parameter encodings are not
    // accepted, so one key has exactly one text.
    internal static bool TryParsePublicKey(string? text, out byte[] spki)
    {
        spki = [];
        if (
            !TryDecode(text, PublicKeyLength, out byte[] bytes)
            || bytes.Length != PublicKeyLength
            || !bytes.AsSpan(0, Header.Length).SequenceEqual(Header)
        )
        {
            return false;
        }
        BigInteger x = new(bytes.AsSpan(PointOffset + 1, 32), true, true);
        BigInteger y = new(bytes.AsSpan(PointOffset + 33, 32), true, true);
        if (
            bytes[PointOffset] != 0x04
            || x >= Prime
            || y >= Prime
            || BigInteger.ModPow(y, 2, Prime)
                != (BigInteger.ModPow(x, 3, Prime) - 3 * x + CurveB).Mod(Prime)
        )
        {
            return false;
        }
        spki = bytes;
        return true;
    }

    // The unpadded base64url SHA-256 of the SPKI: 43 characters.
    internal static string KeyId(ReadOnlySpan<byte> spki) =>
        Base64Url.EncodeToString(SHA256.HashData(spki));

    // ASN.1 DER SEQUENCE { INTEGER r, INTEGER s } of 8 to 72 bytes: short
    // form lengths that consume every byte, positive integers in minimal
    // form of 1 to 32 value bytes, each in [1, n - 1]. A high s is accepted.
    internal static bool TryParseSignature(string? text, out byte[] der)
    {
        der = [];
        if (!TryDecode(text, 72, out byte[] bytes) || !StrictDer(bytes))
        {
            return false;
        }
        der = bytes;
        return true;
    }

    internal static bool Verify(
        ReadOnlySpan<byte> spki,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> der
    )
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(spki, out _);
            return key.VerifyData(
                message,
                der,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence
            );
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool StrictDer(byte[] bytes)
    {
        if (
            bytes.Length is < 8 or > 72
            || bytes[0] != 0x30
            || bytes[1] >= 0x80
            || bytes[1] != bytes.Length - 2
        )
        {
            return false;
        }
        int offset = 2;
        return Integer(bytes, ref offset)
            && Integer(bytes, ref offset)
            && offset == bytes.Length;
    }

    private static bool Integer(byte[] bytes, ref int offset)
    {
        if (
            offset + 2 > bytes.Length
            || bytes[offset] != 0x02
            || bytes[offset + 1] is 0 or >= 0x80
        )
        {
            return false;
        }
        int length = bytes[offset + 1];
        int start = offset + 2;
        if (start + length > bytes.Length || length > 33)
        {
            return false;
        }
        ReadOnlySpan<byte> value = bytes.AsSpan(start, length);
        if (
            // Positive, and minimal: no leading zero unless the next byte
            // has its high bit set.
            (value[0] & 0x80) != 0
            || length > 1 && value[0] == 0 && (value[1] & 0x80) == 0
            || length == 33 && value[0] != 0
        )
        {
            return false;
        }
        BigInteger number = new(value, true, true);
        if (number.IsZero || number >= Order)
        {
            return false;
        }
        offset = start + length;
        return true;
    }

    private static BigInteger Parse(string hex) =>
        new(Convert.FromHexString(hex), true, true);

    private static BigInteger Mod(this BigInteger value, BigInteger modulus)
    {
        BigInteger result = value % modulus;
        return result.Sign < 0 ? result + modulus : result;
    }
}
