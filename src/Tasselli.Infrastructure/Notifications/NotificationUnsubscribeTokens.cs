using System.Buffers.Binary;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Notifications;

namespace Tasselli.Infrastructure.Notifications;

// The one-click unsubscribe token (NT 9.6): "u1." + base64url(payload) + "."
// + base64url(HMAC-SHA256(key, "u1." + base64url(payload))). The payload is
// the key id (1 byte), the store index (2 bytes), the target id (16 bytes)
// and the issue time in Unix seconds (7 bytes), all big-endian: 26 bytes,
// 82 characters in all. No subject, address, scope or type.
internal static class NotificationUnsubscribeTokens
{
    public const string Prefix = "u1.";
    public const int PayloadBytes = 26;
    public const int Length = 82;

    private const int PayloadChars = 35;
    private const int SignatureChars = 43;
    private const int SignatureBytes = 32;

    public static string Issue(
        NotificationUnsubscribeKey key,
        short index,
        Guid target,
        long issuedSeconds
    )
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        ArgumentOutOfRangeException.ThrowIfNegative(issuedSeconds);
        Span<byte> payload = stackalloc byte[PayloadBytes];
        payload[0] = key.Id;
        BinaryPrimitives.WriteInt16BigEndian(payload[1..], index);
        if (!target.TryWriteBytes(payload[3..19], bigEndian: true, out _))
        {
            throw new InvalidOperationException("Target id not written.");
        }
        Span<byte> issued = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(issued, issuedSeconds);
        issued[1..].CopyTo(payload[19..]);
        string signed = Prefix + Base64Url.EncodeToString(payload);
        return signed
            + "."
            + Base64Url.EncodeToString(Sign(key, signed));
    }

    // True only for a token in canonical form, signed by one of the keys.
    // Every refusal looks the same to the caller.
    public static bool TryRead(
        string? token,
        IList<NotificationUnsubscribeKey> keys,
        out Claims claims
    )
    {
        claims = default;
        if (
            token is not { Length: Length }
            || !token.StartsWith(Prefix, StringComparison.Ordinal)
            || token[Prefix.Length + PayloadChars] != '.'
        )
        {
            return false;
        }
        string signed = token[..(Prefix.Length + PayloadChars)];
        ReadOnlySpan<char> payloadText = signed.AsSpan(Prefix.Length);
        ReadOnlySpan<char> signatureText = token.AsSpan(
            Prefix.Length + PayloadChars + 1
        );
        Span<byte> payload = stackalloc byte[PayloadBytes];
        Span<byte> signature = stackalloc byte[SignatureBytes];
        if (
            !Canonical(payloadText, payload)
            || signatureText.Length != SignatureChars
            || !Canonical(signatureText, signature)
        )
        {
            return false;
        }
        byte id = payload[0];
        NotificationUnsubscribeKey? key = keys.FirstOrDefault(item =>
            item.Id == id
        );
        if (
            key is null
            || !CryptographicOperations.FixedTimeEquals(
                Sign(key, signed),
                signature
            )
        )
        {
            return false;
        }
        short index = BinaryPrimitives.ReadInt16BigEndian(payload[1..]);
        Span<byte> issued = stackalloc byte[8];
        payload[19..].CopyTo(issued[1..]);
        if (index < 0)
        {
            return false;
        }
        claims = new(
            id,
            index,
            new Guid(payload[3..19], bigEndian: true),
            BinaryPrimitives.ReadInt64BigEndian(issued)
        );
        return true;
    }

    private static byte[] Sign(NotificationUnsubscribeKey key, string signed) =>
        HMACSHA256.HashData(
            key.Secret.AsSpan(),
            Encoding.ASCII.GetBytes(signed)
        );

    // Decodes exactly the expected bytes and re-encodes them, so unused
    // trailing bits or another spelling of the same bytes are refused.
    private static bool Canonical(ReadOnlySpan<char> text, Span<byte> bytes)
    {
        foreach (char character in text)
        {
            if (
                !char.IsAsciiLetterOrDigit(character)
                && character is not ('-' or '_')
            )
            {
                return false;
            }
        }
        try
        {
            if (
                !Base64Url.TryDecodeFromChars(text, bytes, out int written)
                || written != bytes.Length
            )
            {
                return false;
            }
        }
        catch (FormatException)
        {
            // Bits left over in the last character.
            return false;
        }
        Span<char> again = stackalloc char[text.Length];
        return Base64Url.TryEncodeToChars(bytes, again, out int length)
            && again[..length].SequenceEqual(text);
    }

    internal readonly record struct Claims(
        byte KeyId,
        short Index,
        Guid Target,
        long IssuedSeconds
    );
}
