using System.Security.Cryptography;
using System.Text;

namespace Fabricators.Detection.AspNetCore;

// Standard Webhooks signing, v1 (HMAC-SHA256): the signature of a message is
// base64(HMAC(key, id + "." + timestamp + "." + body)) behind "v1,", and the
// webhook-signature header holds one such value per active secret, separated
// by spaces. The timestamp (unix seconds) is part of the signed content, so a
// signature cannot be replayed with another one.
internal static class WebhookSigning
{
    public const string SecretPrefix = "whsec_";
    public const int MinimumSecretBytes = 32;
    public const int MaximumSecrets = 3;

    // The key of a "whsec_" secret: the base64 decoding of the rest.
    public static bool TryParseSecret(string? secret, out byte[] key)
    {
        key = [];
        if (
            secret is null
            || !secret.StartsWith(SecretPrefix, StringComparison.Ordinal)
        )
        {
            return false;
        }
        ReadOnlySpan<char> encoded = secret.AsSpan(SecretPrefix.Length);
        byte[] buffer = new byte[encoded.Length];
        if (
            !Convert.TryFromBase64Chars(encoded, buffer, out int written)
            || written < MinimumSecretBytes
        )
        {
            return false;
        }
        key = buffer[..written];
        return true;
    }

    // "v1,<base64>" for one key. Any key length works here; the options
    // check enforces the 32 byte minimum of the registered secrets.
    public static string Sign(
        ReadOnlySpan<byte> key,
        string id,
        long timestamp,
        ReadOnlySpan<byte> body
    ) => "v1," + Convert.ToBase64String(Mac(key, id, timestamp, body));

    // The header value for every active secret.
    public static string Header(
        IEnumerable<byte[]> keys,
        string id,
        long timestamp,
        ReadOnlySpan<byte> body
    )
    {
        List<string> signatures = [];
        foreach (byte[] key in keys)
        {
            signatures.Add(Sign(key, id, timestamp, body));
        }
        return string.Join(' ', signatures);
    }

    // The receiver side: true when the timestamp is within tolerance and any
    // v1 signature of the header matches any key. Every candidate is compared
    // in constant time and none is skipped after a match.
    public static bool Verify(
        IEnumerable<byte[]> keys,
        string id,
        string timestampHeader,
        ReadOnlySpan<byte> body,
        string signatureHeader,
        DateTimeOffset now,
        TimeSpan tolerance
    )
    {
        if (
            !long.TryParse(
                timestampHeader,
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out long timestamp
            )
            || Math.Abs(now.ToUnixTimeSeconds() - timestamp)
                > tolerance.TotalSeconds
        )
        {
            return false;
        }
        List<byte[]> candidates = [];
        foreach (
            string token in signatureHeader.Split(
                ' ',
                StringSplitOptions.RemoveEmptyEntries
            )
        )
        {
            if (!token.StartsWith("v1,", StringComparison.Ordinal))
            {
                continue;
            }
            byte[] decoded = new byte[token.Length];
            if (
                Convert.TryFromBase64Chars(
                    token.AsSpan(3),
                    decoded,
                    out int written
                )
                && written == SHA256.HashSizeInBytes
            )
            {
                candidates.Add(decoded[..written]);
            }
        }
        bool match = false;
        foreach (byte[] key in keys)
        {
            byte[] expected = Mac(key, id, timestamp, body);
            foreach (byte[] candidate in candidates)
            {
                match |= CryptographicOperations.FixedTimeEquals(
                    expected,
                    candidate
                );
            }
        }
        return match;
    }

    private static byte[] Mac(
        ReadOnlySpan<byte> key,
        string id,
        long timestamp,
        ReadOnlySpan<byte> body
    )
    {
        byte[] prefix = Encoding.UTF8.GetBytes(
            id
                + "."
                + timestamp.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                )
                + "."
        );
        byte[] content = new byte[prefix.Length + body.Length];
        prefix.CopyTo(content, 0);
        body.CopyTo(content.AsSpan(prefix.Length));
        return HMACSHA256.HashData(key, content);
    }
}
