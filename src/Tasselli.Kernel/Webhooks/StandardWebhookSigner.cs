using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Kernel.Webhooks;

/// <summary>The outcome of a Standard Webhooks signature check. Only Valid accepts the message.</summary>
public enum WebhookVerification
{
    /// <summary>A v1 signature matched one of the keys and the timestamp is within the tolerance.</summary>
    Valid = 0,

    /// <summary>The id, the timestamp or the signature header is absent or empty.</summary>
    MissingHeader = 1,

    /// <summary>The id is over 256 characters or one that Sign refuses, the timestamp is not plain digits, or the signature header is over 8 KiB or has more than 16 entries.</summary>
    Malformed = 2,

    /// <summary>No v1 signature matched any key.</summary>
    NoMatch = 3,

    /// <summary>A signature matched, but the timestamp is further from now than the tolerance, in either direction: an authenticated message sent again or held back.</summary>
    OutsideTolerance = 4,
}

/// <summary>
/// Standard Webhooks signing and verification, version v1 (HMAC-SHA256). A signature is "v1," and the base64
/// HMAC of id, ".", the unix timestamp in seconds, "." and the body, so the id and the timestamp cannot be
/// replayed with another message. Nothing here logs.
/// </summary>
public static class StandardWebhookSigner
{
    /// <summary>The prefix of a secret: "whsec_" and the base64 of the key.</summary>
    public const string SecretPrefix = "whsec_";

    /// <summary>The shortest key TryParseSecret accepts, in bytes: 24, the Standard Webhooks minimum.</summary>
    public const int MinimumSecretBytes = 24;

    /// <summary>The longest key TryParseSecret accepts, in bytes: 64, the Standard Webhooks maximum.</summary>
    public const int MaximumSecretBytes = 64;

    /// <summary>The key length GenerateSecret uses, in bytes.</summary>
    public const int GeneratedSecretBytes = 32;

    /// <summary>The most keys that sign one message, so a secret can be rotated without a gap.</summary>
    public const int MaximumSecrets = 3;

    private const int MaximumIdLength = 256;

    // The times of ten digits.
    private const long FirstTimestamp = 1_000_000_000;
    private const long LastTimestamp = 9_999_999_999;
    private const int MaximumHeaderBytes = 8192;
    private const int MaximumEntries = 16;

    /// <summary>Five minutes, the tolerance the Standard Webhooks specification recommends.</summary>
    public static readonly TimeSpan DefaultTolerance = TimeSpan.FromMinutes(5);

    private static readonly TimeSpan MinimumTolerance = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan MaximumTolerance = TimeSpan.FromHours(1);

    /// <summary>Reads the key of a "whsec_" secret: the base64 of 24 to 64 bytes, the range the Standard Webhooks specification gives. Returns false, with an empty key, for anything else.</summary>
    /// <param name="secret">The secret, "whsec_" and base64.</param>
    /// <param name="key">The decoded key, or an empty array when the secret is refused.</param>
    /// <returns>Whether the secret is well formed and long enough.</returns>
    public static bool TryParseSecret(string? secret, out byte[] key) =>
        TryParseSecret(secret, MinimumSecretBytes, MaximumSecretBytes, out key);

    // The detection sink keeps its own range: at least 32 bytes, no maximum.
    internal static bool TryParseSecret(
        string? secret,
        int minimumBytes,
        int maximumBytes,
        out byte[] key
    )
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
        try
        {
            if (
                !Convert.TryFromBase64Chars(encoded, buffer, out int written)
                || written < minimumBytes
                || written > maximumBytes
            )
            {
                return false;
            }
            key = buffer[..written];
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>A new "whsec_" secret of 32 random bytes. Give it to the receiver once and store it as a secret.</summary>
    /// <returns>The secret.</returns>
    public static string GenerateSecret() =>
        SecretPrefix
        + Convert.ToBase64String(
            RandomNumberGenerator.GetBytes(GeneratedSecretBytes)
        );

    /// <summary>"v1," and the base64 HMAC-SHA256 of id, ".", timestamp, "." and body under one key. Any key length but zero works here; TryParseSecret enforces 24 to 64 bytes. Throws ArgumentException for an empty key, and for an id with a part after a dot that reads as a unix time, 1000000000 to 9999999999.</summary>
    /// <param name="key">The signing key.</param>
    /// <param name="id">The webhook-id value.</param>
    /// <param name="timestamp">The webhook-timestamp value, unix seconds.</param>
    /// <param name="body">The exact bytes sent as the body.</param>
    /// <returns>One signature entry.</returns>
    public static string Sign(
        ReadOnlySpan<byte> key,
        string id,
        long timestamp,
        ReadOnlySpan<byte> body
    )
    {
        ArgumentNullException.ThrowIfNull(id);
        if (HoldsTimestamp(id))
        {
            throw new ArgumentException(
                "A part of a webhook id after a dot is not a unix time.",
                nameof(id)
            );
        }
        if (key.IsEmpty)
        {
            throw new ArgumentException(
                "A webhook signing key is not empty.",
                nameof(key)
            );
        }
        Span<byte> mac = stackalloc byte[SHA256.HashSizeInBytes];
        Mac(key, id, timestamp, body, mac);
        return "v1," + Convert.ToBase64String(mac);
    }

    /// <summary>The webhook-signature value: one signature per key, in order, separated by spaces. Throws ArgumentException for no key, an empty key or more than 3, and for an id that Sign refuses.</summary>
    /// <param name="keys">1 to 3 signing keys.</param>
    /// <param name="id">The webhook-id value.</param>
    /// <param name="timestamp">The webhook-timestamp value, unix seconds.</param>
    /// <param name="body">The exact bytes sent as the body.</param>
    /// <returns>The header value.</returns>
    public static string SignatureHeader(
        IReadOnlyList<byte[]> keys,
        string id,
        long timestamp,
        ReadOnlySpan<byte> body
    )
    {
        CheckKeys(keys);
        ArgumentNullException.ThrowIfNull(id);
        string[] signatures = new string[keys.Count];
        for (int index = 0; index < keys.Count; index++)
        {
            signatures[index] = Sign(keys[index], id, timestamp, body);
        }
        return string.Join(' ', signatures);
    }

    /// <summary>
    /// Checks a received message. The MAC is computed and compared in constant time before the timestamp is
    /// judged, so OutsideTolerance is reported only for an authenticated message. Entries of another version,
    /// such as v1a, are skipped. The whole body is hashed: bound its size before reading it. Throws
    /// ArgumentException for no key, an empty key or more than 3, and ArgumentOutOfRangeException for a
    /// tolerance outside 1 second to 1 hour.
    /// </summary>
    /// <param name="keys">1 to 3 keys; a signature under any of them matches.</param>
    /// <param name="id">The webhook-id header.</param>
    /// <param name="timestamp">The webhook-timestamp header, unix seconds as plain digits.</param>
    /// <param name="body">The exact bytes received as the body.</param>
    /// <param name="signatureHeader">The webhook-signature header.</param>
    /// <param name="now">The current time.</param>
    /// <param name="tolerance">How far the timestamp may be from now, in either direction, counted in whole seconds: a fraction is dropped.</param>
    /// <returns>Valid, or the reason the message is refused.</returns>
    public static WebhookVerification Verify(
        IReadOnlyList<byte[]> keys,
        string? id,
        string? timestamp,
        ReadOnlySpan<byte> body,
        string? signatureHeader,
        DateTimeOffset now,
        TimeSpan tolerance
    )
    {
        CheckKeys(keys);
        if (tolerance < MinimumTolerance || tolerance > MaximumTolerance)
        {
            throw new ArgumentOutOfRangeException(
                nameof(tolerance),
                "The tolerance is 1 second to 1 hour."
            );
        }
        if (
            string.IsNullOrEmpty(id)
            || string.IsNullOrEmpty(timestamp)
            || string.IsNullOrEmpty(signatureHeader)
        )
        {
            return WebhookVerification.MissingHeader;
        }
        if (
            id.Length > MaximumIdLength
            || HoldsTimestamp(id)
            || !long.TryParse(
                timestamp,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out long seconds
            )
            || Encoding.UTF8.GetByteCount(signatureHeader) > MaximumHeaderBytes
        )
        {
            return WebhookVerification.Malformed;
        }
        string[] entries = signatureHeader.Split(
            ' ',
            StringSplitOptions.RemoveEmptyEntries
        );
        if (entries.Length > MaximumEntries)
        {
            return WebhookVerification.Malformed;
        }

        const int size = SHA256.HashSizeInBytes;
        Span<byte> macs = stackalloc byte[MaximumSecrets * size];
        for (int index = 0; index < keys.Count; index++)
        {
            Mac(keys[index], id, seconds, body, macs.Slice(index * size, size));
        }
        bool matched = false;
        Span<byte> candidate = stackalloc byte[size];
        foreach (string entry in entries)
        {
            int comma = entry.IndexOf(',', StringComparison.Ordinal);
            if (
                comma < 0
                || entry.AsSpan(0, comma) is not "v1"
                || !Convert.TryFromBase64Chars(
                    entry.AsSpan(comma + 1),
                    candidate,
                    out int written
                )
            )
            {
                continue;
            }
            for (int index = 0; index < keys.Count; index++)
            {
                matched |= CryptographicOperations.FixedTimeEquals(
                    macs.Slice(index * size, size),
                    candidate[..written]
                );
            }
        }
        if (!matched)
        {
            return WebhookVerification.NoMatch;
        }

        long current = now.ToUnixTimeSeconds();
        long window = (long)tolerance.TotalSeconds;
        return seconds > current + window || seconds < current - window
            ? WebhookVerification.OutsideTolerance
            : WebhookVerification.Valid;
    }

    /// <summary>
    /// Whether a part of the id after a dot reads as a time of the years 2001
    /// to 2286. No id holds one, so a signed text has one reading only.
    /// </summary>
    internal static bool HoldsTimestamp(string id)
    {
        int dot = id.IndexOf('.', StringComparison.Ordinal);
        if (dot < 0)
        {
            return false;
        }
        ReadOnlySpan<char> rest = id.AsSpan(dot + 1);
        foreach (Range part in rest.Split('.'))
        {
            if (
                long.TryParse(
                    rest[part],
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out long seconds
                ) && seconds is >= FirstTimestamp and <= LastTimestamp
            )
            {
                return true;
            }
        }
        return false;
    }

    private static void CheckKeys(IReadOnlyList<byte[]> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        // An empty key would verify a forged message, so a receiver whose
        // TryParseSecret failed must not get this far.
        if (
            keys.Count is 0 or > MaximumSecrets
            || keys.Any(key => key is null || key.Length == 0)
        )
        {
            throw new ArgumentException(
                "Webhook signing takes 1 to 3 non-empty keys.",
                nameof(keys)
            );
        }
    }

    private static void Mac(
        ReadOnlySpan<byte> key,
        string id,
        long timestamp,
        ReadOnlySpan<byte> body,
        Span<byte> destination
    ) =>
        WebhookMac.Compute(
            HashAlgorithmName.SHA256,
            key,
            id + "." + timestamp.ToString(CultureInfo.InvariantCulture) + ".",
            body,
            destination
        );
}
