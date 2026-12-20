using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Kernel.Webhooks;

namespace Tasselli.Webhooks;

// The outcome of the check of one inbound request: the verification, and for
// a valid one the message id (null when the scheme carries none) and the
// signed timestamp (null when the scheme signs none).
internal readonly record struct WebhookReceiverCheck(
    WebhookVerification Verification,
    string? Id,
    long? Timestamp
);

// Verifies an inbound request against a scheme. As in StandardWebhookSigner,
// the MAC is computed once per key and compared in constant time before the
// timestamp is judged, so OutsideTolerance is reported only for an
// authenticated request. Nothing here logs or throws on input.
internal static class WebhookReceiverVerifier
{
    public const string IdHeader = "webhook-id";
    public const string TimestampHeader = "webhook-timestamp";
    public const string SignatureHeader = "webhook-signature";

    private const int MaximumHeaderBytes = 8192;
    private const int MaximumPairs = 16;

    // header returns the single value of a header, or null when it is absent;
    // the caller refuses a repeated header before calling.
    public static WebhookReceiverCheck Verify(
        WebhookScheme scheme,
        IReadOnlyList<byte[]> keys,
        Func<string, string?> header,
        ReadOnlySpan<byte> body,
        DateTimeOffset now,
        TimeSpan tolerance
    )
    {
        ArgumentNullException.ThrowIfNull(scheme);
        ArgumentNullException.ThrowIfNull(header);
        if (scheme.HmacSettings is not { } hmac)
        {
            return VerifyStandard(keys, header, body, now, tolerance);
        }
        return VerifyHmac(hmac, keys, header, body, now, tolerance);
    }

    private static WebhookReceiverCheck VerifyStandard(
        IReadOnlyList<byte[]> keys,
        Func<string, string?> header,
        ReadOnlySpan<byte> body,
        DateTimeOffset now,
        TimeSpan tolerance
    )
    {
        string? id = header(IdHeader);
        string? timestamp = header(TimestampHeader);
        // The receipt keeps the id as ASCII; anything else is refused before
        // the MAC, as the signer refuses an id over 256 characters.
        if (!string.IsNullOrEmpty(id) && !WebhookReceiverText.IsId(id))
        {
            return new(WebhookVerification.Malformed, null, null);
        }
        WebhookVerification verification = StandardWebhookSigner.Verify(
            keys,
            id,
            timestamp,
            body,
            header(SignatureHeader),
            now,
            tolerance
        );
        return verification == WebhookVerification.Valid
            ? new(
                verification,
                id,
                long.Parse(
                    timestamp!,
                    NumberStyles.None,
                    CultureInfo.InvariantCulture
                )
            )
            : new(verification, null, null);
    }

    private static WebhookReceiverCheck VerifyHmac(
        HmacWebhookScheme scheme,
        IReadOnlyList<byte[]> keys,
        Func<string, string?> header,
        ReadOnlySpan<byte> body,
        DateTimeOffset now,
        TimeSpan tolerance
    )
    {
        CheckKeys(keys);
        if (
            tolerance < TimeSpan.FromSeconds(1)
            || tolerance > TimeSpan.FromHours(1)
        )
        {
            throw new ArgumentOutOfRangeException(
                nameof(tolerance),
                "The tolerance is 1 second to 1 hour."
            );
        }
        string? signatureValue = header(scheme.SignatureHeader);
        if (string.IsNullOrEmpty(signatureValue))
        {
            return Refused(WebhookVerification.MissingHeader);
        }
        if (Encoding.UTF8.GetByteCount(signatureValue) > MaximumHeaderBytes)
        {
            return Refused(WebhookVerification.Malformed);
        }

        List<string> signatures = [];
        string? timestamp = null;
        if (scheme.Layout == HmacLayout.Combined)
        {
            string[] pairs = signatureValue.Split(
                ',',
                StringSplitOptions.RemoveEmptyEntries
                    | StringSplitOptions.TrimEntries
            );
            if (pairs.Length > MaximumPairs)
            {
                return Refused(WebhookVerification.Malformed);
            }
            foreach (string pair in pairs)
            {
                int equals = pair.IndexOf('=', StringComparison.Ordinal);
                if (equals <= 0)
                {
                    return Refused(WebhookVerification.Malformed);
                }
                string key = pair[..equals];
                string value = pair[(equals + 1)..];
                if (
                    string.Equals(
                        key,
                        scheme.SignatureKey,
                        StringComparison.Ordinal
                    )
                )
                {
                    signatures.Add(value);
                }
                else if (
                    scheme.SignsTimestamp
                    && string.Equals(
                        key,
                        scheme.TimestampKey,
                        StringComparison.Ordinal
                    )
                )
                {
                    if (timestamp is not null)
                    {
                        return Refused(WebhookVerification.Malformed);
                    }
                    timestamp = value;
                }
            }
            if (signatures.Count == 0)
            {
                return Refused(WebhookVerification.MissingHeader);
            }
        }
        else
        {
            string signature = signatureValue;
            if (scheme.SignaturePrefix is { } prefix)
            {
                if (!signature.StartsWith(prefix, StringComparison.Ordinal))
                {
                    return Refused(WebhookVerification.Malformed);
                }
                signature = signature[prefix.Length..];
            }
            signatures.Add(signature);
            if (scheme.SignsTimestamp)
            {
                timestamp = header(scheme.TimestampHeader!);
            }
        }

        long seconds = 0;
        if (scheme.SignsTimestamp)
        {
            if (string.IsNullOrEmpty(timestamp))
            {
                return Refused(WebhookVerification.MissingHeader);
            }
            if (
                !long.TryParse(
                    timestamp,
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out seconds
                )
            )
            {
                return Refused(WebhookVerification.Malformed);
            }
        }
        string? id = null;
        if (scheme.IdHeader is { } idHeader)
        {
            id = header(idHeader);
            if (string.IsNullOrEmpty(id))
            {
                return Refused(WebhookVerification.MissingHeader);
            }
            if (!WebhookReceiverText.IsId(id))
            {
                return Refused(WebhookVerification.Malformed);
            }
        }

        byte[] content = Content(scheme.SignedContent, id, timestamp, body);
        int size =
            scheme.Algorithm == HmacAlgorithm.Sha512
                ? HMACSHA512.HashSizeInBytes
                : HMACSHA256.HashSizeInBytes;
        byte[][] macs = new byte[keys.Count][];
        for (int index = 0; index < keys.Count; index++)
        {
            macs[index] =
                scheme.Algorithm == HmacAlgorithm.Sha512
                    ? HMACSHA512.HashData(keys[index], content)
                    : HMACSHA256.HashData(keys[index], content);
        }
        bool matched = false;
        byte[] candidate = new byte[size];
        foreach (string signature in signatures)
        {
            if (!Decode(scheme.Encoding, signature, candidate, out int written))
            {
                continue;
            }
            foreach (byte[] mac in macs)
            {
                matched |= CryptographicOperations.FixedTimeEquals(
                    mac,
                    candidate.AsSpan(0, written)
                );
            }
        }
        if (!matched)
        {
            return Refused(WebhookVerification.NoMatch);
        }
        if (!scheme.SignsTimestamp)
        {
            return new(WebhookVerification.Valid, id, null);
        }
        long current = now.ToUnixTimeSeconds();
        long window = (long)tolerance.TotalSeconds;
        return seconds > current + window || seconds < current - window
            ? Refused(WebhookVerification.OutsideTolerance)
            : new(WebhookVerification.Valid, id, seconds);
    }

    private static WebhookReceiverCheck Refused(
        WebhookVerification verification
    ) => new(verification, null, null);

    // The signed bytes. The timestamp is signed as received, digits only.
    private static byte[] Content(
        HmacSignedContent signedContent,
        string? id,
        string? timestamp,
        ReadOnlySpan<byte> body
    )
    {
        string prefix = signedContent switch
        {
            HmacSignedContent.TimestampDotBody => timestamp + ".",
            HmacSignedContent.IdDotTimestampDotBody => id
                + "."
                + timestamp
                + ".",
            _ => "",
        };
        byte[] head = Encoding.UTF8.GetBytes(prefix);
        byte[] content = new byte[head.Length + body.Length];
        head.CopyTo(content, 0);
        body.CopyTo(content.AsSpan(head.Length));
        return content;
    }

    // A signature that does not decode to at most one hash matches nothing.
    private static bool Decode(
        HmacEncoding encoding,
        string signature,
        byte[] buffer,
        out int written
    )
    {
        written = 0;
        if (encoding == HmacEncoding.Base64)
        {
            return Convert.TryFromBase64String(signature, buffer, out written);
        }
        if (signature.Length != buffer.Length * 2)
        {
            return false;
        }
        return Convert.FromHexString(signature, buffer, out _, out written)
            == System.Buffers.OperationStatus.Done;
    }

    private static void CheckKeys(IReadOnlyList<byte[]> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        // An empty key would accept a forged message.
        if (
            keys.Count is 0 or > WebhookKeys.MaximumSecrets
            || keys.Any(key => key is null || key.Length == 0)
        )
        {
            throw new ArgumentException(
                "Webhook verification takes 1 to 3 non-empty keys.",
                nameof(keys)
            );
        }
    }
}
