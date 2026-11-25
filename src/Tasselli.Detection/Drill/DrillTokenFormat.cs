using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Detection.Drill;

// The per-request drill token: "Drill <runId>.<nonce>.<timestamp>.<mac>",
// runId as 32 hex digits, a fresh 128-bit nonce as 32 lowercase hex
// digits, Unix seconds, and base64 HMAC-SHA256 under DrillOptions.Key over
// the length-prefixed label, method, path and query, SHA-256 of the body,
// run id, nonce and timestamp. BCL only: the tasselli-drill tool compiles this
// file too.
internal static class DrillTokenFormat
{
    public const string Scheme = "Drill";

    public static readonly TimeSpan Window = TimeSpan.FromMinutes(5);

    // Frozen pre-rename value: stored and in-flight data use it.
    private const string Label = "fab-drill/1";
    private const int NonceBytes = 16;
    private const int MacBytes = 32;

    public static string Create(
        ReadOnlySpan<byte> key,
        string method,
        string pathAndQuery,
        ReadOnlySpan<byte> body,
        Guid runId,
        DateTimeOffset now
    ) =>
        Create(
            key,
            method,
            pathAndQuery,
            body,
            runId,
            Convert.ToHexStringLower(
                RandomNumberGenerator.GetBytes(NonceBytes)
            ),
            now
        );

    // A fixed nonce, for known-answer vectors.
    public static string Create(
        ReadOnlySpan<byte> key,
        string method,
        string pathAndQuery,
        ReadOnlySpan<byte> body,
        Guid runId,
        string nonce,
        DateTimeOffset now
    )
    {
        if (
            key.IsEmpty
            || !ValidRequest(method, pathAndQuery)
            || !ValidNonce(nonce)
            || runId == Guid.Empty
        )
        {
            throw new ArgumentException("Invalid drill token input.");
        }
        long timestamp = now.ToUnixTimeSeconds();
        Span<byte> mac = stackalloc byte[MacBytes];
        Mac(key, method, pathAndQuery, body, runId, nonce, timestamp, mac);
        return Scheme
            + " "
            + runId.ToString("N", CultureInfo.InvariantCulture)
            + "."
            + nonce
            + "."
            + timestamp.ToString(CultureInfo.InvariantCulture)
            + "."
            + Convert.ToBase64String(mac);
    }

    // False for any malformed value, a timestamp outside the window around
    // now, or a MAC that does not match; replay is the caller's check.
    public static bool TryVerify(
        ReadOnlySpan<byte> key,
        string? authorization,
        string method,
        string pathAndQuery,
        ReadOnlySpan<byte> body,
        DateTimeOffset now,
        out Guid runId,
        out string nonce
    )
    {
        runId = Guid.Empty;
        nonce = "";
        if (
            key.IsEmpty
            || authorization is null
            || !ValidRequest(method, pathAndQuery)
            || !authorization.StartsWith(Scheme + " ", StringComparison.Ordinal)
        )
        {
            return false;
        }
        string[] parts = authorization[(Scheme.Length + 1)..].Split('.');
        Span<byte> presented = stackalloc byte[MacBytes];
        if (
            parts.Length != 4
            || parts[0].Length != 32
            || !Guid.TryParseExact(parts[0], "N", out Guid parsedRun)
            || parsedRun == Guid.Empty
            || !ValidNonce(parts[1])
            || parts[2].Length is 0 or > 19
            || !long.TryParse(
                parts[2],
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out long timestamp
            )
            || parts[3].Length != 44
            || !Convert.TryFromBase64String(
                parts[3],
                presented,
                out int written
            )
            || written != MacBytes
        )
        {
            return false;
        }
        long skew = now.ToUnixTimeSeconds() - timestamp;
        if (skew > Window.TotalSeconds || skew < -Window.TotalSeconds)
        {
            return false;
        }
        Span<byte> expected = stackalloc byte[MacBytes];
        Mac(
            key,
            method,
            pathAndQuery,
            body,
            parsedRun,
            parts[1],
            timestamp,
            expected
        );
        if (!CryptographicOperations.FixedTimeEquals(expected, presented))
        {
            return false;
        }
        runId = parsedRun;
        nonce = parts[1];
        return true;
    }

    private static void Mac(
        ReadOnlySpan<byte> key,
        string method,
        string pathAndQuery,
        ReadOnlySpan<byte> body,
        Guid runId,
        string nonce,
        long timestamp,
        Span<byte> destination
    )
    {
        using var hmac = IncrementalHash.CreateHMAC(
            HashAlgorithmName.SHA256,
            key
        );
        Span<byte> bodyHash = stackalloc byte[32];
        SHA256.HashData(body, bodyHash);
        Span<byte> run = stackalloc byte[16];
        runId.TryWriteBytes(run, bigEndian: true, out _);
        Span<byte> time = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(time, timestamp);
        Field(hmac, Encoding.ASCII.GetBytes(Label));
        Field(hmac, Encoding.ASCII.GetBytes(method.ToUpperInvariant()));
        Field(hmac, Encoding.UTF8.GetBytes(pathAndQuery));
        Field(hmac, bodyHash);
        Field(hmac, run);
        Field(hmac, Encoding.ASCII.GetBytes(nonce));
        Field(hmac, time);
        hmac.GetHashAndReset(destination);
    }

    private static void Field(IncrementalHash hmac, ReadOnlySpan<byte> value)
    {
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(length, value.Length);
        hmac.AppendData(length);
        hmac.AppendData(value);
    }

    private static bool ValidRequest(string method, string pathAndQuery) =>
        !string.IsNullOrEmpty(method)
        && method.Length <= 16
        && method.All(char.IsAsciiLetter)
        && !string.IsNullOrEmpty(pathAndQuery)
        && pathAndQuery.Length <= 2048
        && pathAndQuery[0] == '/'
        && !pathAndQuery.Any(char.IsControl);

    private static bool ValidNonce(string nonce) =>
        nonce is { Length: NonceBytes * 2 }
        && nonce.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');
}
