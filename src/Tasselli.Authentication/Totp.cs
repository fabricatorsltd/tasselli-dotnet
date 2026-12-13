using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Authentication;

public static class Totp
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static string CreateSecret() =>
        Encode(RandomNumberGenerator.GetBytes(20));

    public static string Compute(
        string secret,
        long step,
        int digits = 6,
        HashAlgorithmName algorithm = default
    )
    {
        ArgumentOutOfRangeException.ThrowIfNegative(step);
        if (digits is < 6 or > 8)
        {
            throw new ArgumentOutOfRangeException(nameof(digits));
        }
        if (algorithm == default)
        {
            algorithm = HashAlgorithmName.SHA1;
        }
        byte[] key = Decode(secret);
        try
        {
            Span<byte> counter = stackalloc byte[8];
            BinaryPrimitives.WriteInt64BigEndian(counter, step);
            if (algorithm.Name is not ("SHA1" or "SHA256" or "SHA512"))
            {
                throw new ArgumentException("Unsupported TOTP hash algorithm.");
            }
            // RFC 6238 uses keyed HMAC, including SHA-1 for authenticator interoperability.
            using var hmac = IncrementalHash.CreateHMAC(algorithm, key);
            hmac.AppendData(counter);
            byte[] digest = hmac.GetHashAndReset();
            int offset = digest[^1] & 15;
            uint value =
                BinaryPrimitives.ReadUInt32BigEndian(digest.AsSpan(offset, 4))
                & 0x7fffffff;
            uint divisor = digits switch
            {
                6 => 1_000_000,
                7 => 10_000_000,
                _ => 100_000_000,
            };
            return (value % divisor).ToString(
                "D" + digits,
                CultureInfo.InvariantCulture
            );
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static long? Verify(
        string secret,
        string code,
        DateTimeOffset now,
        long lastAcceptedStep
    )
    {
        if (
            code is null
            || code.Length != 6
            || code.Any(c => c is < '0' or > '9')
            || now.ToUnixTimeSeconds() < 0
        )
        {
            return null;
        }
        long seconds = now.ToUnixTimeSeconds();
        long current = seconds / 30;
        // The previous step only in the first 10 seconds of the current one,
        // for a code that rotated while it was typed; never the next step.
        long first = seconds % 30 < 10 ? current - 1 : current;
        byte[] presented = Encoding.ASCII.GetBytes(code);
        long? accepted = null;
        for (long step = first; step <= current; step++)
        {
            if (step < 0)
            {
                continue;
            }
            bool equal = CryptographicOperations.FixedTimeEquals(
                presented,
                Encoding.ASCII.GetBytes(Compute(secret, step))
            );
            if (equal && step > lastAcceptedStep)
            {
                accepted = step;
            }
        }
        return accepted;
    }

    private static string Encode(ReadOnlySpan<byte> data)
    {
        var result = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0,
            bits = 0;
        foreach (byte value in data)
        {
            buffer = buffer << 8 | value;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                result.Append(Alphabet[buffer >> bits & 31]);
            }
        }
        return result.ToString();
    }

    private static byte[] Decode(string value)
    {
        if (value.Length is < 16 or > 128)
        {
            throw new ArgumentException("Invalid TOTP secret.");
        }
        byte[] result = new byte[value.Length * 5 / 8];
        int buffer = 0,
            bits = 0,
            position = 0;
        foreach (char character in value)
        {
            int digit = Alphabet.IndexOf(character, StringComparison.Ordinal);
            if (digit < 0)
            {
                throw new ArgumentException("Invalid TOTP secret.");
            }
            buffer = buffer << 5 | digit;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                result[position++] = (byte)(buffer >> bits);
            }
        }
        if (bits > 0 && (buffer & (1 << bits) - 1) != 0)
        {
            throw new ArgumentException("Invalid TOTP secret padding.");
        }
        return result;
    }
}
