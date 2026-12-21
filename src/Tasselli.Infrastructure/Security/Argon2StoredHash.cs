using System.Text;

namespace Tasselli.Infrastructure.Security;

/// <summary>
/// A stored Argon2 string inside the cost ceilings. The grammar is the one of
/// RFC 0016; anything else does not parse. Libsodium only ever sees what
/// <see cref="Encode"/> builds again from the numbers and bytes.
/// </summary>
internal sealed class Argon2StoredHash
{
    private const int MaximumLength = 512;
    private const int Version = 19;
    private const int MinimumMemory = 4096;
    private const int MaximumMemory = 77824;
    private const int MaximumTime = 4;
    private const int MaximumLanes = 4;
    private const int MinimumSaltLength = 8;
    private const int MinimumHashLength = 16;
    private const int MaximumHashLength = 64;

    /// <summary>False for argon2i.</summary>
    public bool IsArgon2id { get; }

    /// <summary>In KiB.</summary>
    public int Memory { get; }

    public int Time { get; }

    public int Lanes { get; }

    public byte[] Salt { get; }

    public byte[] Hash { get; }

    /// <summary>
    /// True when crypto_pwhash computes this shape. Its -1 is always a fault,
    /// so it is preferred to crypto_pwhash_str_verify.
    /// </summary>
    public bool IsDirect =>
        Lanes == 1
        && Salt.Length == SodiumArgon2.DirectSaltLength
        && (IsArgon2id || Time >= 3);

    private Argon2StoredHash(
        bool argon2id,
        int memory,
        int time,
        int lanes,
        byte[] salt,
        byte[] hash
    )
    {
        IsArgon2id = argon2id;
        Memory = memory;
        Time = time;
        Lanes = lanes;
        Salt = salt;
        Hash = hash;
    }

    /// <summary>Null when the value is not supported.</summary>
    public static Argon2StoredHash? Parse(string value)
    {
        if (value.Length > MaximumLength)
        {
            return null;
        }
        ReadOnlySpan<char> rest = value;
        bool argon2id = Skip(ref rest, "$argon2id$v=");
        return
            (argon2id || Skip(ref rest, "$argon2i$v="))
            && Number(ref rest) == Version
            && Skip(ref rest, "$m=")
            && Number(ref rest)
                is >= MinimumMemory
                    and <= MaximumMemory
                    and int memory
            && Skip(ref rest, ",t=")
            && Number(ref rest) is >= 1 and <= MaximumTime and int time
            && Skip(ref rest, ",p=")
            && Number(ref rest) is >= 1 and <= MaximumLanes and int lanes
            && Skip(ref rest, "$")
            && Base64(ref rest) is { Length: >= MinimumSaltLength } salt
            && Skip(ref rest, "$")
            && Base64(ref rest)
                is {
                    Length: >= MinimumHashLength and <= MaximumHashLength
                } hash
            && rest.IsEmpty
            ? new(argon2id, memory, time, lanes, salt, hash)
            : null;
    }

    /// <summary>The canonical string: no padding, no leading zero, and a NUL at the end.</summary>
    public byte[] Encode() =>
        Encoding.ASCII.GetBytes(
            string.Create(
                System.Globalization.CultureInfo.InvariantCulture,
                $"${(IsArgon2id ? "argon2id" : "argon2i")}$v={Version}$m={Memory},t={Time},p={Lanes}${Unpadded(Salt)}${Unpadded(Hash)}\0"
            )
        );

    private static string Unpadded(byte[] value) =>
        Convert.ToBase64String(value).TrimEnd('=');

    private static bool Skip(ref ReadOnlySpan<char> rest, string literal)
    {
        if (!rest.StartsWith(literal, StringComparison.Ordinal))
        {
            return false;
        }
        rest = rest[literal.Length..];
        return true;
    }

    // Null without a digit or past int.MaxValue.
    private static int? Number(ref ReadOnlySpan<char> rest)
    {
        long value = 0;
        int length = 0;
        while (length < rest.Length && char.IsAsciiDigit(rest[length]))
        {
            value = value * 10 + (rest[length] - '0');
            if (value > int.MaxValue)
            {
                return null;
            }
            length++;
        }
        rest = rest[length..];
        return length == 0 ? null : (int)value;
    }

    // Padding is ignored, in any number, as the decoder before this one did.
    // Convert would refuse that, and accept white space and stray bits.
    private static byte[]? Base64(ref ReadOnlySpan<char> rest)
    {
        int length = 0;
        while (length < rest.Length && Sextet(rest[length]) >= 0)
        {
            length++;
        }
        byte[] value = new byte[length * 3 / 4];
        int bits = 0;
        int count = 0;
        int written = 0;
        foreach (char digit in rest[..length])
        {
            bits = (bits << 6) | Sextet(digit);
            count += 6;
            if (count >= 8)
            {
                count -= 8;
                value[written++] = (byte)(bits >> count);
                bits &= (1 << count) - 1;
            }
        }
        rest = rest[length..].TrimStart('=');
        return length == 0 || count == 6 || bits != 0 ? null : value;
    }

    private static int Sextet(char digit) =>
        digit switch
        {
            >= 'A' and <= 'Z' => digit - 'A',
            >= 'a' and <= 'z' => digit - 'a' + 26,
            >= '0' and <= '9' => digit - '0' + 52,
            '+' => 62,
            '/' => 63,
            _ => -1,
        };
}
