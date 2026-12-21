using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Kernel.AspNetCore;

/// <summary>
/// Constant-time membership test for an API key. A presented key matches when it
/// equals one of the accepted keys. The compare uses
/// <see cref="CryptographicOperations.FixedTimeEquals(System.ReadOnlySpan{byte}, System.ReadOnlySpan{byte})"/>
/// and accumulates over the whole set rather than returning on the first match,
/// so its timing does not reveal which key matched. A length mismatch is rejected
/// inside the fixed-time compare itself; at most, timing can reveal that some
/// accepted key shares the presented key's length.
/// </summary>
public static class ApiKeyMatcher
{
    private const int StackBytes = 256;

    /// <summary>True when <paramref name="presented"/> equals one of <paramref name="keys"/>.</summary>
    public static bool Matches(string presented, IReadOnlyList<string> keys)
    {
        ArgumentNullException.ThrowIfNull(presented);
        ArgumentNullException.ThrowIfNull(keys);

        Span<byte> presentedBuffer = stackalloc byte[StackBytes];
        Span<byte> candidateBuffer = stackalloc byte[StackBytes];
        Span<byte> presentedBytes = Encode(presented, presentedBuffer);
        bool matched = false;

        for (int i = 0; i < keys.Count; i++)
        {
            Span<byte> candidate = Encode(keys[i], candidateBuffer);
            matched |= CryptographicOperations.FixedTimeEquals(presentedBytes, candidate);
            CryptographicOperations.ZeroMemory(candidate);
        }

        CryptographicOperations.ZeroMemory(presentedBytes);
        return matched;
    }

    // The UTF-8 bytes in the buffer, or in an array when they do not fit.
    private static Span<byte> Encode(string key, Span<byte> buffer)
    {
        int count = Encoding.UTF8.GetByteCount(key);
        Span<byte> bytes = count <= buffer.Length ? buffer : new byte[count];
        return bytes[..Encoding.UTF8.GetBytes(key, bytes)];
    }
}
