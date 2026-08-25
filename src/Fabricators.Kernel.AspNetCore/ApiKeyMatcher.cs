using System.Security.Cryptography;
using System.Text;

namespace Fabricators.Kernel.AspNetCore;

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
    /// <summary>True when <paramref name="presented"/> equals one of <paramref name="keys"/>.</summary>
    public static bool Matches(string presented, IReadOnlyList<string> keys)
    {
        ArgumentNullException.ThrowIfNull(presented);
        ArgumentNullException.ThrowIfNull(keys);

        byte[] presentedBytes = Encoding.UTF8.GetBytes(presented);
        bool matched = false;

        for (int i = 0; i < keys.Count; i++)
        {
            byte[] candidate = Encoding.UTF8.GetBytes(keys[i]);
            matched |= CryptographicOperations.FixedTimeEquals(presentedBytes, candidate);
        }

        return matched;
    }
}
