using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Kernel.Webhooks;

// The HMAC of a text prefix and a body, hashed in place: the body is never
// copied, whatever its size.
internal static class WebhookMac
{
    private const int StackBytes = 512;

    // Writes the MAC to the start of destination; returns its length.
    public static int Compute(
        HashAlgorithmName algorithm,
        ReadOnlySpan<byte> key,
        string prefix,
        ReadOnlySpan<byte> body,
        Span<byte> destination
    )
    {
        // The prefix holds text of the sender, so its length is not trusted.
        int maximum = Encoding.UTF8.GetMaxByteCount(prefix.Length);
        Span<byte> head =
            maximum <= StackBytes
                ? stackalloc byte[StackBytes]
                : new byte[maximum];
        int length = Encoding.UTF8.GetBytes(prefix, head);
        using var mac = IncrementalHash.CreateHMAC(algorithm, key);
        mac.AppendData(head[..length]);
        mac.AppendData(body);
        return mac.GetHashAndReset(destination);
    }
}
