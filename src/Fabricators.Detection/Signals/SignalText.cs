using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Fabricators.Detection.Signals;

// Brings attacker-influenced text within the codec's byte limits. The
// codec refuses a longer field and a lone surrogate, and a signal must never
// be lost for either, so TryWrite clips here: a lone surrogate becomes U+FFFD
// and the text is cut at a code point boundary, never inside a UTF-8
// sequence or a surrogate pair.
internal static class SignalText
{
    public static string? Clip(string? value, int maximumBytes)
    {
        if (value is null)
        {
            return null;
        }
        var builder = new StringBuilder(Math.Min(value.Length, maximumBytes));
        Span<char> chars = stackalloc char[2];
        int bytes = 0;
        foreach (Rune rune in value.EnumerateRunes())
        {
            int size = rune.Utf8SequenceLength;
            if (bytes + size > maximumBytes)
            {
                break;
            }
            bytes += size;
            builder.Append(chars[..rune.EncodeToUtf16(chars)]);
        }
        string clipped = builder.ToString();
        return string.Equals(clipped, value, StringComparison.Ordinal)
            ? value
            : clipped;
    }

    // IPv4 partitions ("ip:203.0.113.9" or a bare address) keep their /24;
    // IPv6 partitions are already /64 and anything else is left alone.
    public static string? TruncateSource(string? source)
    {
        if (string.IsNullOrEmpty(source))
        {
            return source;
        }
        const string prefix = "ip:";
        bool prefixed = source.StartsWith(prefix, StringComparison.Ordinal);
        string address = prefixed ? source[prefix.Length..] : source;
        if (
            !IPAddress.TryParse(address, out IPAddress? parsed)
            || parsed.AddressFamily != AddressFamily.InterNetwork
        )
        {
            return source;
        }
        byte[] bytes = parsed.GetAddressBytes();
        bytes[3] = 0;
        return (prefixed ? prefix : "") + new IPAddress(bytes) + "/24";
    }
}
