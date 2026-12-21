using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Infrastructure.Security;

// SHA-256 of a secret's UTF-8 bytes, which stay on the stack up to a size no
// key or token of this library reaches and are cleared either way.
internal static class Utf8Sha256
{
    private const int StackBytes = 512;

    public static void HashData(string value, Span<byte> digest)
    {
        int count = Encoding.UTF8.GetByteCount(value);
        Span<byte> bytes =
            count <= StackBytes ? stackalloc byte[StackBytes] : new byte[count];
        bytes = bytes[..Encoding.UTF8.GetBytes(value, bytes)];
        SHA256.HashData(bytes, digest);
        CryptographicOperations.ZeroMemory(bytes);
    }
}
