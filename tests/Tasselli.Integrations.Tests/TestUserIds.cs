using System.Security.Cryptography;
using System.Text;

namespace Tasselli.Integrations.Tests;

// A fixed version 4 user id per test name, so a test reads "u1" and two
// tests that both say "u1" name the same user.
internal static class TestUserIds
{
    public static Guid Of(string name)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(name));
        hash[6] = (byte)((hash[6] & 0x0F) | 0x40);
        hash[8] = (byte)((hash[8] & 0x3F) | 0x80);
        return new Guid(hash.AsSpan(0, 16), bigEndian: true);
    }

    public static string Text(string name) => Of(name).ToString("D");
}
