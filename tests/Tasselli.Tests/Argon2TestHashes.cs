using System.Security.Cryptography;
using System.Text;
using Isopoh.Cryptography.Argon2;
using Isopoh.Cryptography.SecureArray;

namespace Tasselli.Tests;

// Isopoh, the managed Argon2 Tasselli used before libsodium, as the second
// opinion.
internal static class Argon2TestHashes
{
    public static string Make(
        string password,
        Argon2Type type = Argon2Type.HybridAddressing,
        int memory = 4096,
        int time = 1,
        int lanes = 1,
        int saltLength = 16,
        int hashLength = 32,
        byte[]? associatedData = null
    ) =>
        Argon2.Hash(
            new Argon2Config
            {
                Type = type,
                Version = Argon2Version.Nineteen,
                Password = Encoding.UTF8.GetBytes(password),
                Salt = RandomNumberGenerator.GetBytes(saltLength),
                MemoryCost = memory,
                TimeCost = time,
                Lanes = lanes,
                Threads = 1,
                HashLength = hashLength,
                AssociatedData = associatedData,
            }
        );

    // IsSupportedHash as it was up to 0.37.0, on Isopoh's decoder.
    public static bool SupportedBefore(string value)
    {
        if (value.Length > 512)
        {
            return false;
        }
        Argon2Config stored = new();
        SecureArray<byte>? decoded = null;
        try
        {
            return stored.DecodeString(value, out decoded)
                && decoded is not null
                && stored.Type
                    is Argon2Type.HybridAddressing
                        or Argon2Type.DataIndependentAddressing
                && stored.Version == Argon2Version.Nineteen
                && stored.MemoryCost is >= 4096 and <= 77824
                && stored.TimeCost is >= 1 and <= 4
                && stored.Lanes is >= 1 and <= 4
                && stored.HashLength is >= 16 and <= 64
                && stored.Salt is { Length: >= 8 };
        }
        catch (Exception exception)
            when (exception
                    is FormatException
                        or ArgumentException
                        or IndexOutOfRangeException
            )
        {
            return false;
        }
        finally
        {
            decoded?.Dispose();
        }
    }
}
