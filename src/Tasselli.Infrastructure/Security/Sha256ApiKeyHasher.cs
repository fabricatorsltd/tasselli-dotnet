using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using Fabricators.Application.Security;

namespace Fabricators.Infrastructure.Security;

/// <summary>
/// Hashes high-entropy API keys with SHA-256. API keys are 256 bits of CSPRNG
/// output, not human passwords: a slow password KDF adds request-path cost
/// without improving resistance to guessing, while preventing O(1) lookup by
/// hash. Retrieved hashes are still compared in fixed time.
/// </summary>
public sealed class Sha256ApiKeyHasher : IApiKeyHasher
{
    public string Hash(string plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(plaintext));
        return Convert.ToHexStringLower(digest);
    }

    public bool Verify(string plaintext, string expectedHash)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(expectedHash);

        byte[] actual = SHA256.HashData(Encoding.UTF8.GetBytes(plaintext));
        Span<byte> expected = stackalloc byte[SHA256.HashSizeInBytes];
        OperationStatus status = Convert.FromHexString(
            expectedHash,
            expected,
            out int charsConsumed,
            out int bytesWritten);
        return status == OperationStatus.Done
            && charsConsumed == expectedHash.Length
            && bytesWritten == SHA256.HashSizeInBytes
            && CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}
