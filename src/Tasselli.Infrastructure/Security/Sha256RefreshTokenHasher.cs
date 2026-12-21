using System.Security.Cryptography;
using Tasselli.Application.Security;

namespace Tasselli.Infrastructure.Security;

/// <summary>
/// Hashes refresh tokens with SHA-256, the same digest and the same lowercase hex
/// shape as <see cref="Sha256ApiKeyHasher"/>. A fast digest is the right choice
/// for the same reason it is there: a refresh token is 256 bits of CSPRNG output
/// and not a human password, so a slow KDF would add cost to every rotation
/// without improving resistance to guessing, and would make lookup by hash
/// impossible.
/// </summary>
public sealed class Sha256RefreshTokenHasher : IRefreshTokenHasher
{
    public string Hash(string token)
    {
        ArgumentNullException.ThrowIfNull(token);

        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        Utf8Sha256.HashData(token, digest);
        return Convert.ToHexStringLower(digest);
    }
}
