using System.Buffers.Text;
using System.Security.Cryptography;
using Tasselli.Application.Security;

namespace Tasselli.Infrastructure.Security;

/// <summary>
/// Mints opaque refresh tokens from 256 bits of CSPRNG output, the floor
/// <see cref="IRefreshTokenGenerator"/> states and the secret size
/// <see cref="ApiKeyGenerator"/> already uses. The value carries no structure at
/// all, not even a prefix: a token that validates itself would keep
/// authenticating after its row was revoked, which is what family revocation
/// exists to prevent, and there is no lookup here that a prefix could serve.
/// </summary>
public sealed class RefreshTokenGenerator : IRefreshTokenGenerator
{
    private const int SecretSize = 32;

    public GeneratedRefreshToken Generate()
    {
        Span<byte> secret = stackalloc byte[SecretSize];
        RandomNumberGenerator.Fill(secret);
        GeneratedRefreshToken token = new(Base64Url.EncodeToString(secret));
        CryptographicOperations.ZeroMemory(secret);
        return token;
    }
}
