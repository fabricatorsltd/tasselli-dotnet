namespace Fabricators.Application.Security;

/// <summary>
/// Hashes refresh tokens for storage and lookup. Digests are lowercase SHA-256
/// hex, the shape <see cref="RefreshSessionRecord"/> enforces and
/// <see cref="ApiKeyRecord"/> already uses. There is deliberately no Verify
/// pair to <see cref="IApiKeyHasher"/>'s: a presented token is found by its
/// hash, so no candidate row exists to compare against.
/// </summary>
public interface IRefreshTokenHasher
{
    string Hash(string token);
}
