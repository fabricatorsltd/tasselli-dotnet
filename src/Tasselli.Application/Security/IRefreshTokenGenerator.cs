namespace Fabricators.Application.Security;

/// <summary>
/// Mints refresh tokens. Opacity is this port's guarantee and nowhere else's:
/// <see cref="RefreshSessionRecord"/> only ever sees a digest, and the digest of
/// a structured token is indistinguishable from the digest of a random one, so
/// nothing downstream can check what was hashed.
///
/// An implementation must return at least 256 bits of CSPRNG output carrying no
/// structure, matching the secret size on the machine side. A guessable value
/// makes the stored digest worth attacking, and a self-validating one (a JWT
/// above all) would keep authenticating after its row was revoked, which is
/// exactly what family revocation exists to prevent.
/// </summary>
public interface IRefreshTokenGenerator
{
    GeneratedRefreshToken Generate();
}
