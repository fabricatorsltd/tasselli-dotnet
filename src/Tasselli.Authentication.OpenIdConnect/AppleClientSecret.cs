using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Fabricators.Authentication.OpenIdConnect;

public static class AppleClientSecret
{
    /// <summary>
    /// Creates a short-lived ES256 client-secret JWT from a server-owned P-256 key.
    /// The caller retains ownership of the runtime key and protects/caches the result.
    /// This credential authenticates the confidential client, not a product user.
    /// </summary>
    public static string Create(
        string teamId,
        string clientId,
        string keyId,
        ECDsa signingKey,
        DateTimeOffset issuedAt,
        TimeSpan lifetime
    )
    {
        ArgumentNullException.ThrowIfNull(signingKey);
        if (
            !Identifier(teamId)
            || !Identifier(clientId)
            || !Identifier(keyId)
            || signingKey.KeySize != 256
            || signingKey.ExportParameters(false).Curve.Oid.Value
                != ECCurve.NamedCurves.nistP256.Oid.Value
            || lifetime < TimeSpan.FromMinutes(1)
            || lifetime > TimeSpan.FromDays(1)
        )
        {
            throw new ArgumentException(
                "Invalid Apple client credential configuration."
            );
        }
        return new JsonWebTokenHandler().CreateToken(
            new SecurityTokenDescriptor
            {
                Issuer = teamId,
                Audience = "https://appleid.apple.com",
                Claims = new Dictionary<string, object> { ["sub"] = clientId },
                IssuedAt = issuedAt.UtcDateTime,
                NotBefore = issuedAt.UtcDateTime,
                Expires = (issuedAt + lifetime).UtcDateTime,
                SigningCredentials = new SigningCredentials(
                    new ECDsaSecurityKey(signingKey) { KeyId = keyId },
                    SecurityAlgorithms.EcdsaSha256
                ),
            }
        );
    }

    private static bool Identifier(string value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= 256
        && !value.Any(char.IsControl);
}
