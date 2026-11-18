using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Fabricators.Application.Security.OpenIdConnect;
using Fabricators.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Fabricators.Integrations.Tests;

internal static class AttackJws
{
    public const string Header =
        "{\"alg\":\"RS256\",\"kid\":\"fixture-key\",\"typ\":\"JWT\"}";

    public static string Json(Dictionary<string, object?> claims) =>
        JsonSerializer.Serialize(claims);

    /// <summary>Prepends a raw JSON member so the payload carries a duplicate name.</summary>
    public static string Member(string json, string member) =>
        "{" + member + "," + json[1..];

    public static string Sign(
        string header,
        string payload,
        RSA key,
        string algorithm = "RS256"
    )
    {
        string input =
            Base64UrlEncoder.Encode(header)
            + "."
            + Base64UrlEncoder.Encode(payload);
        byte[] data = Encoding.ASCII.GetBytes(input);
        byte[] signature = algorithm switch
        {
            "RS384" => key.SignData(
                data,
                HashAlgorithmName.SHA384,
                RSASignaturePadding.Pkcs1
            ),
            "PS256" => key.SignData(
                data,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss
            ),
            _ => key.SignData(
                data,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            ),
        };
        return input + "." + Base64UrlEncoder.Encode(signature);
    }

    public static string Hmac(string header, string payload, byte[] secret)
    {
        string input =
            Base64UrlEncoder.Encode(header)
            + "."
            + Base64UrlEncoder.Encode(payload);
        return input
            + "."
            + Base64UrlEncoder.Encode(
                HMACSHA256.HashData(secret, Encoding.ASCII.GetBytes(input))
            );
    }

    public static string Unsigned(string payload) =>
        Base64UrlEncoder.Encode("{\"alg\":\"none\",\"typ\":\"JWT\"}")
        + "."
        + Base64UrlEncoder.Encode(payload)
        + ".";

    public static string PublicJwk(RSA key, string kid)
    {
        RSAParameters parameters = key.ExportParameters(false);
        return JsonSerializer.Serialize(
            new
            {
                kty = "RSA",
                kid,
                n = Base64UrlEncoder.Encode(parameters.Modulus),
                e = Base64UrlEncoder.Encode(parameters.Exponent),
            }
        );
    }

    /// <summary>Builds a forged token for a named attack against the given claims.</summary>
    public static string Forge(
        string attack,
        Dictionary<string, object?> claims,
        RSA issuerKey
    )
    {
        using var attacker = RSA.Create(2048);
        string json = Json(claims);
        string jwk = PublicJwk(attacker, "attacker-key");
        return attack switch
        {
            "alg-none" => Unsigned(json),
            "rs256-empty-signature" => Base64UrlEncoder.Encode(Header)
                + "."
                + Base64UrlEncoder.Encode(json)
                + ".",
            "hs256-public-key" => Hmac(
                "{\"alg\":\"HS256\",\"kid\":\"fixture-key\",\"typ\":\"JWT\"}",
                json,
                Encoding.ASCII.GetBytes(
                    issuerKey.ExportSubjectPublicKeyInfoPem()
                )
            ),
            "embedded-jwk" => Sign(
                "{\"alg\":\"RS256\",\"kid\":\"attacker-key\",\"jwk\":"
                    + jwk
                    + "}",
                json,
                attacker
            ),
            "jku" => Sign(
                "{\"alg\":\"RS256\",\"kid\":\"attacker-key\",\"jku\":\"https://attacker.example.test/keys\"}",
                json,
                attacker
            ),
            "x5u" => Sign(
                "{\"alg\":\"RS256\",\"kid\":\"attacker-key\",\"x5u\":\"https://attacker.example.test/cert.pem\"}",
                json,
                attacker
            ),
            "unknown-kid" => Sign(
                "{\"alg\":\"RS256\",\"kid\":\"attacker-key\"}",
                json,
                attacker
            ),
            "trusted-kid-attacker-key" => Sign(Header, json, attacker),
            "rs384" => Sign(
                "{\"alg\":\"RS384\",\"kid\":\"fixture-key\"}",
                json,
                issuerKey,
                "RS384"
            ),
            "ps256" => Sign(
                "{\"alg\":\"PS256\",\"kid\":\"fixture-key\"}",
                json,
                issuerKey,
                "PS256"
            ),
            _ => throw new ArgumentOutOfRangeException(nameof(attack)),
        };
    }

    public static string Cookies(HttpResponseMessage response) =>
        string.Join(
            "; ",
            response
                .Headers.GetValues("Set-Cookie")
                .Select(cookie => cookie.Split(';', 2)[0])
        );
}

internal sealed partial class OidcFixture
{
    /// <summary>Replaces the issued ID token; receives the authorization request nonce.</summary>
    public Func<string, string>? RawIdToken { get; set; }

    public RSA IssuerKeyPair() => _signing;

    public Dictionary<string, object?> WebClaims(string nonce)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var claims = new Dictionary<string, object?>
        {
            ["iss"] = TokenIssuer,
            ["aud"] = Provider.ClientId,
            ["sub"] = "external-subject",
            ["nonce"] = nonce,
            ["email"] = "owner@example.test",
            ["iat"] = now - 60,
            ["nbf"] = now - 60,
            ["exp"] = now + 300,
        };
        if (IsMicrosoftMultiTenant)
        {
            claims["tid"] = MicrosoftDirectoryTenant;
        }
        return claims;
    }

    public Dictionary<string, object?> NativeClaims(
        OidcNativeChallenge challenge
    )
    {
        long now = Clock.Now.ToUnixTimeSeconds();
        var claims = new Dictionary<string, object?>
        {
            ["iss"] = TokenIssuer,
            ["aud"] = "native-client",
            ["azp"] = "ios-presenter",
            ["sub"] = "external-subject",
            ["nonce"] = OidcLoginBridgeNonce(challenge.Nonce),
            ["email"] = "owner@example.test",
            ["iat"] = now,
            ["nbf"] = now - 60,
            ["exp"] = now + 300,
        };
        if (IsMicrosoftMultiTenant)
        {
            claims["tid"] = MicrosoftDirectoryTenant;
        }
        return claims;
    }

    public string Sign(Dictionary<string, object?> claims) =>
        AttackJws.Sign(AttackJws.Header, AttackJws.Json(claims), _signing);

    /// <summary>Starts a flow and returns only the cookies set by that response.</summary>
    public async Task<OidcBrowserStart> BeginIsolatedAsync()
    {
        using HttpResponseMessage response = await RequestStartAsync();
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        return new(response.Headers.Location!, AttackJws.Cookies(response));
    }

    private string OidcLoginBridgeNonce(string nonce) =>
        Provider.NativeClients[0].NonceMode == OidcNonceMode.Raw
            ? nonce
            : Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(nonce))
            );
}

internal sealed partial class ExternalRuntimeFixture
{
    /// <summary>Replaces the issued ID token; receives the request nonce and client ID.</summary>
    public Func<string, string, string>? RawIdToken { get; set; }

    public RSA IssuerKeyPair() => _signing;

    public Dictionary<string, object?> Claims(string nonce, string clientId)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return new()
        {
            ["iss"] = Origin.AbsoluteUri.TrimEnd('/'),
            ["aud"] = clientId,
            ["sub"] = "oidc-subject",
            ["nonce"] = nonce,
            ["email"] = "oidc@example.test",
            ["iat"] = now - 60,
            ["nbf"] = now - 60,
            ["exp"] = now + 300,
        };
    }

    public string Sign(Dictionary<string, object?> claims) =>
        AttackJws.Sign(AttackJws.Header, AttackJws.Json(claims), _signing);

    /// <summary>Starts a flow and returns only the cookies set by that response.</summary>
    public async Task<ExternalStart> BeginIsolatedAsync(
        string tenant,
        string provider
    )
    {
        using HttpResponseMessage response = await BeginRequestAsync(
            tenant,
            provider
        );
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        return new(response.Headers.Location!, AttackJws.Cookies(response));
    }
}
