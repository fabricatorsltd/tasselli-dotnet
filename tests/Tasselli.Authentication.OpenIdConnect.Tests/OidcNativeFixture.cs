using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

internal sealed partial class OidcFixture
{
    public string NativeClient { get; set; } = "mobile";
    public string NativeBinding { get; set; } = new('b', 43);
    public bool NativeKeyRotated { get; set; }

    /// <summary>The aud of the next native tokens instead of the client's, such as Google's web client id.</summary>
    public string? NativeAudience { get; set; }

    /// <summary>The iss of the next native tokens instead of TokenIssuer, signed with the same key.</summary>
    public string? NativeIssuer { get; set; }

    public async Task<OidcNativeChallenge> BeginNativeAsync()
    {
        using HttpResponseMessage result = await Browser.PostAsJsonAsync(
            "/native/start",
            new { }
        );
        result.EnsureSuccessStatusCode();
        Assert.False(result.Headers.Contains("Set-Cookie"));
        return (await result.Content.ReadFromJsonAsync<OidcNativeChallenge>())!;
    }

    public Task<HttpResponseMessage> ExchangeNativeAsync(
        OidcNativeChallenge challenge,
        string token
    ) =>
        Browser.PostAsJsonAsync(
            "/native/exchange",
            new OidcNativeTokenExchange(challenge.Id, challenge.Nonce, token)
        );

    public Task<HttpResponseMessage> ExchangeNativeAsync(
        OidcNativeChallenge challenge,
        string token,
        string? authorizationCode,
        CancellationToken cancellationToken = default
    ) =>
        Browser.PostAsJsonAsync(
            "/native/exchange",
            new OidcNativeTokenExchange(challenge.Id, challenge.Nonce, token)
            {
                AuthorizationCode = authorizationCode,
            },
            cancellationToken
        );

    /// <summary>
    /// The token endpoint answer of a redeemed code: what Apple recorded on
    /// 2026-12-17 (access_token, token_type, expires_in, refresh_token,
    /// id_token), with the ID token of the same person as NativeToken. A
    /// Google provider answers as Google recorded the same day for iOS and
    /// Android: scope as well, and no refresh_token for a returning user.
    /// </summary>
    public string RedeemedResponse(
        OidcNativeChallenge challenge,
        string failure = "",
        string clientId = "native-client"
    )
    {
        var response = new Dictionary<string, object>
        {
            ["access_token"] = "apple-access-token-canary",
            ["token_type"] = "Bearer",
            ["expires_in"] = 3600,
            ["refresh_token"] = "apple-refresh-token-canary",
        };
        if (Provider.Profile == OidcProviderProfile.Google)
        {
            response["scope"] =
                "openid https://www.googleapis.com/auth/userinfo.email";
        }
        if (failure == "returning-user")
        {
            response.Remove("refresh_token");
        }
        if (failure != "no-id-token")
        {
            response["id_token"] = RedeemedToken(challenge, failure, clientId);
        }
        return System.Text.Json.JsonSerializer.Serialize(response);
    }

    public string RedeemedToken(
        OidcNativeChallenge challenge,
        string failure,
        string clientId
    )
    {
        DateTime now = Clock.Now.UtcDateTime;
        string nonce =
            Provider.NativeClients[0].NonceMode == OidcNonceMode.Raw
                ? challenge.Nonce
                : Convert.ToHexStringLower(
                    SHA256.HashData(Encoding.UTF8.GetBytes(challenge.Nonce))
                );
        var claims = new Dictionary<string, object>
        {
            ["sub"] =
                failure == "other-subject"
                    ? "someone-else"
                    : "external-subject",
            ["nonce"] = failure == "nonce" ? "wrong-nonce" : nonce,
            ["email"] = "owner@example.test",
            ["email_verified"] = "true",
        };
        if (Provider.Profile == OidcProviderProfile.Google)
        {
            // A native code's ID token: aud = azp = the web client id, and
            // no nonce unless a test puts one back.
            claims["azp"] = clientId;
            if (failure is not ("nonce" or "with-nonce"))
            {
                claims.Remove("nonce");
            }
        }
        if (failure == "missing-nonce")
        {
            claims.Remove("nonce");
        }
        if (failure == "azp")
        {
            claims["azp"] = "attacker-client";
        }
        if (failure == "azp-trusted")
        {
            // An authorized party the sign-in accepts, but not the client
            // the code was redeemed for.
            claims["azp"] = "ios-presenter";
        }
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = failure switch
            {
                "other-issuer" => "https://attacker.example.test",
                "google-issuer" => "https://accounts.google.com",
                "bare-issuer" => "accounts.google.com",
                _ => TokenIssuer,
            },
            Audience = failure == "audience" ? "attacker-client" : clientId,
            Claims = claims,
            IssuedAt = now,
            NotBefore = now.AddMinutes(-1),
            Expires =
                failure == "expired" ? now.AddMinutes(-2) : now.AddMinutes(5),
            SigningCredentials = new SigningCredentials(
                new RsaSecurityKey(
                    failure == "signature" ? _wrongSigning : _signing
                )
                {
                    KeyId = "fixture-key",
                },
                SecurityAlgorithms.RsaSha256
            ),
        };
        if (failure == "expired")
        {
            descriptor.NotBefore = now.AddMinutes(-5);
            descriptor.IssuedAt = now.AddMinutes(-5);
        }
        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    public string NativeToken(
        OidcNativeChallenge challenge,
        string failure = "",
        bool multiAudience = false
    )
    {
        DateTime now = Clock.Now.UtcDateTime;
        string nonce =
            Provider.NativeClients[0].NonceMode == OidcNonceMode.Raw
                ? challenge.Nonce
                : Convert.ToHexStringLower(
                    SHA256.HashData(Encoding.UTF8.GetBytes(challenge.Nonce))
                );
        var claims = new Dictionary<string, object>
        {
            ["sub"] = "external-subject",
            ["nonce"] = failure == "nonce" ? "wrong-nonce" : nonce,
            ["email"] = "owner@example.test",
            ["email_verified"] = "true",
            ["amr"] = new[] { "mfa" },
            ["auth_time"] = Clock.Now.ToUnixTimeSeconds(),
        };
        if (IsMicrosoftMultiTenant && !ProfileClaims.ContainsKey("tid"))
        {
            claims["tid"] = MicrosoftDirectoryTenant;
        }
        foreach (KeyValuePair<string, object> claim in ProfileClaims)
        {
            claims.Add(claim.Key, claim.Value);
        }
        if (failure == "raw-nonce")
        {
            claims["nonce"] = challenge.Nonce;
        }
        if (failure == "missing-nonce")
        {
            claims.Remove("nonce");
        }
        if (failure == "old-auth-time")
        {
            claims["auth_time"] = Clock.Now.AddHours(-1).ToUnixTimeSeconds();
        }
        if (failure == "other-subject")
        {
            claims["sub"] = "different-user-with-same-email";
        }
        claims["azp"] = failure == "azp" ? "attacker-client" : "ios-presenter";
        if (failure == "missing-azp")
        {
            claims.Remove("azp");
        }
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer =
                failure == "issuer"
                    ? "https://attacker.example.test"
                    : NativeIssuer ?? TokenIssuer,
            Claims = claims,
            IssuedAt = failure == "future-iat" ? now.AddMinutes(2) : now,
            NotBefore =
                failure == "future-nbf"
                    ? now.AddMinutes(2)
                    : now.AddMinutes(-1),
            Expires =
                failure == "expired" ? now.AddMinutes(-2) : now.AddMinutes(5),
            SigningCredentials = new SigningCredentials(
                new RsaSecurityKey(
                    failure == "signature" || NativeKeyRotated
                        ? _wrongSigning
                        : _signing
                )
                {
                    KeyId = NativeKeyRotated
                        ? "rotated-fixture-key"
                        : "fixture-key",
                },
                SecurityAlgorithms.RsaSha256
            ),
        };
        foreach (
            string audience in multiAudience
                ? new[] { "native-client", "second-native-client" }
                :
                [
                    failure == "audience" ? "attacker-client"
                    : NativeAudience is { } configured ? configured
                    : NativeClient == "other-mobile" ? "other-client"
                    : "native-client",
                ]
        )
        {
            descriptor.Audiences.Add(audience);
        }
        if (failure == "expired")
        {
            descriptor.NotBefore = now.AddMinutes(-5);
            descriptor.IssuedAt = now.AddMinutes(-5);
        }
        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    private void MapNativeEndpoints()
    {
        _product.MapPost(
            "/native/start",
            async (HttpContext http, OidcLoginBridge bridge) =>
            {
                try
                {
                    return Results.Json(
                        await bridge.BeginNativeAsync(
                            http,
                            Provider,
                            NativeClient,
                            Context,
                            NativeBinding
                        )
                    );
                }
                catch (InvalidOperationException error)
                {
                    Assert.Null(error.InnerException);
                    return Results.Json(
                        new { code = "Authentication.ExternalRejected" },
                        statusCode: (int)HttpStatusCode.Unauthorized
                    );
                }
            }
        );
        _product.MapPost(
            "/native/exchange",
            async (
                HttpContext http,
                OidcNativeTokenExchange exchange,
                OidcLoginBridge bridge
            ) =>
            {
                try
                {
                    await bridge.CompleteNativeAsync(
                        http,
                        Provider,
                        NativeClient,
                        exchange,
                        NativeBinding
                    );
                    return Results.NoContent();
                }
                catch (InvalidOperationException error)
                {
                    Assert.Null(error.InnerException);
                    Assert.Equal(
                        "Authentication.ExternalRejected",
                        error.Message
                    );
                    return Results.Json(
                        new { code = error.Message },
                        statusCode: (int)HttpStatusCode.Unauthorized
                    );
                }
            }
        );
    }
}
