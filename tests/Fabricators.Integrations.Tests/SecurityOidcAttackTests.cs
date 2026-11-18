using System.Net;
using System.Security.Cryptography;
using System.Text;
using Fabricators.Application.Security.OpenIdConnect;
using Fabricators.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Fabricators.Integrations.Tests;

/// <summary>
/// Attack tests for the fixed web code flow, native token exchange, Microsoft
/// multitenant validation and BFF origin selection. Every attack is expected to
/// fail.
/// </summary>
public sealed class SecurityOidcAttackTests
{
    private const string OtherTenant = "7c1f5b3e-2d4a-4e6b-9f8c-1a2b3c4d5e6f";

    [Fact]
    public async Task ForgedTokenHarnessAcceptsAnHonestlySignedToken()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        f.RawIdToken = nonce => f.Sign(f.WebClaims(nonce));
        using HttpResponseMessage web = await WebLoginAsync(f);
        Assert.True(web.StatusCode == HttpStatusCode.Redirect, f.Failure);
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        using HttpResponseMessage native = await f.ExchangeNativeAsync(
            challenge,
            f.Sign(f.NativeClaims(challenge))
        );
        Assert.Equal(HttpStatusCode.NoContent, native.StatusCode);
        Assert.Equal(2, f.Completion.Logins.Count);
    }

    [Theory]
    [InlineData("hs256-public-key")]
    [InlineData("embedded-jwk")]
    [InlineData("jku")]
    [InlineData("x5u")]
    [InlineData("unknown-kid")]
    [InlineData("trusted-kid-attacker-key")]
    [InlineData("rs384")]
    [InlineData("ps256")]
    [InlineData("audience-native")]
    [InlineData("audience-empty")]
    [InlineData("azp-other")]
    [InlineData("issuer-slash")]
    [InlineData("issuer-case")]
    [InlineData("nonce-array")]
    public async Task WebCallbackRejectsForgedOrSubstitutedIdToken(
        string attack
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        f.RawIdToken = nonce => WebAttack(f, attack, nonce);
        using HttpResponseMessage result = await WebLoginAsync(f);
        await RejectedAsync(result);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(0, f.Store.Consumed);
    }

    [Theory]
    [InlineData("alg-none", OidcProviderProfile.Google)]
    [InlineData("rs256-empty-signature", OidcProviderProfile.Google)]
    [InlineData("alg-none", OidcProviderProfile.Apple)]
    [InlineData("alg-none", OidcProviderProfile.Microsoft)]
    public async Task WebCallbackRejectsUnsignedIdToken(
        string attack,
        OidcProviderProfile profile
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(profile);
        f.RawIdToken = nonce =>
        {
            Dictionary<string, object?> claims = f.WebClaims(nonce);
            claims["sub"] = "victim-subject";
            return AttackJws.Forge(attack, claims, f.IssuerKeyPair());
        };
        using HttpResponseMessage result = await WebLoginAsync(f);
        await RejectedAsync(result);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(0, f.Store.Consumed);
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("audience")]
    [InlineData("nonce")]
    [InlineData("expired")]
    public async Task UnsignedWebIdTokenStillFailsClaimValidation(string claim)
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        f.RawIdToken = nonce =>
        {
            Dictionary<string, object?> claims = f.WebClaims(nonce);
            switch (claim)
            {
                case "issuer":
                    claims["iss"] = "https://attacker.example.test";
                    break;
                case "audience":
                    claims["aud"] = "attacker-client";
                    break;
                case "nonce":
                    claims["nonce"] = "attacker-nonce";
                    break;
                case "expired":
                    claims["exp"] = DateTimeOffset
                        .UtcNow.AddMinutes(-5)
                        .ToUnixTimeSeconds();
                    break;
            }
            return AttackJws.Forge("alg-none", claims, f.IssuerKeyPair());
        };
        using HttpResponseMessage result = await WebLoginAsync(f);
        await RejectedAsync(result);
        Assert.Empty(f.Completion.Logins);
    }

    [Fact]
    public async Task MicrosoftCommonWebRejectsUnsignedIdToken()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            OidcProviderProfile.Microsoft,
            bff: true,
            microsoftTenantId: "common"
        );
        f.RawIdToken = nonce =>
            AttackJws.Forge("alg-none", f.WebClaims(nonce), f.IssuerKeyPair());
        using HttpResponseMessage result = await WebLoginAsync(f);
        await RejectedAsync(result);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(0, f.Store.Consumed);
    }

    [Fact]
    public async Task WebCallbackRejectsMultipleAudiencesWithoutAuthorizedParty()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        f.RawIdToken = nonce => WebAttack(f, "multi-audience-no-azp", nonce);
        using HttpResponseMessage result = await WebLoginAsync(f);
        await RejectedAsync(result);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(0, f.Store.Consumed);
    }

    [Fact]
    public async Task WebCallbackAcceptsMultipleAudiencesWithClientAuthorizedParty()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        f.RawIdToken = nonce =>
        {
            Dictionary<string, object?> claims = f.WebClaims(nonce);
            claims["aud"] = new[] { f.Provider.ClientId, "second-client" };
            claims["azp"] = f.Provider.ClientId;
            return f.Sign(claims);
        };
        using HttpResponseMessage result = await WebLoginAsync(f);
        Assert.True(result.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Single(f.Completion.Logins);
    }

    [Fact]
    public async Task WebCallbackRejectsNonStringSubject()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        f.RawIdToken = nonce => WebAttack(f, "numeric-subject", nonce);
        using HttpResponseMessage result = await WebLoginAsync(f);
        await RejectedAsync(result);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(0, f.Store.Consumed);
    }

    [Theory]
    [InlineData("")]
    [InlineData("common")]
    public async Task WebCallbackRejectsDuplicateClaimMembers(
        string microsoftMode
    )
    {
        await using OidcFixture f =
            microsoftMode.Length == 0
                ? await OidcFixture.StartAsync()
                : await OidcFixture.StartAsync(
                    OidcProviderProfile.Microsoft,
                    bff: true,
                    microsoftTenantId: microsoftMode
                );
        f.RawIdToken = nonce =>
            microsoftMode.Length == 0
                ? WebAttack(f, "duplicate-subject", nonce)
                : MicrosoftAttack(f, f.WebClaims(nonce), "duplicate-tenant");
        using HttpResponseMessage result = await WebLoginAsync(f);
        await RejectedAsync(result);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(0, f.Store.Consumed);
    }

    [Theory]
    [InlineData("alg-none")]
    [InlineData("hs256-public-key")]
    [InlineData("embedded-jwk")]
    [InlineData("jku")]
    [InlineData("x5u")]
    [InlineData("unknown-kid")]
    [InlineData("trusted-kid-attacker-key")]
    [InlineData("rs384")]
    [InlineData("ps256")]
    [InlineData("rs256-empty-signature")]
    [InlineData("audience-unapproved-extra")]
    [InlineData("audience-empty")]
    [InlineData("audience-duplicate")]
    [InlineData("audience-case")]
    [InlineData("audience-web-client")]
    [InlineData("azp-audience-not-party")]
    [InlineData("azp-case")]
    [InlineData("azp-array")]
    [InlineData("issuer-slash")]
    [InlineData("nonce-array")]
    [InlineData("numeric-subject")]
    [InlineData("duplicate-subject")]
    [InlineData("duplicate-nonce")]
    [InlineData("duplicate-issuer")]
    [InlineData("duplicate-azp")]
    [InlineData("string-iat")]
    [InlineData("fractional-iat")]
    public async Task NativeExchangeRejectsForgedOrSubstitutedIdToken(
        string attack
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        using HttpResponseMessage result = await f.ExchangeNativeAsync(
            challenge,
            NativeAttack(f, attack, challenge)
        );
        await RejectedAsync(result);
        Assert.Equal(0, f.Store.Consumed);
        Assert.Empty(f.Completion.Logins);
        using HttpResponseMessage retry = await f.ExchangeNativeAsync(
            challenge,
            f.Sign(f.NativeClaims(challenge))
        );
        Assert.Equal(HttpStatusCode.NoContent, retry.StatusCode);
    }

    [Theory]
    [InlineData(OidcNonceMode.Sha256Hex, "double-hash")]
    [InlineData(OidcNonceMode.Raw, "hash-in-raw-mode")]
    [InlineData(OidcNonceMode.Sha256Hex, "raw-client-for-hashed-challenge")]
    [InlineData(OidcNonceMode.Sha256Hex, "uppercase-hex")]
    public async Task NativeNonceModesCannotBeConfused(
        OidcNonceMode mode,
        string attack
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            OidcProviderProfile.Apple,
            nonceMode: mode
        );
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        Dictionary<string, object?> claims = f.NativeClaims(challenge);
        string hash = Hex(challenge.Nonce);
        switch (attack)
        {
            case "double-hash":
                claims["nonce"] = Hex(hash);
                break;
            case "hash-in-raw-mode":
                claims["nonce"] = hash;
                break;
            case "uppercase-hex":
                claims["nonce"] = hash.ToUpperInvariant();
                break;
            case "raw-client-for-hashed-challenge":
                f.NativeClient = "other-mobile";
                claims["aud"] = "other-client";
                claims.Remove("azp");
                claims["nonce"] = challenge.Nonce;
                break;
        }
        using HttpResponseMessage result = await f.ExchangeNativeAsync(
            challenge,
            f.Sign(claims)
        );
        await RejectedAsync(result);
        Assert.Equal(0, f.Store.Consumed);
        Assert.Empty(f.Completion.Logins);
    }

    public static TheoryData<string, string, bool> MicrosoftAttacks()
    {
        var data = new TheoryData<string, string, bool>();
        string[] common =
        [
            "tenant-mismatch",
            "uppercase-tenant",
            "missing-tenant",
            "tenant-array",
            "v1-issuer",
            "issuer-slash",
            "sovereign-issuer",
            "alias-issuer",
            "template-issuer",
            "empty-tenant",
        ];
        foreach (bool native in new[] { false, true })
        {
            foreach (string attack in common)
            {
                data.Add("common", attack, native);
            }
            if (native)
            {
                data.Add("common", "duplicate-tenant", native);
            }
            data.Add("organizations", "consumer-tenant", native);
            data.Add("consumers", "organization-tenant", native);
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(MicrosoftAttacks))]
    public async Task MicrosoftMultitenantRejectsIssuerAndTenantConfusion(
        string mode,
        string attack,
        bool native
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            OidcProviderProfile.Microsoft,
            bff: true,
            microsoftTenantId: mode
        );
        if (native)
        {
            OidcNativeChallenge challenge = await f.BeginNativeAsync();
            using HttpResponseMessage result = await f.ExchangeNativeAsync(
                challenge,
                MicrosoftAttack(f, f.NativeClaims(challenge), attack)
            );
            await RejectedAsync(result);
            Assert.Equal(0, f.Store.Consumed);
        }
        else
        {
            f.RawIdToken = nonce =>
                MicrosoftAttack(f, f.WebClaims(nonce), attack);
            using HttpResponseMessage result = await WebLoginAsync(f);
            await RejectedAsync(result);
            Assert.Equal(0, f.Store.Consumed);
        }
        Assert.Empty(f.Completion.Logins);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MicrosoftTenantSpecificKeyCannotSignAnotherTenant(
        bool sameTenant
    )
    {
        const string tenant = "2f453bd6-e97e-4835-9b56-65e1bdd059d0";
        using var signing = RSA.Create(2048);
        JsonWebKey key = JsonWebKeyConverter.ConvertFromRSASecurityKey(
            new RsaSecurityKey(signing.ExportParameters(false))
            {
                KeyId = "tenant-key",
            }
        );
        key.AdditionalData["issuer"] =
            "https://login.microsoftonline.com/" + OtherTenant + "/v2.0";
        string tokenTenant = sameTenant ? OtherTenant : tenant;
        TokenValidationResult result = await ValidateMicrosoftAsync(
            "common",
            key,
            signing,
            tokenTenant
        );
        Assert.Equal(sameTenant, result.IsValid);
    }

    [Fact]
    public async Task MicrosoftKeyIssuerValidationRejectsUnsignedTokenExplicitly()
    {
        const string tenant = "2f453bd6-e97e-4835-9b56-65e1bdd059d0";
        using var signing = RSA.Create(2048);
        JsonWebKey key = JsonWebKeyConverter.ConvertFromRSASecurityKey(
            new RsaSecurityKey(signing.ExportParameters(false))
            {
                KeyId = "tenant-key",
            }
        );
        key.AdditionalData["issuer"] =
            "https://login.microsoftonline.com/{tenantid}/v2.0";
        var parameters = new TokenValidationParameters
        {
            ValidAudience = "client",
            RequireSignedTokens = false,
            ConfigurationManager =
                new StaticConfigurationManager<OpenIdConnectConfiguration>(
                    new OpenIdConnectConfiguration
                    {
                        Issuer =
                            "https://login.microsoftonline.com/{tenantid}/v2.0",
                        JsonWebKeySet = new JsonWebKeySet { Keys = { key } },
                    }
                ),
        };
        MicrosoftOidcValidation.Configure(
            parameters,
            new OidcProvider(
                "microsoft",
                OidcProviderProfile.Microsoft,
                "client",
                new Uri("https://app.example.test"),
                "common"
            )
        );
        string token = AttackJws.Unsigned(
            AttackJws.Json(
                new()
                {
                    ["iss"] =
                        "https://login.microsoftonline.com/" + tenant + "/v2.0",
                    ["tid"] = tenant,
                    ["aud"] = "client",
                    ["exp"] = DateTimeOffset
                        .UtcNow.AddMinutes(5)
                        .ToUnixTimeSeconds(),
                }
            )
        );

        TokenValidationResult result =
            await new JsonWebTokenHandler().ValidateTokenAsync(
                token,
                parameters
            );

        Assert.False(result.IsValid);
        Assert.IsNotType<NullReferenceException>(result.Exception);
    }

    [Fact]
    public async Task MicrosoftKeyWithoutIssuerMetadataIsRejected()
    {
        using var signing = RSA.Create(2048);
        JsonWebKey key = JsonWebKeyConverter.ConvertFromRSASecurityKey(
            new RsaSecurityKey(signing.ExportParameters(false))
            {
                KeyId = "tenant-key",
            }
        );
        TokenValidationResult result = await ValidateMicrosoftAsync(
            "common",
            key,
            signing,
            OtherTenant
        );
        Assert.False(result.IsValid);
    }

    [Fact]
    public async Task ConsumedIntentCannotBeReplayedWithAFreshCode()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcBrowserStart start = await f.BeginIsolatedAsync();
        OidcCallback first = await f.AuthorizeAsync(start);
        OidcCallback second = await f.AuthorizeAsync(start);
        using HttpResponseMessage completed = await f.CallbackAsync(
            start,
            first
        );
        Assert.Equal(HttpStatusCode.Redirect, completed.StatusCode);
        using HttpResponseMessage replay = await f.CallbackAsync(start, second);
        await RejectedAsync(replay);
        Assert.Equal(2, f.TokenRequests);
        Assert.Single(f.Completion.Logins);
        Assert.Equal(1, f.Store.Consumed);
    }

    [Fact]
    public async Task AttackerCallbackCannotCompleteInTheVictimBrowser()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcBrowserStart attacker = await f.BeginIsolatedAsync();
        OidcBrowserStart victim = await f.BeginIsolatedAsync();
        OidcCallback attackerCallback = await f.AuthorizeAsync(attacker);
        using HttpResponseMessage swapped = await f.CallbackAsync(
            victim,
            attackerCallback
        );
        await RejectedAsync(swapped);
        Assert.Equal(0, f.TokenRequests);
        Assert.Equal(0, f.Store.Consumed);
        using HttpResponseMessage honest = await f.CallbackAsync(
            victim,
            await f.AuthorizeAsync(victim)
        );
        Assert.Equal(HttpStatusCode.Redirect, honest.StatusCode);
        Assert.Single(f.Completion.Logins);
    }

    [Fact]
    public async Task VictimStateWithAttackerBindingCookieIsRejected()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcBrowserStart victim = await f.BeginIsolatedAsync();
        OidcBrowserStart attacker = await f.BeginIsolatedAsync();
        string binding = Cookie(attacker.Cookies, "__Host-foundation.oidc.");
        string cookies = string.Join(
            "; ",
            victim
                .Cookies.Split("; ")
                .Where(cookie =>
                    !cookie.StartsWith(
                        "__Host-foundation.oidc.",
                        StringComparison.Ordinal
                    )
                )
                .Append(binding)
        );
        using HttpResponseMessage result = await f.CallbackAsync(
            victim with
            {
                Cookies = cookies,
            },
            await f.AuthorizeAsync(victim)
        );
        await RejectedAsync(result);
        Assert.Equal(0, f.Store.Consumed);
        Assert.Empty(f.Completion.Logins);
    }

    [Theory]
    [InlineData("binding-value")]
    [InlineData("binding-renamed")]
    [InlineData("nonce-missing")]
    [InlineData("nonce-renamed")]
    [InlineData("correlation-value")]
    public async Task TamperedFlowCookiesNeverConsumeTheIntent(string tamper)
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcBrowserStart start = await f.BeginIsolatedAsync();
        string[] cookies = start.Cookies.Split("; ");
        string Change(string cookie)
        {
            string name = cookie.Split('=', 2)[0];
            return tamper switch
            {
                "binding-value"
                    when name.StartsWith(
                        "__Host-foundation.oidc.",
                        StringComparison.Ordinal
                    ) => name + "=" + new string('a', 43),
                "binding-renamed"
                    when name.StartsWith(
                        "__Host-foundation.oidc.",
                        StringComparison.Ordinal
                    ) => "__Host-foundation.oidc."
                    + new string('c', 43)
                    + "="
                    + cookie.Split('=', 2)[1],
                "nonce-missing"
                    when name.StartsWith(
                        ".AspNetCore.OpenIdConnect.Nonce.",
                        StringComparison.Ordinal
                    ) => "",
                "nonce-renamed"
                    when name.StartsWith(
                        ".AspNetCore.OpenIdConnect.Nonce.",
                        StringComparison.Ordinal
                    ) => name + "x=" + cookie.Split('=', 2)[1],
                "correlation-value"
                    when name.StartsWith(
                        ".AspNetCore.Correlation.",
                        StringComparison.Ordinal
                    ) => name + "=tampered",
                _ => cookie,
            };
        }
        using HttpResponseMessage result = await f.CallbackAsync(
            start with
            {
                Cookies = string.Join(
                    "; ",
                    cookies.Select(Change).Where(value => value.Length > 0)
                ),
            },
            await f.AuthorizeAsync(start)
        );
        await RejectedAsync(result);
        Assert.Equal(0, f.Store.Consumed);
        Assert.Empty(f.Completion.Logins);
    }

    [Theory]
    [InlineData("front-channel-id-token")]
    [InlineData("front-channel-access-token")]
    [InlineData("post-for-query-profile")]
    [InlineData("unlisted-host")]
    [InlineData("plain-http")]
    public async Task CallbackShapeAndOriginAreCheckedBeforeTokenExchange(
        string attack
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcBrowserStart start = await f.BeginIsolatedAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        var values = new Dictionary<string, string?>
        {
            ["code"] = callback.Code,
            ["state"] = callback.State,
        };
        if (attack == "front-channel-id-token")
        {
            values["id_token"] = f.Sign(f.WebClaims("x"));
        }
        if (attack == "front-channel-access-token")
        {
            values["access_token"] = "attacker-access-token";
        }
        Uri origin = attack switch
        {
            "unlisted-host" => new Uri("https://evil.example.test"),
            "plain-http" => new Uri("http://login.example.test"),
            _ => f.Provider.PublicOrigin,
        };
        using var request = new HttpRequestMessage(
            attack == "post-for-query-profile"
                ? HttpMethod.Post
                : HttpMethod.Get,
            new Uri(
                origin,
                attack == "post-for-query-profile"
                    ? f.Provider.CallbackPath
                    : QueryHelpers.AddQueryString(
                        f.Provider.CallbackPath,
                        values
                    )
            )
        );
        if (attack == "post-for-query-profile")
        {
            request.Content = new FormUrlEncodedContent(values!);
        }
        request.Headers.Add("Cookie", start.Cookies);
        using HttpResponseMessage result = await f.Browser.SendAsync(request);
        Assert.NotEqual(HttpStatusCode.Redirect, result.StatusCode);
        Assert.Null(result.Headers.Location);
        Assert.Equal(0, f.TokenRequests);
        Assert.Equal(0, f.Store.Consumed);
        Assert.Empty(f.Completion.Logins);
    }

    [Theory]
    [InlineData("https://evil.example.test")]
    [InlineData("https://login.example.test.evil.example")]
    [InlineData("https://login.example.test:8443")]
    public async Task StartOnUnlistedHostNeverReachesTheProvider(string host)
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            new Uri(new Uri(host), "/start")
        )
        {
            Content = new StringContent(
                "{}",
                Encoding.UTF8,
                "application/json"
            ),
        };
        request.Headers.Add("Origin", host);
        using HttpResponseMessage result = await f.Browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
        Assert.Null(result.Headers.Location);
        Assert.False(result.Headers.Contains("Set-Cookie"));
    }

    [Theory]
    [InlineData("https://evil.example.test")]
    [InlineData("https://login.example.test/other")]
    [InlineData("http://login.example.test")]
    [InlineData("https://login.example.test:8443")]
    [InlineData("throw")]
    public async Task BffRejectsAResolvedOriginOutsideTheAllowlist(
        string resolved
    )
    {
        bool reached = false;
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseTestServer();
        await using WebApplication app = builder.Build();
        app.UseFoundationOidcBff(
            new OidcBffOptions(new Uri("https://login.example.test"), "/api")
            {
                AdditionalPublicOrigins =
                [
                    new Uri("https://second.example.test"),
                ],
            },
            (_, _) => ValueTask.FromResult(true),
            (_, _) =>
                resolved == "throw"
                    ? throw new InvalidOperationException("resolver failure")
                    : ValueTask.FromResult(new Uri(resolved))
        );
        app.Run(http =>
        {
            reached = true;
            return http.Response.WriteAsync(http.Request.Host.Value ?? "");
        });
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        using HttpResponseMessage result = await client.GetAsync(
            "https://private-api.example.test/auth/oidc/callback/test-provider"
        );
        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
        Assert.False(reached);
    }

    private static async Task<HttpResponseMessage> WebLoginAsync(OidcFixture f)
    {
        OidcBrowserStart start = await f.BeginIsolatedAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        return await f.CallbackAsync(start, callback);
    }

    private static string WebAttack(OidcFixture f, string attack, string nonce)
    {
        Dictionary<string, object?> claims = f.WebClaims(nonce);
        switch (attack)
        {
            case "audience-native":
                claims["aud"] = "native-client";
                break;
            case "audience-empty":
                claims["aud"] = Array.Empty<string>();
                break;
            case "multi-audience-no-azp":
                claims["aud"] = new[]
                {
                    f.Provider.ClientId,
                    "attacker-client",
                };
                break;
            case "azp-other":
                claims["azp"] = "attacker-client";
                break;
            case "issuer-slash":
                claims["iss"] = f.TokenIssuer + "/";
                break;
            case "issuer-case":
                claims["iss"] = f.TokenIssuer.ToUpperInvariant();
                break;
            case "nonce-array":
                claims["nonce"] = new[] { nonce, "attacker-nonce" };
                break;
            case "numeric-subject":
                claims["sub"] = 4242;
                break;
            case "duplicate-subject":
                return AttackJws.Sign(
                    AttackJws.Header,
                    AttackJws.Member(
                        AttackJws.Json(claims),
                        "\"sub\":\"victim-subject\""
                    ),
                    f.IssuerKeyPair()
                );
            default:
                return AttackJws.Forge(attack, claims, f.IssuerKeyPair());
        }
        return f.Sign(claims);
    }

    private static string NativeAttack(
        OidcFixture f,
        string attack,
        OidcNativeChallenge challenge
    )
    {
        Dictionary<string, object?> claims = f.NativeClaims(challenge);
        string json = AttackJws.Json(claims);
        string? duplicate = attack switch
        {
            "duplicate-subject" => "\"sub\":\"victim-subject\"",
            "duplicate-nonce" => "\"nonce\":\"attacker-nonce\"",
            "duplicate-issuer" => "\"iss\":\"https://attacker.example.test\"",
            "duplicate-azp" => "\"azp\":\"attacker-client\"",
            _ => null,
        };
        if (duplicate is not null)
        {
            return AttackJws.Sign(
                AttackJws.Header,
                AttackJws.Member(json, duplicate),
                f.IssuerKeyPair()
            );
        }
        switch (attack)
        {
            case "audience-unapproved-extra":
                claims["aud"] = new[] { "native-client", "attacker-client" };
                break;
            case "audience-empty":
                claims["aud"] = Array.Empty<string>();
                break;
            case "audience-duplicate":
                claims["aud"] = new[] { "native-client", "native-client" };
                break;
            case "audience-case":
                claims["aud"] = "Native-Client";
                break;
            case "audience-web-client":
                claims["aud"] = f.Provider.ClientId;
                break;
            case "azp-audience-not-party":
                claims["azp"] = "second-native-client";
                break;
            case "azp-case":
                claims["azp"] = "IOS-Presenter";
                break;
            case "azp-array":
                claims["azp"] = new[] { "ios-presenter" };
                break;
            case "issuer-slash":
                claims["iss"] = f.TokenIssuer + "/";
                break;
            case "nonce-array":
                claims["nonce"] = new[] { claims["nonce"] };
                break;
            case "numeric-subject":
                claims["sub"] = 4242;
                break;
            case "string-iat":
                claims["iat"] = claims["iat"]!.ToString();
                break;
            case "fractional-iat":
                claims["iat"] = (long)claims["iat"]! - 0.5;
                break;
            default:
                return AttackJws.Forge(attack, claims, f.IssuerKeyPair());
        }
        return f.Sign(claims);
    }

    private static string MicrosoftAttack(
        OidcFixture f,
        Dictionary<string, object?> claims,
        string attack
    )
    {
        const string tenant = "2f453bd6-e97e-4835-9b56-65e1bdd059d0";
        const string host = "https://login.microsoftonline.com/";
        void Set(string issuer, string? tid)
        {
            claims["iss"] = issuer;
            if (tid is null)
            {
                claims.Remove("tid");
            }
            else
            {
                claims["tid"] = tid;
            }
        }
        switch (attack)
        {
            case "tenant-mismatch":
                Set(host + tenant + "/v2.0", OtherTenant);
                break;
            case "uppercase-tenant":
                Set(
                    host + tenant.ToUpperInvariant() + "/v2.0",
                    tenant.ToUpperInvariant()
                );
                break;
            case "missing-tenant":
                Set(host + tenant + "/v2.0", null);
                break;
            case "tenant-array":
                claims["iss"] = host + tenant + "/v2.0";
                claims["tid"] = new[] { tenant, tenant };
                break;
            case "duplicate-tenant":
                Set(host + tenant + "/v2.0", tenant);
                return AttackJws.Sign(
                    AttackJws.Header,
                    AttackJws.Member(
                        AttackJws.Json(claims),
                        "\"tid\":\"" + OtherTenant + "\""
                    ),
                    f.IssuerKeyPair()
                );
            case "v1-issuer":
                Set("https://sts.windows.net/" + tenant + "/", tenant);
                break;
            case "issuer-slash":
                Set(host + tenant + "/v2.0/", tenant);
                break;
            case "sovereign-issuer":
                Set(
                    "https://login.microsoftonline.us/" + tenant + "/v2.0",
                    tenant
                );
                break;
            case "alias-issuer":
                Set(host + "common/v2.0", "common");
                break;
            case "template-issuer":
                Set(host + "{tenantid}/v2.0", "{tenantid}");
                break;
            case "empty-tenant":
                Set(
                    host + Guid.Empty.ToString("D") + "/v2.0",
                    Guid.Empty.ToString("D")
                );
                break;
            case "consumer-tenant":
                Set(
                    host + OidcProvider.MicrosoftConsumerTenant + "/v2.0",
                    OidcProvider.MicrosoftConsumerTenant
                );
                break;
            case "organization-tenant":
                Set(host + tenant + "/v2.0", tenant);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(attack));
        }
        return f.Sign(claims);
    }

    private static async Task<TokenValidationResult> ValidateMicrosoftAsync(
        string mode,
        JsonWebKey key,
        RSA signing,
        string tokenTenant
    )
    {
        var configuration = new OpenIdConnectConfiguration
        {
            Issuer = "https://login.microsoftonline.com/{tenantid}/v2.0",
            JsonWebKeySet = new JsonWebKeySet { Keys = { key } },
            SigningKeys =
            {
                new RsaSecurityKey(signing.ExportParameters(false))
                {
                    KeyId = key.KeyId,
                },
            },
        };
        var parameters = new TokenValidationParameters
        {
            ValidateAudience = true,
            ValidAudience = "client",
            ValidateLifetime = true,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ConfigurationManager =
                new StaticConfigurationManager<OpenIdConnectConfiguration>(
                    configuration
                ),
        };
        MicrosoftOidcValidation.Configure(
            parameters,
            new OidcProvider(
                "microsoft",
                OidcProviderProfile.Microsoft,
                "client",
                new Uri("https://app.example.test"),
                mode
            )
        );
        string token = new JsonWebTokenHandler().CreateToken(
            new SecurityTokenDescriptor
            {
                Audience = "client",
                Issuer =
                    "https://login.microsoftonline.com/"
                    + tokenTenant
                    + "/v2.0",
                Claims = new Dictionary<string, object>
                {
                    ["tid"] = tokenTenant,
                },
                Expires = DateTime.UtcNow.AddMinutes(5),
                SigningCredentials = new SigningCredentials(
                    new RsaSecurityKey(signing) { KeyId = key.KeyId },
                    SecurityAlgorithms.RsaSha256
                ),
            }
        );
        return await new JsonWebTokenHandler().ValidateTokenAsync(
            token,
            parameters
        );
    }

    private static string Cookie(string cookies, string prefix) =>
        cookies
            .Split("; ")
            .Single(cookie =>
                cookie.StartsWith(prefix, StringComparison.Ordinal)
            );

    private static string Hex(string value) =>
        Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(value))
        );

    private static async Task RejectedAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(
            "Authentication.ExternalRejected",
            System
                .Text.Json.JsonDocument.Parse(
                    await response.Content.ReadAsStringAsync()
                )
                .RootElement.GetProperty("code")
                .GetString()
        );
        Assert.Equal("no-store", response.Headers.CacheControl!.ToString());
        Assert.Null(response.Headers.Location);
    }
}
