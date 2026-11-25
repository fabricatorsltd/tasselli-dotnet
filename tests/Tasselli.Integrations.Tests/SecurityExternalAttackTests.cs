using System.Net;
using System.Security.Cryptography;
using System.Text;
using Fabricators.Application.Security.OpenIdConnect;
using Fabricators.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens;

// Skipped FINDING tests reproduce open vulnerabilities until they are fixed.
#pragma warning disable xUnit1004

namespace Fabricators.Integrations.Tests;

/// <summary>
/// Attack tests for the runtime OIDC/OAuth drivers: forged tokens, tenant and
/// revision confusion, SSRF destinations and OAuth profile substitution.
/// </summary>
public sealed class SecurityExternalAttackTests
{
    [Fact]
    public async Task ForgedTokenHarnessAcceptsAnHonestlySignedRuntimeToken()
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.RawIdToken = (nonce, client) => f.Sign(f.Claims(nonce, client));
        ExternalStart start = await f.BeginIsolatedAsync("tenant-a", "same");
        using HttpResponseMessage result = await f.CompleteAsync(start);
        Assert.Equal(HttpStatusCode.Redirect, result.StatusCode);
        Assert.Single(f.Completion.Logins);
    }

    [Theory]
    [InlineData("hs256-public-key")]
    [InlineData("embedded-jwk")]
    [InlineData("jku")]
    [InlineData("unknown-kid")]
    [InlineData("trusted-kid-attacker-key")]
    [InlineData("rs384")]
    [InlineData("azp-other")]
    [InlineData("audience-other-tenant-client")]
    [InlineData("issuer-slash")]
    public async Task RuntimeCallbackRejectsForgedOrSubstitutedIdToken(
        string attack
    )
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.RawIdToken = (nonce, client) => Attack(f, attack, nonce, client);
        ExternalStart start = await f.BeginIsolatedAsync("tenant-a", "same");
        using HttpResponseMessage result = await f.CompleteAsync(start);
        Assert.Equal(HttpStatusCode.Unauthorized, result.StatusCode);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(1, f.PendingIntents);
    }

    [Theory]
    [InlineData("alg-none")]
    [InlineData("rs256-empty-signature")]
    public async Task RuntimeCallbackRejectsUnsignedIdToken(string attack)
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.RawIdToken = (nonce, client) =>
        {
            Dictionary<string, object?> claims = f.Claims(nonce, client);
            claims["sub"] = "victim-subject";
            return AttackJws.Forge(attack, claims, f.IssuerKeyPair());
        };
        ExternalStart start = await f.BeginIsolatedAsync("tenant-a", "same");
        using HttpResponseMessage result = await f.CompleteAsync(start);
        Assert.Equal(HttpStatusCode.Unauthorized, result.StatusCode);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(1, f.PendingIntents);
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("audience")]
    [InlineData("nonce")]
    public async Task UnsignedRuntimeIdTokenStillFailsClaimValidation(
        string claim
    )
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.RawIdToken = (nonce, client) =>
        {
            Dictionary<string, object?> claims = f.Claims(nonce, client);
            claims[
                claim == "issuer" ? "iss"
                : claim == "audience" ? "aud"
                : "nonce"
            ] = "https://attacker.example.test";
            return AttackJws.Forge("alg-none", claims, f.IssuerKeyPair());
        };
        ExternalStart start = await f.BeginIsolatedAsync("tenant-a", "same");
        using HttpResponseMessage result = await f.CompleteAsync(start);
        Assert.Equal(HttpStatusCode.Unauthorized, result.StatusCode);
        Assert.Empty(f.Completion.Logins);
    }

    [Fact]
    public async Task RuntimeCallbackRejectsMultipleAudiencesWithoutAuthorizedParty()
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.RawIdToken = (nonce, client) =>
            Attack(f, "multi-audience-no-azp", nonce, client);
        ExternalStart start = await f.BeginIsolatedAsync("tenant-a", "same");
        using HttpResponseMessage result = await f.CompleteAsync(start);
        Assert.Equal(HttpStatusCode.Unauthorized, result.StatusCode);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(1, f.PendingIntents);
    }

    [Fact]
    public async Task RuntimeCallbackAcceptsMultipleAudiencesWithClientAuthorizedParty()
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.RawIdToken = (nonce, client) =>
        {
            Dictionary<string, object?> claims = f.Claims(nonce, client);
            claims["aud"] = new[] { client, "second-client" };
            claims["azp"] = client;
            return f.Sign(claims);
        };
        ExternalStart start = await f.BeginIsolatedAsync("tenant-a", "same");
        using HttpResponseMessage result = await f.CompleteAsync(start);
        Assert.Equal(HttpStatusCode.Redirect, result.StatusCode);
        Assert.Single(f.Completion.Logins);
    }

    [Fact]
    public async Task RuntimeCallbackAcceptsFractionalNumericDate()
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.RawIdToken = (nonce, client) =>
        {
            Dictionary<string, object?> claims = f.Claims(nonce, client);
            claims["iat"] = (long)claims["iat"]! + 0.5;
            return f.Sign(claims);
        };
        ExternalStart start = await f.BeginIsolatedAsync("tenant-a", "same");
        using HttpResponseMessage result = await f.CompleteAsync(start);
        Assert.Equal(HttpStatusCode.Redirect, result.StatusCode);
        Assert.Single(f.Completion.Logins);
    }

    [Theory]
    [InlineData("id_token")]
    [InlineData("access_token")]
    public async Task RuntimeCallbackRejectsFrontChannelTokens(string parameter)
    {
        // Query responses are refused by the framework; form_post is not.
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync(oidcFormPost: true);
        ExternalStart start = await f.BeginIsolatedAsync("tenant-a", "same");
        ExternalCallback callback = await f.AuthorizeAsync(start);
        // A hybrid-shaped response the framework would otherwise accept.
        const string accessToken = "front-channel-access-token";
        static string Half(string value) =>
            Base64UrlEncoder.Encode(
                SHA256.HashData(Encoding.ASCII.GetBytes(value))[..16]
            );
        Dictionary<string, object?> claims = f.Claims(
            QueryHelpers.ParseQuery(start.Url.Query)["nonce"]!,
            "oidc-client"
        );
        claims["c_hash"] = Half(callback.Code);
        var values = new Dictionary<string, string?>
        {
            ["code"] = callback.Code,
            ["state"] = callback.State,
            ["id_token"] = f.Sign(claims),
        };
        if (parameter == "access_token")
        {
            claims["at_hash"] = Half(accessToken);
            values["id_token"] = f.Sign(claims);
            values["access_token"] = accessToken;
            values["token_type"] = "Bearer";
        }
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            new Uri(f.PublicOrigin, "/auth/external/callback")
        )
        {
            Content = new FormUrlEncodedContent(values),
        };
        request.Headers.Add("Cookie", start.Cookies);
        using HttpResponseMessage result = await f.Browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.Unauthorized, result.StatusCode);
        Assert.Equal(0, f.TokenRequests);
        Assert.Equal(1, f.PendingIntents);
        Assert.Empty(f.Completion.Logins);
    }

    [Fact]
    public async Task RuntimeCallbackRejectsNonStringSubject()
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.RawIdToken = (nonce, client) =>
            Attack(f, "numeric-subject", nonce, client);
        ExternalStart start = await f.BeginIsolatedAsync("tenant-a", "same");
        using HttpResponseMessage result = await f.CompleteAsync(start);
        Assert.Equal(HttpStatusCode.Unauthorized, result.StatusCode);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(1, f.PendingIntents);
    }

    [Fact]
    public async Task RuntimeCallbackRejectsDuplicateSubjectMembers()
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.RawIdToken = (nonce, client) =>
            Attack(f, "duplicate-subject", nonce, client);
        ExternalStart start = await f.BeginIsolatedAsync("tenant-a", "same");
        using HttpResponseMessage result = await f.CompleteAsync(start);
        Assert.Equal(HttpStatusCode.Unauthorized, result.StatusCode);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(1, f.PendingIntents);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("HS256")]
    [InlineData("RS256 ")]
    [InlineData("rs256")]
    public async Task TenantDefinitionCannotSelectAnUnsafeAlgorithm(
        string algorithm
    )
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.Source.Set(
            f.Oidc("tenant-a", "same") with
            {
                ValidAlgorithms = [algorithm],
            }
        );
        using HttpResponseMessage result = await f.BeginRequestAsync(
            "tenant-a",
            "same"
        );
        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
        Assert.Null(result.Headers.Location);
        Assert.Equal(0, f.PendingIntents);
    }

    [Theory]
    [InlineData("https://169.254.169.254/.well-known/openid-configuration")]
    [InlineData(
        "https://metadata.google.internal/.well-known/openid-configuration"
    )]
    [InlineData("https://localhost:{port}/.well-known/openid-configuration")]
    [InlineData("https://[::1]:{port}/.well-known/openid-configuration")]
    [InlineData(
        "https://[::ffff:127.0.0.1]:{port}/.well-known/openid-configuration"
    )]
    [InlineData("http://127.0.0.1:{port}/.well-known/openid-configuration")]
    [InlineData("https://127.0.0.1:1/.well-known/openid-configuration")]
    public async Task TenantMetadataAddressCannotLeaveTheDriverOrigins(
        string address
    )
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.Source.Set(
            f.Oidc("tenant-a", "same") with
            {
                MetadataAddress = new Uri(
                    address.Replace(
                        "{port}",
                        f.Origin.Port.ToString(
                            System.Globalization.CultureInfo.InvariantCulture
                        ),
                        StringComparison.Ordinal
                    )
                ),
            }
        );
        using HttpResponseMessage result = await f.BeginRequestAsync(
            "tenant-a",
            "same"
        );
        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
        Assert.Equal(0, f.PendingIntents);
    }

    [Theory]
    [InlineData("https://localhost:9/")]
    [InlineData("https://127.0.0.1:9/")]
    [InlineData("https://[::1]:9/")]
    [InlineData("https://[::ffff:127.0.0.1]:9/")]
    [InlineData("https://0.0.0.0:9/")]
    public async Task AllowlistedOriginResolvingToLoopbackIsRefusedBeforeConnect(
        string origin
    )
    {
        using HttpClient client = ExternalHttpClientFactory.Create(
            new ExternalHttpClientPolicy { AllowedOrigins = [new Uri(origin)] }
        );
        HttpRequestException error =
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.GetAsync(new Uri(new Uri(origin), "keys"))
            );
        // A socket attempt would surface as SocketException; these fail before connect.
        Assert.True(
            error.InnerException
                is InvalidOperationException
                    {
                        Message: "External HTTP request rejected.",
                    }
                    or ArgumentException,
            error.InnerException?.ToString()
        );
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("255.255.255.255")]
    [InlineData("224.0.0.1")]
    [InlineData("198.18.0.1")]
    [InlineData("100.100.100.200")]
    [InlineData("::")]
    [InlineData("::ffff:169.254.169.254")]
    [InlineData("::169.254.169.254")]
    [InlineData("2002:a9fe:a9fe::1")]
    [InlineData("2001:0:a9fe:a9fe::1")]
    [InlineData("64:ff9b::a9fe:a9fe")]
    [InlineData("fd00:ec2::254")]
    [InlineData("fec0::1")]
    [InlineData("ff02::1")]
    [InlineData("100::1")]
    public void CloudMetadataAndTransitionAddressesAreNotPublic(
        string address
    ) =>
        Assert.False(
            ExternalHttpClientFactory.IsPublicAddress(IPAddress.Parse(address))
        );

    [Fact(
        Skip = "FINDING: Azure WireServer 168.63.129.16 is treated as a public destination"
    )]
    public void AzureHostAgentAddressIsNotPublic() =>
        Assert.False(
            ExternalHttpClientFactory.IsPublicAddress(
                IPAddress.Parse("168.63.129.16")
            )
        );

    [Fact]
    public async Task SourceReturningAnotherTenantDefinitionIsRejected()
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.Source.SetUnder(new("tenant-a", "same"), f.Oidc("tenant-b", "same"));
        using HttpResponseMessage result = await f.BeginRequestAsync(
            "tenant-a",
            "same"
        );
        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
        Assert.Equal(0, f.PendingIntents);
    }

    [Fact]
    public async Task TenantStateCannotCompleteWithAnotherTenantBrowserBinding()
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart attacker = await f.BeginIsolatedAsync("tenant-a", "same");
        ExternalStart victim = await f.BeginIsolatedAsync("tenant-b", "same");
        ExternalCallback attackerCallback = await f.AuthorizeAsync(attacker);
        using HttpResponseMessage swapped = await f.CallbackAsync(
            attackerCallback,
            victim.Cookies
        );
        Assert.Equal(HttpStatusCode.Unauthorized, swapped.StatusCode);
        Assert.Equal(0, f.TokenRequests);
        Assert.Equal(2, f.PendingIntents);
        using HttpResponseMessage honest = await f.CompleteAsync(victim);
        Assert.Equal(HttpStatusCode.Redirect, honest.StatusCode);
        ValidatedExternalLogin login = Assert.Single(f.Completion.Logins);
        Assert.Equal("tenant-b", login.Intent.Provider.Key.TenantId);
    }

    [Fact]
    public async Task ConcurrentRuntimeCallbacksCompleteAtMostOnce()
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await f.BeginIsolatedAsync("tenant-a", "same");
        ExternalCallback[] callbacks = await Task.WhenAll(
            Enumerable.Range(0, 4).Select(_ => f.AuthorizeAsync(start))
        );
        HttpResponseMessage[] results = await Task.WhenAll(
            callbacks.Select(callback =>
                f.CallbackAsync(callback, start.Cookies)
            )
        );
        try
        {
            Assert.Single(results, result =>
                result.StatusCode == HttpStatusCode.Redirect
            );
            Assert.Single(f.Completion.Logins);
            Assert.Equal(0, f.PendingIntents);
        }
        finally
        {
            foreach (HttpResponseMessage result in results)
            {
                result.Dispose();
            }
        }
    }

    [Theory]
    [InlineData("profile?id=victim")]
    [InlineData("profile/")]
    [InlineData("Profile")]
    [InlineData("users/victim")]
    [InlineData("profile#me")]
    [InlineData("profile;victim")]
    public async Task OAuthDefinitionCannotSubstituteTheSelfProfileEndpoint(
        string path
    )
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.Source.Set(
            f.OAuth("tenant-a", "oauth") with
            {
                UserInfoEndpoint = new Uri(f.Origin, path),
            }
        );
        using HttpResponseMessage result = await f.BeginRequestAsync(
            "tenant-a",
            "oauth"
        );
        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
        Assert.Equal(0, f.PendingIntents);
    }

    [Theory]
    [InlineData("{\"id\":\"1\",\"id\":\"2\"}")]
    [InlineData("{\"id\":{\"value\":\"1\"}}")]
    [InlineData("{\"id\":1.5}")]
    [InlineData("{\"id\":-1}")]
    [InlineData("{\"id\":true}")]
    [InlineData("{\"id\":[\"1\"]}")]
    [InlineData("{\"id\":null}")]
    [InlineData("{\"id\":\"1\",\"verified\":\"true\"}")]
    [InlineData("{\"id\":\"1\",\"verified\":true,\"verified\":false}")]
    [InlineData("{\"id\":\"1\",\"email\":42}")]
    public async Task OAuthProfileReaderRejectsAmbiguousOrMistypedFields(
        string profile
    )
    {
        using var handler = new StaticJson(profile);
        using var client = new HttpClient(handler, disposeHandler: false);
        var context = new ExternalOAuthIdentityContext(
            new ExternalProviderDefinition(
                new("tenant-a", "oauth"),
                "oauth",
                "client-tenant-a",
                "1",
                "oauth-client",
                new Uri("https://api.example.test")
            )
            {
                UserInfoEndpoint = new Uri("https://api.example.test/user"),
            },
            client,
            "server-only-access-token"
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new JsonOAuthIdentityReader(
                verifiedEmailProperty: "verified"
            ).ReadAsync(context, CancellationToken.None)
        );
    }

    [Fact(
        Skip = "FINDING: an OAuth2 runtime definition can label its identities with any issuer, including another provider's"
    )]
    public async Task OAuthDefinitionCannotClaimAnotherProviderIssuer()
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync();
        f.Source.Set(
            f.OAuth("tenant-a", "oauth") with
            {
                Issuer = new Uri("https://accounts.google.com"),
            }
        );
        using HttpResponseMessage result = await f.BeginRequestAsync(
            "tenant-a",
            "oauth"
        );
        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
    }

    private static string Attack(
        ExternalRuntimeFixture f,
        string attack,
        string nonce,
        string client
    )
    {
        Dictionary<string, object?> claims = f.Claims(nonce, client);
        switch (attack)
        {
            case "azp-other":
                claims["azp"] = "attacker-client";
                break;
            case "audience-other-tenant-client":
                claims["aud"] = "client-tenant-b";
                break;
            case "multi-audience-no-azp":
                claims["aud"] = new[] { client, "attacker-client" };
                break;
            case "issuer-slash":
                claims["iss"] = f.Origin.AbsoluteUri;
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

    private sealed class StaticJson(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        body,
                        Encoding.UTF8,
                        "application/json"
                    ),
                }
            );
    }
}
