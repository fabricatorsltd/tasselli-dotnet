using System.Net;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

public sealed class OidcNativeTests
{
    [Theory]
    [InlineData(OidcProviderProfile.Google, OidcNonceMode.Raw)]
    [InlineData(OidcProviderProfile.Apple, OidcNonceMode.Sha256Hex)]
    [InlineData(OidcProviderProfile.Microsoft, OidcNonceMode.Raw)]
    public async Task NativeSdkTokenCompletesOnceWithoutCookiesOrProviderSecrets(
        OidcProviderProfile profile,
        OidcNonceMode mode
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            profile,
            nonceMode: mode
        );
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        string token = f.NativeToken(challenge);
        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            token
        );
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl!.ToString());
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.Null(response.Headers.Location);
        ValidatedOidcLogin login = Assert.Single(f.Completion.Logins);
        Assert.Equal("external-subject", login.Identity.Subject);
        Assert.True(login.Identity.EmailVerified);
        Assert.Equal(f.Context, login.Intent.Context);
        Assert.DoesNotContain(token, login.ToString());
        Assert.DoesNotContain(challenge.Nonce, login.Intent.BrowserBindingHash);
        Assert.Equal(0, f.TokenRequests);
        using HttpResponseMessage replay = await f.ExchangeNativeAsync(
            challenge,
            token
        );
        await RejectedAsync(replay);
        Assert.Single(f.Completion.Logins);
    }

    [Theory]
    [InlineData("signature")]
    [InlineData("issuer")]
    [InlineData("audience")]
    [InlineData("azp")]
    [InlineData("nonce")]
    [InlineData("missing-nonce")]
    [InlineData("expired")]
    [InlineData("future-iat")]
    [InlineData("future-nbf")]
    public async Task InvalidTokensNeverConsumeTheBoundIntent(string failure)
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        using HttpResponseMessage result = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge, failure)
        );
        await RejectedAsync(result);
        Assert.Equal(0, f.Store.Consumed);
        Assert.Empty(f.Completion.Logins);
        using HttpResponseMessage retry = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge)
        );
        Assert.Equal(HttpStatusCode.NoContent, retry.StatusCode);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ApprovedAudiencesAndAuthorizedPartyAreExplicit(bool multi)
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge, "good-azp", multi)
        );
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    [Fact]
    public async Task MultipleAudiencesRequireAnApprovedAuthorizedParty()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge, "missing-azp", multiAudience: true)
        );
        await RejectedAsync(response);
    }

    [Fact]
    public async Task ConfiguredAuthorizedPartiesRequireAzpForASingleAudience()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge, "missing-azp")
        );
        await RejectedAsync(response);
        Assert.Equal(0, f.Store.Consumed);
        Assert.Empty(f.Completion.Logins);
    }

    [Fact]
    public async Task EmptyAuthorizedPartiesKeepAzpOptionalForASingleAudience()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        f.NativeClient = "other-mobile";
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge, "missing-azp")
        );
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    [Fact]
    public async Task HashedNonceDoesNotFallBackToRaw()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            OidcProviderProfile.Apple,
            nonceMode: OidcNonceMode.Sha256Hex
        );
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge, "raw-nonce")
        );
        await RejectedAsync(response);
        Assert.Equal(0, f.Store.Consumed);
    }

    [Theory]
    [InlineData("binding")]
    [InlineData("client")]
    [InlineData("nonce")]
    [InlineData("expired")]
    [InlineData("unknown-intent")]
    public async Task ChallengeIsBoundToTheClientNonceAndLifetime(
        string failure
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        switch (failure)
        {
            case "binding":
                f.NativeBinding = new('x', 43);
                break;
            case "client":
                f.NativeClient = "other-mobile";
                break;
            case "nonce":
                challenge = challenge with { Nonce = new('n', 43) };
                break;
            case "unknown-intent":
                challenge = challenge with { Id = new('i', 43) };
                break;
            case "expired":
                f.Clock.Now = f.Clock.Now.AddMinutes(6);
                break;
        }
        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge)
        );
        await RejectedAsync(response);
        Assert.Equal(0, f.Store.Consumed);
        Assert.Empty(f.Completion.Logins);
    }

    [Fact]
    public async Task ConcurrentExchangeHasOneWinnerAndRechecksProductAdmission()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        string token = f.NativeToken(challenge);
        HttpResponseMessage[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 6)
                .Select(_ => f.ExchangeNativeAsync(challenge, token))
        );
        try
        {
            Assert.Single(results, result =>
                result.StatusCode == HttpStatusCode.NoContent
            );
            Assert.Single(f.Completion.Logins);
        }
        finally
        {
            foreach (HttpResponseMessage result in results)
            {
                result.Dispose();
            }
        }
        challenge = await f.BeginNativeAsync();
        f.Completion.Reject = true;
        using HttpResponseMessage rejected = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge)
        );
        await RejectedAsync(rejected);
        Assert.Single(f.Completion.Logins);
        Assert.Equal(2, f.Store.Consumed);
    }

    [Fact]
    public void SensitiveNativeDtosHaveRedactedStringRepresentations()
    {
        var challenge = new OidcNativeChallenge(
            "secret-id",
            "secret-nonce",
            DateTimeOffset.UtcNow
        );
        var exchange = new OidcNativeTokenExchange(
            challenge.Id,
            challenge.Nonce,
            "secret-token"
        );
        Assert.DoesNotContain("secret", challenge.ToString());
        Assert.DoesNotContain("secret", exchange.ToString());
    }

    [Theory]
    [InlineData("success")]
    [InlineData("session")]
    [InlineData("other-subject")]
    [InlineData("old-auth-time")]
    public async Task NativeReauthenticationRequiresFreshSameLinkedIdentityAndLiveSession(
        string change
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            reauthentication: true
        );
        var binding = new OidcReauthenticationContext(
            new("cloud", TestUserIds.Of("oidc-only-user")),
            Guid.NewGuid(),
            new('a', 64),
            f.Origin.AbsoluteUri.TrimEnd('/'),
            "external-subject",
            new('c', 64),
            TimeSpan.FromMinutes(2)
        );
        f.Context = new(
            "trusted-operation",
            OidcLoginPurpose.Reauthenticate,
            "/confirmed"
        )
        {
            Reauthentication = binding,
        };
        f.Reauthentication.Expected = binding;
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        if (change == "session")
        {
            f.Reauthentication.SessionActive = false;
        }
        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge, change)
        );
        if (change == "success")
        {
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            Assert.Single(f.Reauthentication.Verifications);
        }
        else
        {
            await RejectedAsync(response);
            Assert.Empty(f.Reauthentication.Verifications);
        }
        Assert.Empty(f.Completion.Logins);
    }

    [Fact]
    public async Task SigningKeyRolloverRefreshesDiscoveryWithoutConsumingFailedAttempts()
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        OidcNativeChallenge initial = await f.BeginNativeAsync();
        using (
            HttpResponseMessage response = await f.ExchangeNativeAsync(
                initial,
                f.NativeToken(initial)
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        }
        f.NativeKeyRotated = true;
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        string token = f.NativeToken(challenge);
        for (int attempt = 0; attempt < 40; attempt++)
        {
            using HttpResponseMessage response = await f.ExchangeNativeAsync(
                challenge,
                token
            );
            if (response.StatusCode == HttpStatusCode.NoContent)
            {
                Assert.Equal(2, f.Store.Consumed);
                Assert.Equal(2, f.Completion.Logins.Count);
                return;
            }
            await RejectedAsync(response);
            Assert.Equal(1, f.Store.Consumed);
            await Task.Delay(50);
        }
        Assert.Fail(
            "Signing-key rollover did not refresh the issuer configuration."
        );
    }

    // Times at whole seconds, each at the edge of its window: the 30 second
    // skew for exp, nbf and iat, a minute ahead for auth_time, nbf before
    // exp, and zero for iat and auth_time.
    [Theory]
    [InlineData("exp", -30, false)]
    [InlineData("exp", -29, true)]
    [InlineData("nbf", 30, true)]
    [InlineData("nbf", 31, false)]
    [InlineData("nbf-exp", 0, false)]
    [InlineData("nbf-exp", -1, true)]
    [InlineData("iat", 30, true)]
    [InlineData("iat", 31, false)]
    [InlineData("iat-zero", 0, true)]
    [InlineData("auth_time", 60, true)]
    [InlineData("auth_time", 61, false)]
    [InlineData("auth_time-zero", 0, true)]
    public async Task NativeTokenTimesAreBoundedInclusively(
        string claim,
        long offset,
        bool accepted
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync();
        f.Clock.Now = DateTimeOffset.FromUnixTimeSeconds(
            f.Clock.Now.ToUnixTimeSeconds()
        );
        long now = f.Clock.Now.ToUnixTimeSeconds();
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        Dictionary<string, object?> claims = f.NativeClaims(challenge);
        switch (claim)
        {
            case "nbf-exp":
                claims["exp"] = now + 10;
                claims["nbf"] = now + 10 + offset;
                break;
            case "iat-zero":
                claims["iat"] = 0L;
                break;
            case "auth_time-zero":
                claims["auth_time"] = 0L;
                break;
            default:
                claims[claim] = now + offset;
                break;
        }

        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.Sign(claims)
        );

        if (accepted)
        {
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            Assert.Single(f.Completion.Logins);
        }
        else
        {
            await RejectedAsync(response);
            Assert.Empty(f.Completion.Logins);
        }
    }

    // A client without configured parties still needs azp once a token
    // names more than one audience.
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public async Task MultipleAudiencesNeedAzpEvenWithoutConfiguredParties(
        bool withParty,
        bool accepted
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            provider: provider =>
                provider with
                {
                    NativeClients =
                    [
                        new(
                            "open-mobile",
                            ["native-client", "second-native-client"]
                        ),
                    ],
                }
        );
        f.NativeClient = "open-mobile";
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        Dictionary<string, object?> claims = f.NativeClaims(challenge);
        claims["aud"] = new[] { "native-client", "second-native-client" };
        if (withParty)
        {
            claims["azp"] = "native-client";
        }
        else
        {
            claims.Remove("azp");
        }

        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.Sign(claims)
        );

        if (accepted)
        {
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        }
        else
        {
            await RejectedAsync(response);
            Assert.Empty(f.Completion.Logins);
        }
    }

    private static async Task RejectedAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(
            "{\"code\":\"Authentication.ExternalRejected\"}",
            await response.Content.ReadAsStringAsync()
        );
        Assert.Equal("no-store", response.Headers.CacheControl!.ToString());
        Assert.Null(response.Headers.Location);
    }
}
