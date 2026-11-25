using System.Net;
using Fabricators.Application.Security.OpenIdConnect;
using Fabricators.Authentication.OpenIdConnect;

namespace Fabricators.Integrations.Tests;

public sealed class MicrosoftCommonFlowTests
{
    [Theory]
    [InlineData("common", false)]
    [InlineData("organizations", false)]
    [InlineData("consumers", false)]
    [InlineData("common", true)]
    [InlineData("organizations", true)]
    [InlineData("consumers", true)]
    public async Task DiscoveryAndSignedTenantIdentityCompleteWebAndNative(
        string mode,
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
                f.NativeToken(challenge)
            );
            Assert.Equal(HttpStatusCode.NoContent, result.StatusCode);
        }
        else
        {
            OidcBrowserStart start = await f.BeginAsync();
            OidcCallback callback = await f.AuthorizeAsync(start);
            using HttpResponseMessage result = await f.CallbackAsync(
                start,
                callback
            );
            Assert.True(
                result.StatusCode == HttpStatusCode.Redirect,
                f.Failure
            );
        }
        ValidatedOidcLogin login = Assert.Single(f.Completion.Logins);
        Assert.Equal(f.TokenIssuer, login.Identity.Issuer);
        Assert.Equal("external-subject", login.Identity.Subject);
        Assert.Equal("test-provider", login.Identity.ProviderId);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CommonRejectsTenantClaimThatDoesNotMatchSignedIssuer(
        bool native
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            OidcProviderProfile.Microsoft,
            bff: true,
            microsoftTenantId: "common"
        );
        f.ProfileClaims["tid"] = OidcProvider.MicrosoftConsumerTenant;
        if (native)
        {
            OidcNativeChallenge challenge = await f.BeginNativeAsync();
            using HttpResponseMessage result = await f.ExchangeNativeAsync(
                challenge,
                f.NativeToken(challenge)
            );
            Assert.Equal(HttpStatusCode.Unauthorized, result.StatusCode);
        }
        else
        {
            OidcBrowserStart start = await f.BeginAsync();
            OidcCallback callback = await f.AuthorizeAsync(start);
            using HttpResponseMessage result = await f.CallbackAsync(
                start,
                callback
            );
            Assert.Equal(HttpStatusCode.Unauthorized, result.StatusCode);
        }
        Assert.Empty(f.Completion.Logins);
    }
}
