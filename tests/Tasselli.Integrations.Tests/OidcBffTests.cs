using System.Net;
using Fabricators.Application.Security.OpenIdConnect;
using Microsoft.AspNetCore.WebUtilities;

namespace Fabricators.Integrations.Tests;

public sealed class OidcBffTests
{
    [Theory]
    [InlineData(OidcProviderProfile.Google)]
    [InlineData(OidcProviderProfile.Apple)]
    [InlineData(OidcProviderProfile.Microsoft)]
    public async Task AuthenticatedBffUsesOnlyTheConfiguredPublicCallback(
        OidcProviderProfile profile
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            profile,
            bff: true
        );
        f.Browser.DefaultRequestHeaders.Add(
            "X-Forwarded-Host",
            "attacker.example.test"
        );
        OidcBrowserStart start = await f.BeginAsync();
        Assert.Equal(
            f.Provider.PublicCallbackUri.AbsoluteUri,
            QueryHelpers.ParseQuery(start.Url.Query)["redirect_uri"]
        );
        Assert.StartsWith(
            "https://login.example.test/api/",
            f.Provider.PublicCallbackUri.AbsoluteUri
        );
        OidcCallback callback = await f.AuthorizeAsync(start);
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );
        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Equal("/done", response.Headers.Location!.OriginalString);
        Assert.Single(f.Completion.Logins);
        Assert.DoesNotContain("private-api", start.Url.AbsoluteUri);
    }

    [Fact]
    public async Task ForgedForwardedHeadersDoNotEstablishProxyAuthority()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(bff: true);
        f.Browser.DefaultRequestHeaders.Remove("X-Test-Proxy");
        f.Browser.DefaultRequestHeaders.Add(
            "X-Forwarded-Host",
            "login.example.test"
        );
        f.Browser.DefaultRequestHeaders.Add("X-Forwarded-Proto", "https");
        using HttpResponseMessage response = await f.RequestStartAsync();
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.Null(response.Headers.Location);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(0, f.TokenRequests);
    }

    [Fact]
    public async Task NativeCompletionThroughBffDoesNotSetApiHostCookies()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(bff: true);
        OidcNativeChallenge challenge = await f.BeginNativeAsync();
        using HttpResponseMessage response = await f.ExchangeNativeAsync(
            challenge,
            f.NativeToken(challenge)
        );
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.Null(response.Headers.Location);
        Assert.Single(f.Completion.Logins);
    }
}
