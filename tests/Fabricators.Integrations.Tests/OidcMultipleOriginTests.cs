using System.Net;
using Fabricators.Application.Security.OpenIdConnect;
using Microsoft.AspNetCore.WebUtilities;

namespace Fabricators.Integrations.Tests;

public sealed class OidcMultipleOriginTests
{
    private static readonly Uri Second = new("https://second.example.test");

    [Theory]
    [InlineData(OidcProviderProfile.Google)]
    [InlineData(OidcProviderProfile.Apple)]
    [InlineData(OidcProviderProfile.Microsoft)]
    public async Task VerifiedSecondBffCompletesWithItsOwnCallback(
        OidcProviderProfile profile
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            profile,
            bff: true,
            additionalOrigins: [Second]
        );
        SelectSecond(f);
        OidcBrowserStart start = await f.BeginAsync(
            Second.GetLeftPart(UriPartial.Authority)
        );
        Assert.Equal(
            new Uri(Second, "/api" + f.Provider.CallbackPath).AbsoluteUri,
            QueryHelpers.ParseQuery(start.Url.Query)["redirect_uri"]
        );
        OidcCallback callback = await f.AuthorizeAsync(start);
        using HttpResponseMessage result = await f.CallbackAsync(
            start,
            callback
        );
        Assert.Equal(HttpStatusCode.Redirect, result.StatusCode);
        Assert.Single(f.Completion.Logins);
    }

    [Fact]
    public async Task CallbackCannotMoveToAnotherAllowlistedBff()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            bff: true,
            additionalOrigins: [Second]
        );
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        SelectSecond(f);
        using HttpResponseMessage result = await f.CallbackAsync(
            start,
            callback
        );
        Assert.Equal(HttpStatusCode.Unauthorized, result.StatusCode);
        Assert.Equal(0, f.TokenRequests);
        Assert.Empty(f.Completion.Logins);
    }

    [Theory]
    [InlineData("same")]
    [InlineData("oauth")]
    public async Task RuntimeDriverUsesSelectedOriginWithoutChangingIdentityNamespace(
        string provider
    )
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync(multipleOrigins: true);
        f.PublicOrigin = Second;
        ExternalStart start = await f.BeginAsync("tenant-a", provider);
        Assert.Equal(
            new Uri(Second, "/auth/external/callback").AbsoluteUri,
            QueryHelpers.ParseQuery(start.Url.Query)["redirect_uri"]
        );
        ExternalCallback callback = await f.AuthorizeAsync(start);
        using HttpResponseMessage result = await f.CallbackAsync(
            callback,
            start.Cookies
        );
        Assert.Equal(HttpStatusCode.Redirect, result.StatusCode);
        Assert.Single(f.Completion.Logins);
    }

    [Theory]
    [InlineData("same")]
    [InlineData("oauth")]
    public async Task RuntimeStateRejectsCrossOriginEvenWithCopiedCookies(
        string provider
    )
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync(multipleOrigins: true);
        ExternalStart start = await f.BeginAsync("tenant-a", provider);
        ExternalCallback callback = await f.AuthorizeAsync(start);
        f.PublicOrigin = Second;
        using HttpResponseMessage result = await f.CallbackAsync(
            callback,
            start.Cookies
        );
        Assert.Equal(HttpStatusCode.Unauthorized, result.StatusCode);
        Assert.Equal(0, f.TokenRequests);
        Assert.Empty(f.Completion.Logins);
    }

    [Fact]
    public async Task UnlistedRuntimeOriginCannotStartLogin()
    {
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync(multipleOrigins: true);
        f.PublicOrigin = new Uri("https://attacker.example.test");
        using HttpResponseMessage response = await f.BeginRequestAsync(
            "tenant-a",
            "same"
        );
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.Equal(0, f.TokenRequests);
    }

    private static void SelectSecond(OidcFixture fixture)
    {
        fixture.Browser.DefaultRequestHeaders.Remove("X-Test-Proxy");
        fixture.Browser.DefaultRequestHeaders.Add(
            "X-Test-Proxy",
            "fixture-second-proxy"
        );
    }
}
