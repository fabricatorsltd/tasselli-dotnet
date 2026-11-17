using System.Collections.Immutable;
using System.Net;
using Fabricators.Application.Security.OpenIdConnect;
using Fabricators.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Integrations.Tests;

public sealed class OidcProfileTests
{
    private static readonly string[] DuplicateNames = ["Ada", "Grace"];

    public static TheoryData<string[]?> InvalidScopes
    {
        get
        {
            TheoryData<string[]?> data = [];
            data.Add(null);
            data.Add([]);
            data.Add(["email"]);
            data.Add(["OPENID"]);
            data.Add(["openid", "openid"]);
            data.Add(["openid", null!]);
            data.Add(["openid", ""]);
            data.Add(["openid", "profile email"]);
            data.Add(["openid", "profile\r\n"]);
            data.Add(["openid", "profile\""]);
            data.Add(["openid", "profile\\"]);
            data.Add(["openid", "profìle"]);
            data.Add(["openid", new string('s', 257)]);
            data.Add([
                "openid",
                .. Enumerable.Range(0, 64).Select(i => "scope" + i),
            ]);
            data.Add([
                "openid",
                .. Enumerable
                    .Range(0, 33)
                    .Select(i => new string('s', 250) + i),
            ]);
            return data;
        }
    }

    [Theory]
    [InlineData(OidcProviderProfile.Google)]
    [InlineData(OidcProviderProfile.Apple)]
    [InlineData(OidcProviderProfile.Microsoft)]
    public async Task ExplicitScopesReplaceDefaultsAndCarrySignedProfile(
        OidcProviderProfile profile
    )
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync(
            profile,
            scopes: ["openid", "profile", "provider:custom"]
        );
        fixture.ProfileClaims.Add("name", "Ada Lovelace");
        fixture.ProfileClaims.Add(
            "picture",
            "https://images.example.test/ada.png"
        );
        OidcBrowserStart start = await fixture.BeginAsync();
        Assert.Equal(
            "openid profile provider:custom",
            QueryHelpers.ParseQuery(start.Url.Query)["scope"]
        );
        OidcCallback callback = await fixture.AuthorizeAsync(start);
        using HttpResponseMessage response = await fixture.CallbackAsync(
            start,
            callback
        );
        Assert.True(
            response.StatusCode == HttpStatusCode.Redirect,
            fixture.Failure
        );
        OidcExternalIdentity identity = Assert
            .Single(fixture.Completion.Logins)
            .Identity;
        Assert.Equal("Ada Lovelace", identity.DisplayName);
        Assert.Equal(
            new Uri("https://images.example.test/ada.png"),
            identity.PictureUrl
        );
        Assert.Equal("[OIDC external identity]", identity.ToString());
        Assert.Equal(1, fixture.TokenRequests);
    }

    [Theory]
    [MemberData(nameof(InvalidScopes))]
    public void InvalidScopeListsFailAtRegistration(string[]? scopes)
    {
        var provider = new OidcProvider(
            "google",
            OidcProviderProfile.Google,
            "client",
            new("https://login.example.test")
        )
        {
            Scopes = scopes?.ToImmutableArray() ?? default,
        };
        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddFoundationOidc(provider)
        );
    }

    [Theory]
    [InlineData("name", "")]
    [InlineData("name", "Ada\tLovelace")]
    [InlineData("picture", "http://images.example.test/ada.png")]
    [InlineData("picture", "/relative.png")]
    [InlineData("picture", "javascript:alert(1)")]
    [InlineData("picture", "https://user:password@images.example.test/a")]
    public async Task InvalidSignedProfileNeverReachesCompletion(
        string claim,
        string value
    )
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync();
        fixture.ProfileClaims.Add(claim, value);
        OidcBrowserStart start = await fixture.BeginAsync();
        OidcCallback callback = await fixture.AuthorizeAsync(start);
        using HttpResponseMessage response = await fixture.CallbackAsync(
            start,
            callback
        );
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(0, fixture.Store.Consumed);
    }

    [Theory]
    [InlineData(OidcProviderProfile.Google)]
    [InlineData(OidcProviderProfile.Apple)]
    [InlineData(OidcProviderProfile.Microsoft)]
    public async Task NativeProfileComesOnlyFromValidatedIdentityToken(
        OidcProviderProfile profile
    )
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync(profile);
        fixture.ProfileClaims.Add("name", "Ada Lovelace");
        fixture.ProfileClaims.Add(
            "picture",
            "https://images.example.test/ada.png"
        );
        OidcNativeChallenge challenge = await fixture.BeginNativeAsync();
        using HttpResponseMessage response = await fixture.ExchangeNativeAsync(
            challenge,
            fixture.NativeToken(challenge)
        );
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        OidcExternalIdentity identity = Assert
            .Single(fixture.Completion.Logins)
            .Identity;
        Assert.Equal("Ada Lovelace", identity.DisplayName);
        Assert.Equal(
            new Uri("https://images.example.test/ada.png"),
            identity.PictureUrl
        );
        Assert.Equal(0, fixture.TokenRequests);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OfficialClaimNormalizationIsPresentationDataOnly(
        bool native
    )
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync();
        List<string> names = ["Ada Lovelace"];
        fixture.ProfileClaims.Add("name", names);
        fixture.ProfileClaims.Add("picture", Array.Empty<string>());
        HttpResponseMessage response;
        if (native)
        {
            OidcNativeChallenge challenge = await fixture.BeginNativeAsync();
            response = await fixture.ExchangeNativeAsync(
                challenge,
                fixture.NativeToken(challenge)
            );
        }
        else
        {
            OidcBrowserStart start = await fixture.BeginAsync();
            OidcCallback callback = await fixture.AuthorizeAsync(start);
            response = await fixture.CallbackAsync(start, callback);
        }
        using (response)
        {
            Assert.Equal(
                native ? HttpStatusCode.NoContent : HttpStatusCode.Redirect,
                response.StatusCode
            );
            OidcExternalIdentity identity = Assert
                .Single(fixture.Completion.Logins)
                .Identity;
            Assert.Equal("Ada Lovelace", identity.DisplayName);
            Assert.Null(identity.PictureUrl);
            Assert.Equal("external-subject", identity.Subject);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DuplicateOrNonStringProfileClaimsRejectNativeLogin(
        bool duplicate
    )
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync();
        fixture.ProfileClaims.Add(
            "name",
            duplicate ? DuplicateNames : (object)42
        );
        OidcNativeChallenge challenge = await fixture.BeginNativeAsync();
        using HttpResponseMessage response = await fixture.ExchangeNativeAsync(
            challenge,
            fixture.NativeToken(challenge)
        );
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(0, fixture.Store.Consumed);
    }
}
