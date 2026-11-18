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
        Assert.Null(identity.EmailDomainOwnerVerified);
        Assert.Null(identity.IsPrivateEmail);
        Assert.Equal(0, fixture.TokenRequests);
    }

    [Theory]
    [InlineData("xms_edov", true, true, false)]
    [InlineData("xms_edov", true, true, true)]
    [InlineData("xms_edov", false, false, false)]
    [InlineData("xms_edov", false, false, true)]
    [InlineData("xms_edov", "true", true, false)]
    [InlineData("xms_edov", "true", true, true)]
    [InlineData("xms_edov", "yes", null, false)]
    [InlineData("xms_edov", "yes", null, true)]
    [InlineData("xms_edov", "True", null, false)]
    [InlineData("xms_edov", "True", null, true)]
    [InlineData("xms_edov", 1, null, false)]
    [InlineData("xms_edov", 1, null, true)]
    [InlineData("xms_edov", new[] { "true", "false" }, null, false)]
    [InlineData("xms_edov", new[] { "true", "false" }, null, true)]
    [InlineData("is_private_email", true, true, false)]
    [InlineData("is_private_email", true, true, true)]
    [InlineData("is_private_email", false, false, false)]
    [InlineData("is_private_email", false, false, true)]
    [InlineData("is_private_email", "true", true, false)]
    [InlineData("is_private_email", "true", true, true)]
    [InlineData("is_private_email", "yes", null, false)]
    [InlineData("is_private_email", "yes", null, true)]
    [InlineData("is_private_email", "True", null, false)]
    [InlineData("is_private_email", "True", null, true)]
    [InlineData("is_private_email", 1, null, false)]
    [InlineData("is_private_email", 1, null, true)]
    [InlineData("is_private_email", new[] { "true", "false" }, null, false)]
    [InlineData("is_private_email", new[] { "true", "false" }, null, true)]
    public async Task SignedBooleanEmailClaimsAreStrictTriState(
        string claim,
        object value,
        bool? expected,
        bool native
    )
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync(
            claim == "xms_edov"
                ? OidcProviderProfile.Microsoft
                : OidcProviderProfile.Apple
        );
        fixture.ProfileClaims.Add(claim, value);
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
            if (expected is null)
            {
                Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
                Assert.Empty(fixture.Completion.Logins);
                Assert.Equal(0, fixture.Store.Consumed);
                return;
            }
            Assert.Equal(
                native ? HttpStatusCode.NoContent : HttpStatusCode.Redirect,
                response.StatusCode
            );
            OidcExternalIdentity identity = Assert
                .Single(fixture.Completion.Logins)
                .Identity;
            Assert.Equal(
                expected,
                claim == "xms_edov"
                    ? identity.EmailDomainOwnerVerified
                    : identity.IsPrivateEmail
            );
            Assert.True(identity.EmailVerified);
        }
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
