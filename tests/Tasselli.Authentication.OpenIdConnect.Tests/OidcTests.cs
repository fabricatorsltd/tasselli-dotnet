using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

public sealed class OidcTests
{
    [Theory]
    [InlineData(OidcProviderProfile.Google)]
    [InlineData(OidcProviderProfile.Apple)]
    [InlineData(OidcProviderProfile.Microsoft)]
    public async Task CodeFlowUsesDiscoverySignatureAndBoundProductCompletion(
        OidcProviderProfile profile
    )
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync(profile);
        OidcBrowserStart start = await fixture.BeginAsync();
        Dictionary<string, StringValues> query = QueryHelpers.ParseQuery(
            start.Url.Query
        );
        Assert.Equal("code", query["response_type"]);
        Assert.Equal(
            profile == OidcProviderProfile.Apple
                ? "openid email"
                : "openid email profile",
            query["scope"]
        );
        Assert.DoesNotContain("trusted-product-intent", start.Url.AbsoluteUri);
        Assert.DoesNotContain("runtime-client-secret", start.Url.AbsoluteUri);
        Assert.Equal(
            "https://login.example.test" + fixture.Provider.CallbackPath,
            query["redirect_uri"]
        );
        if (profile == OidcProviderProfile.Apple)
        {
            Assert.False(query.ContainsKey("code_challenge"));
            Assert.Equal("form_post", query["response_mode"]);
        }
        else
        {
            Assert.Equal("S256", query["code_challenge_method"]);
            Assert.NotEmpty(query["code_challenge"].ToString());
        }
        OidcCallback callback = await fixture.AuthorizeAsync(start);
        using HttpResponseMessage result = await fixture.CallbackAsync(
            start,
            callback
        );
        Assert.True(
            result.StatusCode == HttpStatusCode.Redirect,
            fixture.Failure
        );
        Assert.Equal("/done", result.Headers.Location!.OriginalString);
        Assert.Equal("no-store", result.Headers.CacheControl!.ToString());
        Assert.Equal(
            "no-referrer",
            result.Headers.GetValues("Referrer-Policy").Single()
        );
        ValidatedOidcLogin login = Assert.Single(fixture.Completion.Logins);
        Assert.Equal("external-subject", login.Identity.Subject);
        Assert.Equal(
            fixture.Origin.AbsoluteUri.TrimEnd('/'),
            login.Identity.Issuer
        );
        Assert.Equal("owner@example.test", login.Identity.Email);
        Assert.True(login.Identity.EmailVerified);
        Assert.Null(login.Identity.DisplayName);
        Assert.Null(login.Identity.PictureUrl);
        Assert.Null(login.Identity.EmailDomainOwnerVerified);
        Assert.Null(login.Identity.IsPrivateEmail);
        Assert.Equal(fixture.Context, login.Intent.Context);
        Assert.NotNull(login.Identity.ProviderAuthenticatedAt);
        Assert.Equal("runtime-client-secret-canary", fixture.LastSecret);
        Assert.Equal(1, fixture.Store.Consumed);
        string serialized = JsonSerializer.Serialize(login);
        Assert.DoesNotContain("access-token", serialized);
        Assert.DoesNotContain("refresh-token", serialized);
        Assert.DoesNotContain("amr", serialized);
        Assert.DoesNotContain("Assurance", serialized);
        Assert.All(result.Headers.GetValues("Set-Cookie"), cookie =>
            Assert.DoesNotContain("provider-", cookie)
        );
    }

    [Theory]
    [InlineData("signature")]
    [InlineData("issuer")]
    [InlineData("audience")]
    [InlineData("nonce")]
    [InlineData("expired")]
    [InlineData("subject")]
    [InlineData("auth_time")]
    public async Task InvalidIdentityNeverConsumesProductIntent(string failure)
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync();
        fixture.TokenFailure = failure;
        OidcBrowserStart start = await fixture.BeginAsync();
        OidcCallback callback = await fixture.AuthorizeAsync(start);
        using HttpResponseMessage result = await fixture.CallbackAsync(
            start,
            callback
        );
        await AssertRejectedAsync(result);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(0, fixture.Store.Consumed);
        Assert.Equal(1, fixture.TokenRequests);
    }

    [Fact]
    public async Task TamperedStateDoesNotReachTokenEndpoint()
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync();
        OidcBrowserStart start = await fixture.BeginAsync();
        OidcCallback callback = await fixture.AuthorizeAsync(start);
        using HttpResponseMessage result = await fixture.CallbackAsync(
            start,
            callback with
            {
                State = callback.State[..^3] + "xxx",
            }
        );
        await AssertRejectedAsync(result);
        Assert.Equal(0, fixture.TokenRequests);
        Assert.Empty(fixture.Completion.Logins);
    }

    [Fact]
    public async Task BrowserBindingIsIndependentOfProviderCorrelationCookies()
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync();
        OidcBrowserStart start = await fixture.BeginAsync();
        OidcCallback callback = await fixture.AuthorizeAsync(start);
        string withoutBinding = string.Join(
            "; ",
            start
                .Cookies.Split("; ")
                .Where(cookie =>
                    !cookie.StartsWith(
                        "__Host-tasselli.oidc.",
                        StringComparison.Ordinal
                    )
                )
        );
        using HttpResponseMessage result = await fixture.CallbackAsync(
            start with
            {
                Cookies = withoutBinding,
            },
            callback
        );
        await AssertRejectedAsync(result);
        Assert.Equal(1, fixture.TokenRequests);
        Assert.Equal(0, fixture.Store.Consumed);
    }

    [Fact]
    public async Task ConcurrentCallbacksCanCompleteOnlyOneDurableIntent()
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync();
        OidcBrowserStart start = await fixture.BeginAsync();
        OidcCallback first = await fixture.AuthorizeAsync(start);
        OidcCallback second = await fixture.AuthorizeAsync(start);
        HttpResponseMessage[] responses = await Task.WhenAll(
            fixture.CallbackAsync(start, first),
            fixture.CallbackAsync(start, second)
        );
        try
        {
            Assert.Single(responses, response =>
                response.StatusCode == HttpStatusCode.Redirect
            );
            Assert.Single(responses, response =>
                response.StatusCode == HttpStatusCode.Unauthorized
            );
            Assert.Equal(1, fixture.Store.Consumed);
            Assert.Single(fixture.Completion.Logins);
        }
        finally
        {
            foreach (HttpResponseMessage response in responses)
            {
                response.Dispose();
            }
        }
    }

    [Fact]
    public async Task ExpiredIntentAndProductRejectionDoNotCreateApplicationSessions()
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync();
        OidcBrowserStart start = await fixture.BeginAsync();
        OidcCallback callback = await fixture.AuthorizeAsync(start);
        fixture.Clock.Now += TimeSpan.FromMinutes(6);
        using HttpResponseMessage expired = await fixture.CallbackAsync(
            start,
            callback
        );
        await AssertRejectedAsync(expired);
        fixture.Completion.Reject = true;
        start = await fixture.BeginAsync();
        callback = await fixture.AuthorizeAsync(start);
        using HttpResponseMessage rejected = await fixture.CallbackAsync(
            start,
            callback
        );
        await AssertRejectedAsync(rejected);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.Store.Consumed);
    }

    [Fact]
    public async Task TheTextsOfTheCallerStayUnderTheLogNameHostsSilence()
    {
        const string Canary = "caller-text-canary";
        await using OidcFixture fixture = await OidcFixture.StartAsync();
        OidcBrowserStart start = await fixture.BeginAsync();
        OidcCallback callback = await fixture.AuthorizeAsync(start);

        using HttpResponseMessage response = await fixture.CallbackAsync(
            start,
            callback,
            error: Canary
        );

        await AssertRejectedAsync(response);
        string[] names =
        [
            .. fixture
                .Logs.Lines.Where(line =>
                    // The host logs the address of each request by itself.
                    line.Text.Contains(Canary)
                    && !line.Category.Contains(".Hosting.")
                )
                .Select(line => line.Category)
                .Distinct(),
        ];
        Assert.Equal(
            [
                "Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectHandler",
            ],
            names
        );
    }

    [Theory]
    [InlineData("//untrusted.example.test")]
    [InlineData("/\\untrusted.example.test")]
    [InlineData("/%2funtrusted.example.test")]
    [InlineData("/done?token=secret")]
    public async Task ReturnPathsCannotCarryCredentialsOrRedirectOffsite(
        string path
    )
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync();
        fixture.Context = fixture.Context with { ReturnPath = path };
        using HttpResponseMessage result = await fixture.RequestStartAsync();
        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
        Assert.Null(result.Headers.Location);
    }

    [Fact]
    public void ProfilesRejectArbitraryAuthoritiesAndMalformedMicrosoftTenants()
    {
        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliOidc(
                new OidcProvider(
                    "google",
                    OidcProviderProfile.Google,
                    "client",
                    new("http://login.example.test")
                )
            )
        );
        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliOidc(
                new OidcProvider(
                    "microsoft",
                    OidcProviderProfile.Microsoft,
                    "client",
                    new("https://login.example.test"),
                    "untrusted.example.test"
                )
            )
        );
        var provider = new OidcProvider(
            "google",
            OidcProviderProfile.Google,
            "client",
            new("https://login.example.test")
        );
        var registrations = new ServiceCollection();
        registrations.AddLogging();
        registrations.AddTasselliOidc(provider);
        using ServiceProvider container = registrations.BuildServiceProvider();
        OpenIdConnectOptions options = container
            .GetRequiredService<
                IOptionsMonitor<Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions>
            >()
            .Get(provider.Scheme);
        Assert.False(options.SaveTokens);
        Assert.False(options.MapInboundClaims);
        Assert.True(options.UsePkce);
        Assert.True(options.TokenValidationParameters.ValidateIssuer);
        Assert.True(options.TokenValidationParameters.ValidateAudience);
        Assert.True(options.TokenValidationParameters.RequireSignedTokens);
        Assert.Equal("https://accounts.google.com", options.Authority);
    }

    [Fact]
    public async Task AppleClientSecretIsSignedForTheClientWithBoundedLifetime()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string secret = AppleClientSecret.Create(
            "TEAM123456",
            "com.example.login",
            "KEY1234567",
            key,
            now,
            TimeSpan.FromMinutes(10)
        );
        TokenValidationResult result =
            await new JsonWebTokenHandler().ValidateTokenAsync(
                secret,
                new TokenValidationParameters
                {
                    IssuerSigningKey = new ECDsaSecurityKey(key),
                    ValidateIssuer = true,
                    ValidIssuer = "TEAM123456",
                    ValidateAudience = true,
                    ValidAudience = "https://appleid.apple.com",
                    ValidateLifetime = true,
                    ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
                }
            );
        Assert.True(result.IsValid);
        Assert.Equal("com.example.login", result.Claims["sub"]);
        Assert.Throws<ArgumentException>(() =>
            AppleClientSecret.Create(
                "TEAM123456",
                "com.example.login",
                "KEY1234567",
                key,
                now,
                TimeSpan.FromDays(2)
            )
        );
    }

    [Fact]
    public void AppleClientSecretBoundsAreInclusive()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string Create(string teamId, TimeSpan lifetime) =>
            AppleClientSecret.Create(
                teamId,
                "com.example.login",
                "KEY1234567",
                key,
                now,
                lifetime
            );

        Assert.NotEmpty(Create("TEAM123456", TimeSpan.FromMinutes(1)));
        Assert.NotEmpty(Create("TEAM123456", TimeSpan.FromDays(1)));
        Assert.NotEmpty(Create(new string('t', 256), TimeSpan.FromMinutes(10)));
        foreach (
            (string teamId, TimeSpan lifetime) in new[]
            {
                ("TEAM123456", TimeSpan.FromMinutes(1) - TimeSpan.FromTicks(1)),
                ("TEAM123456", TimeSpan.FromDays(1) + TimeSpan.FromTicks(1)),
                (new string('t', 257), TimeSpan.FromMinutes(10)),
            }
        )
        {
            Assert.Equal(
                "Invalid Apple client credential configuration.",
                Assert
                    .Throws<ArgumentException>(() => Create(teamId, lifetime))
                    .Message
            );
        }
    }

    [Fact]
    public async Task CrossSiteStartIsRejectedBeforeProviderIo()
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync();
        using HttpResponseMessage result = await fixture.RequestStartAsync(
            "https://untrusted.example.test"
        );
        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
        Assert.Null(result.Headers.Location);
        Assert.Equal(0, fixture.TokenRequests);
    }

    [Fact]
    public async Task MissingCorrelationNeverContactsTheTokenEndpoint()
    {
        await using OidcFixture fixture = await OidcFixture.StartAsync();
        OidcBrowserStart start = await fixture.BeginAsync();
        OidcCallback callback = await fixture.AuthorizeAsync(start);
        string cookies = string.Join(
            "; ",
            start
                .Cookies.Split("; ")
                .Where(cookie =>
                    !cookie.StartsWith(
                        ".AspNetCore.Correlation.",
                        StringComparison.Ordinal
                    )
                )
        );
        using HttpResponseMessage result = await fixture.CallbackAsync(
            start with
            {
                Cookies = cookies,
            },
            callback
        );
        await AssertRejectedAsync(result);
        Assert.Equal(0, fixture.TokenRequests);
    }

    private static async Task AssertRejectedAsync(HttpResponseMessage result)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, result.StatusCode);
        Assert.Null(result.Headers.Location);
        Assert.Equal(
            "Authentication.ExternalRejected",
            System
                .Text.Json.JsonDocument.Parse(
                    await result.Content.ReadAsStringAsync()
                )
                .RootElement.GetProperty("code")
                .GetString()
        );
        Assert.Equal("no-store", result.Headers.CacheControl!.ToString());
    }
}
