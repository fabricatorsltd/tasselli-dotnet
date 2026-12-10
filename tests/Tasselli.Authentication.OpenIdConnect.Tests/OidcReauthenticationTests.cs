using System.Net;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

public sealed class OidcReauthenticationTests
{
    [Fact]
    public async Task AnAuthTimeAheadWithinTheSkewIsRecordedAsNow()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            OidcProviderProfile.Google,
            reauthentication: true
        );
        Configure(f);
        f.AuthTimeOffset = TimeSpan.FromSeconds(20);
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );
        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        ValidatedOidcReauthentication proof = Assert.Single(
            f.Reauthentication.Verifications
        );
        Assert.True(proof.Identity.ProviderAuthenticatedAt > f.Clock.Now);
        Assert.Equal(f.Clock.Now, proof.AuthenticatedAt);
    }

    [Theory]
    [InlineData(OidcProviderProfile.Google)]
    [InlineData(OidcProviderProfile.Apple)]
    [InlineData(OidcProviderProfile.Microsoft)]
    public async Task FreshSameIdentityCompletesOnlyTheBoundReauthentication(
        OidcProviderProfile profile
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            profile,
            reauthentication: true
        );
        Configure(f);
        f.Clock.Now = f.Clock.Now.ToOffset(TimeSpan.FromHours(14));
        OidcBrowserStart start = await f.BeginAsync();
        Dictionary<string, StringValues> query = QueryHelpers.ParseQuery(
            start.Url.Query
        );
        Assert.Equal("login", query["prompt"]);
        Assert.Equal("0", query["max_age"]);
        Assert.Contains("auth_time", query["claims"].ToString());
        Assert.DoesNotContain(
            f.Reauthentication.Expected!.ActionBinding,
            start.Url.AbsoluteUri
        );
        Assert.DoesNotContain(
            f.Reauthentication.Expected.SessionId.ToString(),
            start.Url.AbsoluteUri
        );
        OidcCallback callback = await f.AuthorizeAsync(start);
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );
        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        Assert.Equal("/confirmed", response.Headers.Location!.OriginalString);
        ValidatedOidcReauthentication proof = Assert.Single(
            f.Reauthentication.Verifications
        );
        Assert.Equal(f.Reauthentication.Expected, proof.Binding);
        Assert.Equal(OidcReauthenticationFreshness.FreshLogin, proof.Freshness);
        Assert.True(proof.AuthenticatedAt <= f.Clock.Now);
        Assert.Equal(TimeSpan.Zero, proof.AuthenticatedAt.Offset);
        Assert.Equal(TimeSpan.Zero, proof.Intent.CreatedAt.Offset);
        Assert.Equal(TimeSpan.Zero, proof.Identity.VerifiedAt.Offset);
        DateTimeOffset providerTime = proof
            .Identity
            .ProviderAuthenticatedAt!
            .Value;
        Assert.Equal(providerTime, proof.AuthenticatedAt);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(1, f.Store.Consumed);
        using HttpResponseMessage replay = await f.CallbackAsync(
            start,
            callback
        );
        Assert.NotEqual(HttpStatusCode.Redirect, replay.StatusCode);
        Assert.Single(f.Reauthentication.Verifications);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task MissingExplicitCapabilityOrAuthorityRejectsBeforeRedirect(
        bool capability,
        bool authority
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            reauthentication: capability,
            registerAuthority: authority
        );
        Configure(f);
        using HttpResponseMessage response = await f.RequestStartAsync();
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("ReauthenticationUnavailable", f.StartFailure);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.Equal(0, f.TokenRequests);
    }

    [Theory]
    [InlineData("other-subject")]
    [InlineData("missing-auth-time")]
    [InlineData("old-auth-time")]
    [InlineData("auth_time")]
    [InlineData("signature")]
    public async Task FreshTokenOrSameEmailDoesNotReplaceFreshSameIdentity(
        string failure
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            reauthentication: true
        );
        Configure(f);
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        f.TokenFailure = failure;
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );
        Assert.NotEqual(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Empty(f.Reauthentication.Verifications);
        Assert.Empty(f.Completion.Logins);
        Assert.DoesNotContain(
            "private-",
            await response.Content.ReadAsStringAsync()
        );
    }

    [Theory]
    [InlineData("session")]
    [InlineData("binding")]
    [InlineData("action")]
    [InlineData("issuer")]
    [InlineData("completion")]
    public async Task AdmissionIsRecheckedAtCallback(string changed)
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            reauthentication: true
        );
        Configure(f);
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        OidcReauthenticationContext expected = f.Reauthentication.Expected!;
        switch (changed)
        {
            case "session":
                f.Reauthentication.SessionActive = false;
                break;
            case "binding":
                f.Reauthentication.Expected = expected with
                {
                    SessionBindingHash = new('b', 64),
                };
                break;
            case "action":
                f.Reauthentication.Expected = expected with
                {
                    ActionBinding = new('b', 64),
                };
                break;
            case "issuer":
                // Simulate a trusted host changing the expected linked issuer before start.
                f.Context = f.Context with
                {
                    Reauthentication = expected with
                    {
                        Issuer = "https://other.example.test",
                    },
                };
                break;
            case "completion":
                f.Reauthentication.RejectCompletion = true;
                break;
        }
        if (changed == "issuer")
        {
            // Stored intents are immutable: a new browser context cannot alter the existing one.
            f.Reauthentication.Expected = f.Context.Reauthentication;
        }
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains(
            "ReauthenticationRejected",
            await response.Content.ReadAsStringAsync()
        );
        Assert.Empty(f.Reauthentication.Verifications);
        Assert.Empty(f.Completion.Logins);
    }

    [Fact]
    public async Task SessionBindingAndOperationRemainServerOwned()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            reauthentication: true
        );
        Configure(f);
        f.Context = f.Context with
        {
            Reauthentication = f.Context.Reauthentication! with
            {
                ActionBinding = "bad",
            },
        };
        using HttpResponseMessage response = await f.RequestStartAsync();
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, f.TokenRequests);
        Assert.Empty(f.Reauthentication.Verifications);
    }

    [Fact]
    public async Task AValidTokenFromAnUnexpectedLinkedIssuerIsRejected()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            reauthentication: true
        );
        Configure(f);
        OidcReauthenticationContext binding = f.Reauthentication.Expected! with
        {
            Issuer = "https://another.example.test",
        };
        f.Reauthentication.Expected = binding;
        f.Context = f.Context with { Reauthentication = binding };
        OidcBrowserStart start = await f.BeginAsync();
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            await f.AuthorizeAsync(start)
        );
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(f.Reauthentication.Verifications);
    }

    [Fact]
    public async Task CancelledProviderAuthenticationDoesNotCompleteOrClearProductSession()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            reauthentication: true
        );
        Configure(f);
        OidcBrowserStart start = await f.BeginAsync();
        string state = QueryHelpers
            .ParseQuery(start.Url.Query)["state"]
            .ToString();
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            QueryHelpers.AddQueryString(
                f.Provider.CallbackPath,
                new Dictionary<string, string?>
                {
                    ["state"] = state,
                    ["error"] = "access_denied",
                }
            )
        );
        request.Headers.Add(
            "Cookie",
            start.Cookies + "; product-session=existing-session-canary"
        );
        using HttpResponseMessage response = await f.Browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(f.Reauthentication.Verifications);
        Assert.Empty(f.Completion.Logins);
        if (
            response.Headers.TryGetValues(
                "Set-Cookie",
                out IEnumerable<string>? cookies
            )
        )
        {
            Assert.All(cookies, cookie =>
                Assert.DoesNotContain("product-session", cookie)
            );
        }
        Assert.Equal(0, f.TokenRequests);
    }

    [Fact]
    public async Task ConcurrentCallbacksHaveOnlyOneReauthenticationCompletion()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            reauthentication: true
        );
        Configure(f);
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        HttpResponseMessage[] responses = await Task.WhenAll(
            f.CallbackAsync(start, callback),
            f.CallbackAsync(start, callback)
        );
        try
        {
            Assert.Single(responses, response =>
                response.StatusCode == HttpStatusCode.Redirect
            );
            Assert.Single(f.Reauthentication.Verifications);
            Assert.Empty(f.Completion.Logins);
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
    public async Task FreshLoginStaysTheDefaultAndRefusesAnEarlierProviderSession()
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            reauthentication: true
        );
        Assert.Equal(
            OidcReauthenticationFreshness.FreshLogin,
            f.Provider.ReauthenticationFreshness
        );
        Assert.Null(f.Provider.ReauthenticationMaximumSessionAge);
        Configure(f, TimeSpan.FromMinutes(10));
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        // Within ten minutes, but before the begin: a session, not a login.
        f.AuthTimeOffset = TimeSpan.FromMinutes(-5);
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );
        Assert.NotEqual(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Empty(f.Reauthentication.Verifications);
        Assert.DoesNotContain(f.Logs.Messages, message =>
            message.Contains("RecentSession", StringComparison.Ordinal)
        );
    }

    [Theory]
    [InlineData(OidcProviderProfile.Google)]
    [InlineData(OidcProviderProfile.Apple)]
    [InlineData(OidcProviderProfile.Microsoft)]
    public async Task ARecentProviderSessionCompletesWithinItsMaximumAge(
        OidcProviderProfile profile
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            profile,
            reauthentication: true,
            provider: Recent(TimeSpan.FromMinutes(10))
        );
        Assert.Contains(f.Logs.Messages, message =>
            message.Contains(
                "test-provider uses RecentSession",
                StringComparison.Ordinal
            ) && message.Contains("weaker guarantee", StringComparison.Ordinal)
        );
        Configure(f, TimeSpan.FromMinutes(10));
        OidcBrowserStart start = await f.BeginAsync();
        Dictionary<string, StringValues> query = QueryHelpers.ParseQuery(
            start.Url.Query
        );
        // No fresh login is asked for; the signed auth_time still is.
        Assert.False(query.ContainsKey("prompt"));
        Assert.False(query.ContainsKey("max_age"));
        Assert.Contains("auth_time", query["claims"].ToString());
        OidcCallback callback = await f.AuthorizeAsync(start);
        f.AuthTimeOffset = TimeSpan.FromMinutes(-9);
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );
        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        ValidatedOidcReauthentication proof = Assert.Single(
            f.Reauthentication.Verifications
        );
        Assert.Equal(
            OidcReauthenticationFreshness.RecentSession,
            proof.Freshness
        );
        // The proof keeps the provider session's time, not the callback's.
        Assert.Equal(
            DateTimeOffset.FromUnixTimeSeconds(
                (f.Clock.Now - TimeSpan.FromMinutes(9)).ToUnixTimeSeconds()
            ),
            proof.AuthenticatedAt
        );
    }

    [Theory]
    // Older than the provider's maximum session age.
    [InlineData(10, 10, -11 * 60, "")]
    [InlineData(2, 10, -3 * 60, "")]
    // Older than the binding's age (StepUpMaximumAge), the lower of the two.
    [InlineData(10, 2, -3 * 60, "")]
    // Beyond the 30 second future skew.
    [InlineData(10, 10, 50, "")]
    // No auth_time: a fresh iat never stands in for it.
    [InlineData(10, 10, 0, "missing-auth-time")]
    public async Task ARecentProviderSessionOutsideItsWindowIsRefused(
        int providerMinutes,
        int bindingMinutes,
        int authTimeSeconds,
        string failure
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            reauthentication: true,
            provider: Recent(TimeSpan.FromMinutes(providerMinutes))
        );
        Configure(f, TimeSpan.FromMinutes(bindingMinutes));
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        f.AuthTimeOffset = TimeSpan.FromSeconds(authTimeSeconds);
        f.IssuedAt = f.Clock.Now.UtcDateTime;
        f.TokenFailure = failure;
        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );
        Assert.NotEqual(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Empty(f.Reauthentication.Verifications);
        Assert.Empty(f.Completion.Logins);
        Assert.Equal(
            failure.Length > 0,
            f.Logs.Messages.Any(message =>
                message.Contains(
                    "test-provider (RecentSession) refused: the ID token has no auth_time claim",
                    StringComparison.Ordinal
                )
            )
        );
    }

    [Theory]
    [InlineData(OidcReauthenticationFreshness.RecentSession, true, null)]
    [InlineData(OidcReauthenticationFreshness.RecentSession, true, 59)]
    [InlineData(OidcReauthenticationFreshness.RecentSession, true, 86_401)]
    [InlineData(OidcReauthenticationFreshness.RecentSession, false, 600)]
    [InlineData(OidcReauthenticationFreshness.FreshLogin, true, 600)]
    [InlineData((OidcReauthenticationFreshness)2, true, null)]
    public void InvalidReauthenticationFreshnessFailsAtRegistration(
        OidcReauthenticationFreshness freshness,
        bool supports,
        int? maximumSeconds
    )
    {
        OidcProvider provider = Provider() with
        {
            SupportsReauthentication = supports,
            ReauthenticationFreshness = freshness,
            ReauthenticationMaximumSessionAge = maximumSeconds is { } seconds
                ? TimeSpan.FromSeconds(seconds)
                : null,
        };
        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliOidc(provider)
        );
    }

    [Theory]
    [InlineData(60)]
    [InlineData(86_400)]
    public void RecentSessionBoundsAreInclusive(int maximumSeconds)
    {
        OidcProvider provider = Recent(TimeSpan.FromSeconds(maximumSeconds))(
            Provider() with
            {
                SupportsReauthentication = true,
            }
        );
        IServiceCollection services = new ServiceCollection();
        services.AddTasselliOidc(provider);
        Assert.Equal(
            TimeSpan.FromSeconds(maximumSeconds),
            services
                .BuildServiceProvider()
                .GetRequiredService<IReauthenticationProviderCatalog>()
                .RecentSessionMaximumAges[provider.Id]
        );
    }

    [Theory]
    // A fresh login exactly the skew before the begin.
    [InlineData(0, 120, 0, -30)]
    // That login exactly the binding's age old at the callback.
    [InlineData(0, 120, 90, -120)]
    // A recent session exactly the provider's age old.
    [InlineData(5, 600, 0, -300)]
    // A recent session exactly the binding's age old.
    [InlineData(10, 300, 0, -300)]
    // An auth_time exactly the skew ahead.
    [InlineData(0, 120, 0, 30)]
    public async Task AnAuthTimeOnEveryBoundCompletes(
        int providerMinutes,
        int bindingSeconds,
        int callbackAfterSeconds,
        int authTimeSeconds
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            reauthentication: true,
            provider: providerMinutes > 0
                ? Recent(TimeSpan.FromMinutes(providerMinutes))
                : null
        );
        Configure(f, TimeSpan.FromSeconds(bindingSeconds));
        // auth_time has whole seconds.
        f.Clock.Now = DateTimeOffset.FromUnixTimeSeconds(
            f.Clock.Now.ToUnixTimeSeconds()
        );
        OidcBrowserStart start = await f.BeginAsync();
        OidcCallback callback = await f.AuthorizeAsync(start);
        f.Clock.Now = f.Clock.Now.AddSeconds(callbackAfterSeconds);
        f.AuthTimeOffset = TimeSpan.FromSeconds(authTimeSeconds);

        using HttpResponseMessage response = await f.CallbackAsync(
            start,
            callback
        );

        Assert.True(response.StatusCode == HttpStatusCode.Redirect, f.Failure);
        ValidatedOidcReauthentication proof = Assert.Single(
            f.Reauthentication.Verifications
        );
        Assert.Equal(
            authTimeSeconds > 0
                ? f.Clock.Now
                : f.Clock.Now.AddSeconds(authTimeSeconds),
            proof.AuthenticatedAt
        );
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(86_400, true)]
    [InlineData(86_401, false)]
    public async Task TheBindingAgeIsAboveZeroAndAtMostADay(
        int maximumSeconds,
        bool accepted
    )
    {
        await using OidcFixture f = await OidcFixture.StartAsync(
            reauthentication: true
        );
        Configure(f, TimeSpan.FromSeconds(maximumSeconds));

        using HttpResponseMessage response = await f.RequestStartAsync();

        Assert.Equal(
            accepted ? HttpStatusCode.Redirect : HttpStatusCode.Forbidden,
            response.StatusCode
        );
    }

    private static OidcProvider Provider() =>
        new(
            "google",
            OidcProviderProfile.Google,
            "client",
            new("https://login.example.test")
        );

    private static Func<OidcProvider, OidcProvider> Recent(TimeSpan age) =>
        provider =>
            provider with
            {
                ReauthenticationFreshness =
                    OidcReauthenticationFreshness.RecentSession,
                ReauthenticationMaximumSessionAge = age,
            };

    private static void Configure(OidcFixture f) =>
        Configure(f, TimeSpan.FromMinutes(2));

    private static void Configure(OidcFixture f, TimeSpan maximumAge)
    {
        OidcReauthenticationContext binding = new(
            new("cloud", TestUserIds.Of("oidc-only-user")),
            Guid.NewGuid(),
            new('a', 64),
            f.Origin.AbsoluteUri.TrimEnd('/'),
            "external-subject",
            new('c', 64),
            maximumAge
        );
        f.Context = new(
            "trusted-operation-intent",
            OidcLoginPurpose.Reauthenticate,
            "/confirmed"
        )
        {
            Reauthentication = binding,
        };
        f.Reauthentication.Expected = binding;
    }
}
