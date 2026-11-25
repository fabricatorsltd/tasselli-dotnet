using System.Net;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

public sealed class OidcReauthenticationTests
{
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
        Assert.True(proof.AuthenticatedAt <= f.Clock.Now);
        Assert.Equal(TimeSpan.Zero, proof.AuthenticatedAt.Offset);
        Assert.Equal(TimeSpan.Zero, proof.Intent.CreatedAt.Offset);
        Assert.Equal(TimeSpan.Zero, proof.Identity.VerifiedAt.Offset);
        DateTimeOffset providerTime = proof
            .Identity
            .ProviderAuthenticatedAt!
            .Value;
        Assert.Equal(
            providerTime > f.Clock.Now ? f.Clock.Now : providerTime,
            proof.AuthenticatedAt
        );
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

    private static void Configure(OidcFixture f)
    {
        OidcReauthenticationContext binding = new(
            new("cloud", TestUserIds.Of("oidc-only-user")),
            Guid.NewGuid(),
            new('a', 64),
            f.Origin.AbsoluteUri.TrimEnd('/'),
            "external-subject",
            new('c', 64),
            TimeSpan.FromMinutes(2)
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
