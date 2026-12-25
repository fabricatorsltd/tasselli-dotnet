using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Net.Http.Headers;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// A connection test is a real sign-in at the provider that ends in a result for
// the administrator: what a good one shows, and what it leaves for sign-ins.
public sealed class ExternalConnectionTests
{
    private const string Document = "/.well-known/openid-configuration";

    [Theory]
    [InlineData("same", false)]
    [InlineData("same", true)]
    [InlineData("oauth", false)]
    public async Task AGoodTestOfADisabledProviderShowsWhoSignedIn(
        string provider,
        bool formPost
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider, formPost);
        browser.Configure(value => value with { Enabled = false });

        ExternalLoginTest test = await browser.RunAsync();

        Assert.Null(test.Failure);
        Assert.Null(test.ProviderError);
        Assert.Equal(browser.Key, test.Key);
        Assert.Equal("1", test.Revision);
        Assert.Equal(browser.Fixture.Clock.Now, test.FinishedAt);
        bool oauth = provider == "oauth";
        Assert.Equal(
            oauth ? "oauth@example.test" : "oidc@example.test",
            test.Email
        );
        Assert.True(test.EmailVerified);
        Assert.Equal(oauth ? "OAuth User" : "OIDC User", test.DisplayName);
        Assert.Empty(test.Methods);
        // Nothing of the flow stays, and a reload shows the same result.
        Assert.Equal(
            ConnectionTestBrowser.ResultCookie,
            Assert.Single(browser.Cookies).Key
        );
        Assert.Equal(test.Email, (await browser.ReadAsync())!.Email);
    }

    [Theory]
    [InlineData("same")]
    [InlineData("oauth")]
    public async Task TheAuthorizationRequestIsTheOneOfASignIn(string provider)
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);

        ExternalLoginTestStart start = await browser.BeginAsync();
        ExternalStart signIn = await browser.Fixture.BeginIsolatedAsync(
            "tenant-a",
            provider
        );

        Assert.Equal(Request(signIn.Url), Request(start.AuthorizationUrl!));
    }

    [Theory]
    [InlineData("same")]
    [InlineData("oauth")]
    public async Task AProviderMaySendNeitherEmailNorName(string provider)
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync(provider);
        Sign(browser, claims => claims.Remove("email"));
        browser.Fixture.Answer = path =>
            path == "/profile"
                ? Results.Json(new { id = "oauth-subject" })
                : null;

        ExternalLoginTest test = await browser.RunAsync();

        Assert.Null(test.Failure);
        Assert.Null(test.Email);
        Assert.False(test.EmailVerified);
        Assert.Null(test.DisplayName);
        Assert.Empty(test.Methods);
    }

    [Fact]
    public async Task AnEmailIsNotVerifiedWhenTheProviderDoesNotSay()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        Sign(browser, _ => { });

        ExternalLoginTest test = await browser.RunAsync();

        Assert.Equal("oidc@example.test", test.Email);
        Assert.False(test.EmailVerified);
    }

    [Theory]
    [InlineData("""["pwd","mfa"]""", "pwd,mfa")]
    [InlineData("""["pwd","pwd"]""", "pwd,pwd")]
    [InlineData("\"mfa\"", "mfa")]
    [InlineData("[]", "")]
    [InlineData("""[7,true,null,["x"],{"x":1},"fido"]""", "fido")]
    [InlineData("""["1","2","3","4","5","6","7","8","9"]""", "1,2,3,4,5,6,7,8")]
    [InlineData(
        """["","a\nb","123456789012345678901234567890123","fido"]""",
        "fido"
    )]
    // 32 characters each: the first has 32 bytes, the second 33.
    [InlineData(
        """["12345678901234567890123456789012","\u00e82345678901234567890123456789012"]""",
        "12345678901234567890123456789012"
    )]
    public async Task TheMethodsAreTheSignedTextsThatFit(
        string amr,
        string expected
    )
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        Sign(browser, claims =>
            claims["amr"] = JsonSerializer.Deserialize<JsonElement>(amr)
        );

        ExternalLoginTest test = await browser.RunAsync();

        Assert.Null(test.Failure);
        Assert.Equal(expected, string.Join(',', test.Methods));
    }

    [Fact]
    public async Task ALongNameIsCutAtACharacterAndALongEmailIsLeftOut()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        Sign(browser, claims =>
        {
            // 323 bytes in 168 characters.
            claims["email"] = new string('\u00e8', 155) + "@example.test";
            claims["email_verified"] = true;
            claims["name"] = "a" + Repeat("\U0001F600", 200);
        });

        ExternalLoginTest test = await browser.RunAsync();

        Assert.Null(test.Failure);
        Assert.Null(test.Email);
        Assert.False(test.EmailVerified);
        Assert.Equal("a" + Repeat("\U0001F600", 63), test.DisplayName);
    }

    [Fact]
    public async Task TheLargestResultFitsInTheCookieOfABrowser()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        string revision = new('\u8a9e', 128),
            email = "a" + new string('\u8a9e', 102) + "@example.test",
            name = Repeat("\U0001F600", 64);
        string[] methods =
        [
            .. Enumerable
                .Range(0, 8)
                .Select(index => new string('\u8a9e', 10) + "a" + index),
        ];
        Assert.Equal(384, Encoding.UTF8.GetByteCount(revision));
        Assert.Equal(320, Encoding.UTF8.GetByteCount(email));
        Assert.Equal(256, Encoding.UTF8.GetByteCount(name));
        Assert.All(methods, value =>
            Assert.Equal(32, Encoding.UTF8.GetByteCount(value))
        );
        browser.Configure(value => value with { Revision = revision });
        Sign(browser, claims =>
        {
            claims["email"] = email;
            claims["email_verified"] = true;
            claims["name"] = name;
            claims["amr"] = methods;
        });

        ExternalLoginTestStart start = await browser.BeginAsync();
        using HttpResponseMessage callback = await browser.CallbackAsync(
            await browser.AuthorizeAsync(start)
        );
        string header = ConnectionTestBrowser.ResultHeader(callback)!;
        ExternalLoginTest test = await browser.ResultAsync(callback);

        Assert.InRange(Encoding.UTF8.GetByteCount(header), 1, 4096);
        Assert.Equal(revision, test.Revision);
        Assert.Equal(email, test.Email);
        Assert.True(test.EmailVerified);
        Assert.Equal(name, test.DisplayName);
        Assert.Equal(methods, test.Methods);
    }

    [Fact]
    public async Task TheResultCookieIsForTheSiteAndForFiveMinutes()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();

        ExternalLoginTestStart start = await browser.BeginAsync();
        using HttpResponseMessage callback = await browser.CallbackAsync(
            await browser.AuthorizeAsync(start)
        );

        var cookie = SetCookieHeaderValue.Parse(
            ConnectionTestBrowser.ResultHeader(callback)
        );
        Assert.Equal(
            Microsoft.Net.Http.Headers.SameSiteMode.Lax,
            cookie.SameSite
        );
        Assert.Equal(browser.Fixture.Clock.Now.AddMinutes(5), cookie.Expires);
        Assert.DoesNotContain(
            "oidc",
            cookie.Value.ToString(),
            StringComparison.OrdinalIgnoreCase
        );
    }

    [Fact]
    public async Task ATestReadsTheDocumentAgainWhileSignInsKeepTheirCopy()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        ExternalRuntimeFixture fixture = browser.Fixture;
        ExternalStart signIn = await fixture.BeginIsolatedAsync(
            "tenant-a",
            "same"
        );

        fixture.DiscoveryIssuerMismatch = true;
        ExternalLoginTestStart wrong = await browser.BeginAsync();
        using HttpResponseMessage response = await fixture.CompleteAsync(
            signIn
        );
        await fixture.BeginIsolatedAsync("tenant-a", "same");
        fixture.DiscoveryIssuerMismatch = false;
        ExternalLoginTest corrected = await browser.RunAsync();

        Assert.Equal(ExternalLoginTestFailure.Issuer, wrong.Failed!.Failure);
        Assert.Equal("/done", response.Headers.Location!.OriginalString);
        Assert.Single(fixture.Completion.Logins);
        Assert.Null(corrected.Failure);
    }

    [Fact]
    public async Task ATestLeavesNoCopyOfTheDocumentForSignIns()
    {
        await using ConnectionTestBrowser browser =
            await ConnectionTestBrowser.StartAsync();
        ExternalRuntimeFixture fixture = browser.Fixture;

        Assert.Null((await browser.RunAsync()).Failure);
        int reads = fixture.ProviderRequests.Count(path => path == Document);
        await fixture.BeginIsolatedAsync("tenant-a", "same");

        // Once at the begin and once at the callback.
        Assert.Equal(2, reads);
        Assert.Equal(
            3,
            fixture.ProviderRequests.Count(path => path == Document)
        );
    }

    // The claims of the fixture without email_verified and name, then changed.
    private static void Sign(
        ConnectionTestBrowser browser,
        Action<Dictionary<string, object?>> change
    ) =>
        browser.Fixture.RawIdToken = (nonce, client) =>
        {
            Dictionary<string, object?> claims = browser.Fixture.Claims(
                nonce,
                client
            );
            change(claims);
            return browser.Fixture.Sign(claims);
        };

    private static string Repeat(string value, int count) =>
        string.Concat(Enumerable.Repeat(value, count));

    // Address and parameters, without the values made at random for each request.
    private static SortedDictionary<string, string> Request(Uri url)
    {
        var request = new SortedDictionary<string, string>(
            StringComparer.Ordinal
        )
        {
            [""] = url.GetLeftPart(UriPartial.Path),
        };
        foreach (
            (
                string name,
                Microsoft.Extensions.Primitives.StringValues value
            ) in QueryHelpers.ParseQuery(url.Query)
        )
        {
            Assert.NotEqual("", value.ToString());
            request[name] = name is "state" or "nonce" or "code_challenge"
                ? "random"
                : value.ToString();
        }
        return request;
    }
}
