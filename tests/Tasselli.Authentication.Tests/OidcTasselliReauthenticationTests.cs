using System.Collections.Immutable;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Authentication.OpenIdConnect;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// Built-in provider reauthentication: a provider-only user proves the first
// factor again at the provider and gets a Primary step-up proof, so a factor
// enrollment raises the session to MultiFactor.
public sealed class OidcTasselliReauthenticationTests
{
    private const string Identity = "/auth/identity";
    private const string StepUpHeader = "X-Tasselli-Step-Up";
    private const string HandoffCookie = "__Host-tasselli-reauthentication";
    private const string OfficeAddress = "198.51.100.7";
    private const string OutsideAddress = "203.0.113.50";

    [Fact]
    public async Task AProviderOnlyUserEnrollsTotpAndReachesMultiFactor()
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();

        using (
            HttpResponseMessage callback = await h.ReauthenticateAsync(browser)
        )
        {
            Assert.True(
                callback.StatusCode == HttpStatusCode.Redirect,
                h.Oidc.Failure
            );
            // The proof never travels in a URL.
            Assert.Equal(
                "/settings",
                callback.Headers.Location!.OriginalString
            );
            Assert.Contains(callback.Headers.GetValues("Set-Cookie"), value =>
                value.StartsWith(HandoffCookie + "=", StringComparison.Ordinal)
                && value.Contains(
                    "httponly",
                    StringComparison.OrdinalIgnoreCase
                )
            );
        }
        Dictionary<string, string> replay = browser.Save();
        JsonElement proof = await LoginHost.ValueAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            )
        );
        Assert.Equal("primary", proof.GetProperty("assurance").GetString());

        // The handoff is single use, even with the cookie replayed.
        browser.Restore(replay);
        await ErrorAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );

        JsonElement enrolled = await h.EnrollTotpAsync(
            browser,
            proof.GetProperty("proof").GetString()
        );
        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.True(enrolled.TryGetProperty("session", out _));
        browser.Record(enrolled);
        JsonElement state = await LoginHost.ValueAsync(
            await browser.GetAsync(Identity + "/state")
        );
        Assert.Equal(
            "multiFactor",
            state.GetProperty("session").GetProperty("assurance").GetString()
        );
        Assert.Equal(
            JsonValueKind.Null,
            state.GetProperty("session").GetProperty("restriction").ValueKind
        );
    }

    [Fact]
    public async Task TheCompletionReadsItsBodyBeforeItRedeemsTheHandoff()
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        using (
            HttpResponseMessage callback = await h.ReauthenticateAsync(browser)
        )
        {
            Assert.True(
                callback.StatusCode == HttpStatusCode.Redirect,
                h.Oidc.Failure
            );
        }

        // A JSON string is not the empty object the route reads.
        await ErrorAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                "not an object"
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidInput"
        );

        // The handoff was not spent.
        JsonElement proof = await LoginHost.ValueAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            )
        );
        Assert.Equal("primary", proof.GetProperty("assurance").GetString());
    }

    [Fact]
    public async Task WithoutTheProofTheEnrollmentAsksForANewSignIn()
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        JsonElement enrolled = await h.EnrollTotpAsync(browser, null);
        Assert.True(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
    }

    [Theory]
    [InlineData("old-auth-time")]
    [InlineData("missing-auth-time")]
    [InlineData("other-subject")]
    public async Task AStaleOrForeignProviderAnswerMintsNothing(string failure)
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        h.Oidc.TokenFailure = failure;
        using (
            HttpResponseMessage callback = await h.ReauthenticateAsync(browser)
        )
        {
            Assert.Equal(HttpStatusCode.Forbidden, callback.StatusCode);
            Assert.Contains(
                "Authentication.ReauthenticationRejected",
                await callback.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
        }
        await ErrorAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    [Fact]
    public async Task ALinkRemovedOrReplacedBeforeTheCallbackMintsNothing()
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        OidcBrowserStart start = await h.BeginAsync(browser);
        h.Links.ExternalSubject = "replaced-subject";
        using HttpResponseMessage callback = await h.Oidc.CallbackAsync(
            start,
            await h.Oidc.AuthorizeAsync(start)
        );
        Assert.Equal(HttpStatusCode.Forbidden, callback.StatusCode);
    }

    [Fact]
    public async Task AHandoffOrProofOfAnotherSessionIsRefused()
    {
        await using Harness h = await Harness.StartAsync();
        Browser first = await h.SignedInAsync();
        Browser second = await h.SignedInAsync();
        using (
            HttpResponseMessage callback = await h.ReauthenticateAsync(first)
        )
        {
            Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        }
        // The first browser's handoff, carried to the second session.
        second.SetCookie(HandoffCookie, first.Cookie(HandoffCookie));
        await ErrorAsync(
            await second.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        // Refused before it was consumed: the first session still redeems it.
        JsonElement proof = await LoginHost.ValueAsync(
            await first.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            )
        );
        // Its proof is refused by any other session.
        await ErrorAsync(
            await h.EnrollTotpResponseAsync(
                second,
                proof.GetProperty("proof").GetString()
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        Assert.Equal(
            "primary",
            (
                await LoginHost.ValueAsync(
                    await second.GetAsync(Identity + "/state")
                )
            )
                .GetProperty("session")
                .GetProperty("assurance")
                .GetString()
        );
    }

    [Fact]
    public async Task AnAccountWithoutALinkIsRefusedAtBegin()
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        h.Links.Linked = false;
        using HttpResponseMessage begin = await h.BeginResponseAsync(browser);
        // No provider redirect and no intent cookie.
        Assert.False(
            begin.Headers.TryGetValues(
                "Set-Cookie",
                out IEnumerable<string>? cookies
            )
                && cookies.Any(value =>
                    value.StartsWith(
                        "__Host-tasselli.oidc.",
                        StringComparison.Ordinal
                    )
                )
        );
        await ErrorAsync(
            begin,
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationUnavailable"
        );
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("subject")]
    public async Task ALinkWithABlankIssuerOrSubjectIsRefusedAtBegin(
        string blank
    )
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        if (blank == "issuer")
        {
            h.Links.Issuer = () => "";
        }
        else
        {
            h.Links.ExternalSubject = "";
        }
        await ErrorAsync(
            await h.BeginResponseAsync(browser),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationUnavailable"
        );
    }

    [Fact]
    public async Task AProviderWithoutReauthenticationIsRefusedAtBegin()
    {
        await using Harness h = await Harness.StartAsync(
            reauthentication: false
        );
        Browser browser = await h.SignedInAsync();
        await ErrorAsync(
            await h.BeginResponseAsync(browser),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationUnavailable"
        );
        // An unknown provider id answers the same.
        await ErrorAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/other/begin",
                new { returnPath = "/settings" }
            ),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationUnavailable"
        );
    }

    [Fact]
    public async Task AProofOlderThanStepUpMaximumAgeDoesNotRaise()
    {
        await using Harness h = await Harness.StartAsync(
            stepUpMaximumAge: TimeSpan.FromMinutes(1)
        );
        Browser browser = await h.SignedInAsync();
        (await h.ReauthenticateAsync(browser)).Dispose();
        JsonElement proof = await LoginHost.ValueAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            )
        );
        JsonElement totp = await h.BeginTotpAsync(browser);
        // The proof's authentication time is the provider's auth_time, now
        // older than StepUpMaximumAge.
        h.Oidc.Clock.Now += TimeSpan.FromMinutes(2);
        await ErrorAsync(
            await h.CompleteTotpAsync(
                browser,
                totp,
                proof.GetProperty("proof").GetString()
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        Assert.Equal(
            "primary",
            (
                await LoginHost.ValueAsync(
                    await browser.GetAsync(Identity + "/state")
                )
            )
                .GetProperty("session")
                .GetProperty("assurance")
                .GetString()
        );
    }

    [Fact]
    public async Task AProofExactlyStepUpMaximumAgeOldStillRaises()
    {
        await using Harness h = await Harness.StartAsync(
            stepUpMaximumAge: TimeSpan.FromMinutes(1)
        );
        // The proof keeps the provider's auth_time, in whole seconds.
        h.Oidc.Clock.Now = DateTimeOffset.FromUnixTimeSeconds(
            h.Oidc.Clock.Now.ToUnixTimeSeconds()
        );
        Browser browser = await h.SignedInAsync();
        (await h.ReauthenticateAsync(browser)).Dispose();
        JsonElement proof = await LoginHost.ValueAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            )
        );
        JsonElement totp = await h.BeginTotpAsync(
            browser,
            proof.GetProperty("proof").GetString()
        );
        h.Oidc.Clock.Now += TimeSpan.FromMinutes(1);

        JsonElement enrolled = await LoginHost.ValueAsync(
            await h.CompleteTotpAsync(browser, totp, null)
        );

        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.True(enrolled.TryGetProperty("session", out _));
    }

    [Fact]
    public async Task TheProofCarriesTheProviderAuthenticationTime()
    {
        await using Harness h = await Harness.StartAsync(
            stepUpMaximumAge: TimeSpan.FromSeconds(30)
        );
        // The sign-in is 50 seconds old when the provider authenticates again:
        // older than StepUpMaximumAge, so only the provider's auth_time can
        // make the proof fresh enough to raise.
        h.Oidc.Clock.Now = DateTimeOffset.UtcNow.AddSeconds(-50);
        Browser browser = await h.SignedInAsync();
        h.Oidc.Clock.Now = DateTimeOffset.UtcNow;
        (await h.ReauthenticateAsync(browser)).Dispose();
        JsonElement proof = await LoginHost.ValueAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            )
        );
        JsonElement totp = await h.BeginTotpAsync(
            browser,
            proof.GetProperty("proof").GetString()
        );
        JsonElement enrolled = await LoginHost.ValueAsync(
            await h.CompleteTotpAsync(browser, totp, null)
        );
        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.True(enrolled.TryGetProperty("session", out _));
    }

    [Fact]
    public async Task AHostAuthorityIsKept()
    {
        await using Harness h = await Harness.StartAsync(
            productAuthority: true
        );
        Assert.Same(
            h.Oidc.Reauthentication,
            h.Services.GetRequiredService<IOidcReauthenticationAuthority>()
        );
    }

    [Fact]
    public async Task BeginAndCompleteNeedTheCsrfTokenAndTheAppOrigin()
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        string csrf = browser.Csrf;
        browser.Csrf = "";
        foreach (
            HttpResponseMessage refused in new[]
            {
                await h.BeginResponseAsync(browser),
                await browser.PostAsync(
                    Identity + "/reauthentication/external/complete",
                    new { }
                ),
            }
        )
        {
            using (refused)
            {
                // The session scheme refuses the write before the route.
                Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
            }
        }
        browser.Csrf = csrf;
        browser.Origin = "https://attacker.example.test";
        using HttpResponseMessage foreign = await h.BeginResponseAsync(browser);
        Assert.Equal(HttpStatusCode.Unauthorized, foreign.StatusCode);
        Assert.False(foreign.Headers.Contains("Set-Cookie"));
    }

    [Theory]
    [InlineData("/settings?next=x")]
    [InlineData("/orders/42/edit?tab=billing&step=2")]
    [InlineData("/search?q=caf%C3%A9+bar&from=%2Bhome")]
    public async Task TheCallbackReturnsToTheRequestedPageWithItsQuery(
        string returnPath
    )
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        using HttpResponseMessage callback = await h.ReauthenticateAsync(
            browser,
            returnPath
        );
        Assert.True(
            callback.StatusCode == HttpStatusCode.Redirect,
            h.Oidc.Failure
        );
        Assert.Equal(returnPath, callback.Headers.Location!.OriginalString);
        JsonElement proof = await LoginHost.ValueAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            )
        );
        Assert.Equal("primary", proof.GetProperty("assurance").GetString());
    }

    [Theory]
    [InlineData("https://attacker.example.test/")]
    [InlineData("//attacker.example.test/")]
    [InlineData("/\\attacker.example.test/")]
    [InlineData("/settings\\x")]
    [InlineData("/settings?next=//attacker.example.test/")]
    [InlineData("/settings?next=%2F%2Fattacker.example.test")]
    [InlineData("/settings?next=%2f%2fattacker.example.test")]
    [InlineData("/settings?next=%5Cattacker.example.test")]
    [InlineData("/settings?next=%252F%252F")]
    [InlineData("/settings?next=%0d%0aSet-Cookie:x")]
    [InlineData("/settings?next=%7F")]
    [InlineData("/settings?next=%zz")]
    [InlineData("/settings?next=%2")]
    [InlineData("/%2F/attacker.example.test")]
    [InlineData("/settings?next=x#fragment")]
    [InlineData("/settings?next=<script>")]
    [InlineData("/settings?next=caf\u00e9")]
    [InlineData("/settings?next=a\tb")]
    [InlineData("javascript:alert(1)")]
    [InlineData("")]
    public async Task AReturnPathThatIsNotLocalIsRefused(string returnPath)
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        await ErrorAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/test-provider/begin",
                new { returnPath }
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidInput"
        );
    }

    [Fact]
    public async Task AReturnPathOverTheLengthCapIsRefused()
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        await ErrorAsync(
            await h.BeginResponseAsync(
                browser,
                "/settings?next=" + new string('a', 512 - 15 + 1)
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidInput"
        );
        using HttpResponseMessage longest = await h.BeginResponseAsync(
            browser,
            "/settings?next=" + new string('a', 512 - 15)
        );
        Assert.Equal(HttpStatusCode.OK, longest.StatusCode);
    }

    [Theory]
    [InlineData("accounts.google.com", "accounts.google.com")]
    [InlineData("accounts.google.com", "https://accounts.google.com")]
    [InlineData("https://accounts.google.com", "accounts.google.com")]
    [InlineData("https://accounts.google.com", "https://accounts.google.com")]
    public async Task GoogleIssuerSpellingsMatchTheLink(
        string tokenIssuer,
        string linkIssuer
    )
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        h.Oidc.IssuerOverride = tokenIssuer;
        h.Links.Issuer = () => linkIssuer;
        using (
            HttpResponseMessage callback = await h.ReauthenticateAsync(browser)
        )
        {
            Assert.True(
                callback.StatusCode == HttpStatusCode.Redirect,
                h.Oidc.Failure
            );
        }
        JsonElement proof = await LoginHost.ValueAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            )
        );
        Assert.Equal("primary", proof.GetProperty("assurance").GetString());
    }

    [Theory]
    [InlineData("accounts.google.com", "https://accounts.google.com/")]
    [InlineData("https://accounts.google.com", "http://accounts.google.com")]
    [InlineData("accounts.google.com", "accounts.google.com.attacker.example")]
    [InlineData(
        "accounts.google.com",
        "https://accounts.google.com.attacker.example"
    )]
    [InlineData("accounts.google.com", "https://ACCOUNTS.GOOGLE.COM")]
    [InlineData(
        "accounts.google.com.attacker.example",
        "accounts.google.com.attacker.example"
    )]
    [InlineData(
        "https://accounts.google.com.attacker.example",
        "https://accounts.google.com.attacker.example"
    )]
    [InlineData("ACCOUNTS.GOOGLE.COM", "https://accounts.google.com")]
    [InlineData("http://accounts.google.com", "https://accounts.google.com")]
    [InlineData("https://accounts.google.com/", "https://accounts.google.com")]
    public async Task OtherIssuerSpellingsMintNothing(
        string tokenIssuer,
        string linkIssuer
    )
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        h.Oidc.IssuerOverride = tokenIssuer;
        h.Links.Issuer = () => linkIssuer;
        using HttpResponseMessage begin = await h.BeginResponseAsync(browser);
        if (begin.StatusCode == HttpStatusCode.OK)
        {
            OidcBrowserStart start = Harness.ProviderStart(
                begin,
                new Uri(
                    (await LoginHost.ValueAsync(begin))
                        .GetProperty("authorizationUrl")
                        .GetString()!
                )
            );
            using HttpResponseMessage callback = await h.Oidc.CallbackAsync(
                start,
                await h.Oidc.AuthorizeAsync(start)
            );
            browser.Record(callback);
            Assert.NotEqual(HttpStatusCode.Redirect, callback.StatusCode);
        }
        else
        {
            Assert.Equal(HttpStatusCode.Forbidden, begin.StatusCode);
        }
        await ErrorAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    [Fact]
    public async Task ARecoverySessionIsRefused()
    {
        await using Harness h = await Harness.StartAsync();
        await h.Host.SeedFactorsAsync();
        Browser browser = await h.SignedInAsync(
            "recovery",
            "0123456789ABCDEF0123456789ABCDEF"
        );
        await ErrorAsync(
            await h.BeginResponseAsync(browser),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationUnavailable"
        );
    }

    [Fact]
    public async Task AStepUpThatNeedsMoreThanPrimaryIsRefused()
    {
        await using Harness h = await Harness.StartAsync();
        string secret = await h.Host.SeedFactorsAsync();
        Browser browser = await h.SignedInAsync(
            "totp",
            Totp.Compute(
                secret,
                h.Oidc.Clock.GetUtcNow().ToUnixTimeSeconds() / 30
            )
        );
        await ErrorAsync(
            await h.BeginResponseAsync(browser),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationUnavailable"
        );
    }

    [Fact]
    public async Task BeginTakesTheExternalReauthenticationLimit()
    {
        await using Harness h = await Harness.StartAsync(identity: options =>
            options.Password.ReauthSubjectLimits = [
                new(TimeSpan.FromMinutes(1), 1),
            ]
        );
        Browser browser = await h.SignedInAsync();
        (await h.BeginAsync(browser)).GetHashCode();
        using HttpResponseMessage limited = await h.BeginResponseAsync(browser);
        Assert.True(limited.Headers.Contains("Retry-After"));
        await ErrorAsync(
            limited,
            HttpStatusCode.TooManyRequests,
            "Authentication.AttemptsExceeded"
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AProofRecordsWhetherItCameFromARecentProviderSession(
        bool recent
    )
    {
        await using Harness h = await Harness.StartAsync(
            provider: recent ? RecentSession(TimeSpan.FromMinutes(10)) : null
        );
        Browser browser = await h.SignedInAsync();
        int verified = await h.Host.F.AuditCountAsync(
            "Authentication.Verified"
        );
        // A provider session authenticated before the begin counts only
        // with RecentSession.
        h.Oidc.AuthTimeOffset = recent ? TimeSpan.FromMinutes(-5) : null;
        using (
            HttpResponseMessage callback = await h.ReauthenticateAsync(browser)
        )
        {
            Assert.True(
                callback.StatusCode == HttpStatusCode.Redirect,
                h.Oidc.Failure
            );
        }
        JsonElement proof = await LoginHost.ValueAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            )
        );
        Assert.Equal("primary", proof.GetProperty("assurance").GetString());
        AuthenticationCompletion completion = Assert.Single(
            (await h.Host.F.AccountAsync()).Completions
        );
        Assert.Equal(recent, completion.RecentProviderSession);
        Assert.Equal(StrongAuthenticationMethods.Primary, completion.Method);
        Assert.Equal(
            recent ? 1 : 0,
            await h.Host.F.AuditCountAsync(
                "Authentication.VerifiedRecentSession"
            )
        );
        Assert.Equal(
            verified + (recent ? 0 : 1),
            await h.Host.F.AuditCountAsync("Authentication.Verified")
        );
        // The proof is still a Primary step-up proof: it raises the session.
        JsonElement enrolled = await h.EnrollTotpAsync(
            browser,
            proof.GetProperty("proof").GetString()
        );
        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
    }

    [Fact]
    public async Task ARecentSessionAgeEqualToStepUpMaximumAgeStarts()
    {
        await using Harness h = await Harness.StartAsync(
            stepUpMaximumAge: TimeSpan.FromMinutes(10),
            provider: RecentSession(TimeSpan.FromMinutes(10))
        );
        Assert.Contains(h.Oidc.Logs.Messages, message =>
            message.Contains("uses RecentSession", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task ARecentSessionAgeAboveStepUpMaximumAgeFailsStart()
    {
        Exception error = await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using Harness h = await Harness.StartAsync(
                stepUpMaximumAge: TimeSpan.FromMinutes(10),
                provider: RecentSession(TimeSpan.FromMinutes(11))
            );
        });
        Assert.Contains(
            "ReauthenticationMaximumSessionAge must not exceed StepUpMaximumAge",
            error.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task APortWithoutFindLinkAsyncFailsStart()
    {
        Exception error = await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using Harness h = await Harness.StartAsync(
                port: new LegacyLinks()
            );
        });
        Assert.Contains(
            "FindLinkAsync",
            error.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task APortThatRefusesTheLookupIsRefusedAtBegin()
    {
        await using Harness h = await Harness.StartAsync(
            port: new RefusingLinks()
        );
        Browser browser = await h.SignedInAsync();
        await ErrorAsync(
            await h.BeginResponseAsync(browser),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationUnavailable"
        );
    }

    [Fact]
    public async Task APasswordSetBetweenBeginAndCallbackMintsNothing()
    {
        await using Harness h = await Harness.StartAsync();
        Browser browser = await h.SignedInAsync();
        OidcBrowserStart start = await h.BeginAsync(browser);
        // A new credential version, the session kept.
        await h
            .Services.GetRequiredService<PasswordCredentialService>()
            .SetPasswordAsync(
                h.Host.F.Subject,
                "a new password for the account 42",
                "test",
                FactorChangeSessionEffect.Preserve
            );
        using HttpResponseMessage callback = await h.Oidc.CallbackAsync(
            start,
            await h.Oidc.AuthorizeAsync(start)
        );
        Assert.Equal(HttpStatusCode.Forbidden, callback.StatusCode);
        Assert.False(
            callback.Headers.TryGetValues(
                "Set-Cookie",
                out IEnumerable<string>? set
            )
                && set.Any(value =>
                    value.StartsWith(
                        HandoffCookie + "=",
                        StringComparison.Ordinal
                    )
                    && !value.StartsWith(
                        HandoffCookie + "=;",
                        StringComparison.Ordinal
                    )
                )
        );
    }

    [Fact]
    public async Task ANativeUserEnrollsTotpWithTheProviderProof()
    {
        await using Harness h = await Harness.StartAsync(native: true);
        NativeClient app = await h.NativeSignedInAsync();
        OidcNativeChallenge challenge = await h.NativeBeginAsync(app);
        string token = h.Oidc.NativeToken(challenge);
        using HttpResponseMessage completed = await h.NativeCompleteAsync(
            app,
            challenge,
            token
        );
        Assert.False(completed.Headers.Contains("Set-Cookie"));
        JsonElement proof = await LoginHost.ValueAsync(completed);
        Assert.Equal("primary", proof.GetProperty("assurance").GetString());

        // The challenge is single use.
        await ErrorAsync(
            await h.NativeCompleteAsync(app, challenge, token),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationRejected"
        );

        string oldAccess = app.Access;
        JsonElement totp = await LoginHost.ValueAsync(
            await app.PostAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        JsonElement enrolled = await LoginHost.ValueAsync(
            await app.PostAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = Totp.Compute(
                        totp.GetProperty("sharedSecret").GetString()!,
                        h.Oidc.Clock.GetUtcNow().ToUnixTimeSeconds() / 30
                    ),
                },
                proof.GetProperty("proof").GetString()
            )
        );
        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.NotEqual(
            oldAccess,
            enrolled.GetProperty("accessToken").GetString()
        );
        Assert.True(enrolled.TryGetProperty("refreshToken", out _));
        app.Remember(enrolled);
        Assert.Equal(
            "multiFactor",
            (
                await LoginHost.ValueAsync(
                    await app.PostAsync(Identity + "/state", null)
                )
            )
                .GetProperty("session")
                .GetProperty("assurance")
                .GetString()
        );
    }

    [Fact]
    public async Task ANativeChallengeOrProofOfAnotherSessionIsRefused()
    {
        await using Harness h = await Harness.StartAsync(native: true);
        NativeClient first = await h.NativeSignedInAsync();
        NativeClient second = await h.NativeSignedInAsync();
        OidcNativeChallenge challenge = await h.NativeBeginAsync(first);
        string token = h.Oidc.NativeToken(challenge);
        await ErrorAsync(
            await h.NativeCompleteAsync(second, challenge, token),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationRejected"
        );
        JsonElement proof = await LoginHost.ValueAsync(
            await h.NativeCompleteAsync(first, challenge, token)
        );
        JsonElement totp = await LoginHost.ValueAsync(
            await second.PostAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        await ErrorAsync(
            await second.PostAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = Totp.Compute(
                        totp.GetProperty("sharedSecret").GetString()!,
                        h.Oidc.Clock.GetUtcNow().ToUnixTimeSeconds() / 30
                    ),
                },
                proof.GetProperty("proof").GetString()
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    [Theory]
    [InlineData("old-auth-time")]
    [InlineData("other-subject")]
    public async Task AStaleOrForeignNativeTokenMintsNothing(string failure)
    {
        await using Harness h = await Harness.StartAsync(native: true);
        NativeClient app = await h.NativeSignedInAsync();
        OidcNativeChallenge challenge = await h.NativeBeginAsync(app);
        await ErrorAsync(
            await h.NativeCompleteAsync(
                app,
                challenge,
                h.Oidc.NativeToken(challenge, failure)
            ),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationRejected"
        );
    }

    [Fact]
    public async Task ANativeSessionIsRefusedWithoutTheNativeDelegates()
    {
        await using Harness h = await Harness.StartAsync();
        NativeClient app = await h.NativeSignedInAsync();
        await ErrorAsync(
            await app.PostAsync(
                Identity + "/reauthentication/external/test-provider/begin",
                new { clientId = "mobile" }
            ),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationUnavailable"
        );
    }

    [Fact]
    public async Task NativeCompletionTakesTheExternalReauthenticationLimit()
    {
        await using Harness h = await Harness.StartAsync(
            native: true,
            identity: options =>
                options.Password.ReauthSubjectLimits = [
                    new(TimeSpan.FromMinutes(1), 2),
                ]
        );
        NativeClient app = await h.NativeSignedInAsync();
        OidcNativeChallenge challenge = await h.NativeBeginAsync(app);
        // A token that fails validation leaves the challenge usable.
        await ErrorAsync(
            await h.NativeCompleteAsync(
                app,
                challenge,
                h.Oidc.NativeToken(challenge, "signature")
            ),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationRejected"
        );
        using HttpResponseMessage limited = await h.NativeCompleteAsync(
            app,
            challenge,
            h.Oidc.NativeToken(challenge)
        );
        Assert.True(limited.Headers.Contains("Retry-After"));
        await ErrorAsync(
            limited,
            HttpStatusCode.TooManyRequests,
            "Authentication.AttemptsExceeded"
        );
    }

    [Fact]
    public async Task AnAuthTimeBeforeTheChallengeIsRefused()
    {
        await using Harness h = await Harness.StartAsync(native: true);
        NativeClient app = await h.NativeSignedInAsync();
        OidcNativeChallenge challenge = await h.NativeBeginAsync(app);
        // Two minutes before the challenge: within StepUpMaximumAge (10
        // minutes) but not a sign-in for this reauthentication.
        DateTimeOffset now = h.Oidc.Clock.Now;
        h.Oidc.Clock.Now = now - TimeSpan.FromMinutes(2);
        string token = h.Oidc.NativeToken(challenge);
        h.Oidc.Clock.Now = now;
        await ErrorAsync(
            await h.NativeCompleteAsync(app, challenge, token),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationRejected"
        );
    }

    [Fact]
    public async Task ALinkPortFailureAtTheNativeCompletionIsNotARejectedToken()
    {
        await using Harness h = await Harness.StartAsync(native: true);
        NativeClient app = await h.NativeSignedInAsync();
        OidcNativeChallenge challenge = await h.NativeBeginAsync(app);
        h.Links.Failure = new NotSupportedException();
        await ErrorAsync(
            await h.NativeCompleteAsync(
                app,
                challenge,
                h.Oidc.NativeToken(challenge)
            ),
            HttpStatusCode.Forbidden,
            "Authentication.ReauthenticationUnavailable"
        );

        OidcNativeChallenge second = await RetryBeginAsync(h, app);
        h.Links.Failure = new InvalidOperationException("links store down");
        using HttpResponseMessage failed = await h.NativeCompleteAsync(
            app,
            second,
            h.Oidc.NativeToken(second)
        );
        Assert.Equal(HttpStatusCode.InternalServerError, failed.StatusCode);
    }

    [Fact]
    public async Task StateOffersProvidersToNativeSessionsOnlyWithTheNativeDelegates()
    {
        await using (Harness browserOnly = await Harness.StartAsync())
        {
            NativeClient app = await browserOnly.NativeSignedInAsync();
            Assert.Empty(await ProvidersAsync(app));
        }
        await using Harness h = await Harness.StartAsync(native: true);
        Assert.Equal(
            ["test-provider"],
            await ProvidersAsync(await h.NativeSignedInAsync())
        );

        static async Task<string[]> ProvidersAsync(NativeClient app) =>
            [
                .. (
                    await LoginHost.ValueAsync(
                        await app.PostAsync(Identity + "/state", null)
                    )
                )
                    .GetProperty("reauthentication")
                    .GetProperty("providers")
                    .EnumerateArray()
                    .Select(item => item.GetString()!),
            ];
    }

    [Fact]
    public async Task ANativeBeginOrCompletionMissingAFieldIsInvalidInput()
    {
        await using Harness h = await Harness.StartAsync(native: true);
        NativeClient app = await h.NativeSignedInAsync();
        await ErrorAsync(
            await app.PostAsync(
                Identity + "/reauthentication/external/test-provider/begin",
                new { clientId = "" }
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidInput"
        );
        OidcNativeChallenge challenge = await h.NativeBeginAsync(app);
        await ErrorAsync(
            await app.PostAsync(
                Identity
                    + "/reauthentication/external/test-provider/native/complete",
                new
                {
                    clientId = "mobile",
                    challengeId = challenge.Id,
                    nonce = challenge.Nonce,
                    idToken = "",
                }
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidInput"
        );
        // The refused completion left the challenge to its own token.
        JsonElement proof = await LoginHost.ValueAsync(
            await h.NativeCompleteAsync(
                app,
                challenge,
                h.Oidc.NativeToken(challenge)
            )
        );
        Assert.Equal("primary", proof.GetProperty("assurance").GetString());
    }

    // The callback rechecks the stored binding: one that asks for a fresher
    // proof than StepUpMaximumAge still completes.
    [Fact]
    public async Task ABindingNarrowerThanStepUpMaximumAgeCompletes()
    {
        await using Harness h = await Harness.StartAsync(services: services =>
            services.AddSingleton<IOidcLoginIntentStore>(
                new NarrowingIntentStore(TimeSpan.FromMinutes(5))
            )
        );
        Browser browser = await h.SignedInAsync();

        using HttpResponseMessage callback = await h.ReauthenticateAsync(
            browser
        );

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
    }

    [Fact]
    public async Task TheAuthorityRejectsAContextWithoutASubject()
    {
        await using Harness h = await Harness.StartAsync();
        var authority = new TasselliOidcReauthenticationAuthority(
            new HttpContextAccessor
            {
                HttpContext = new DefaultHttpContext
                {
                    RequestServices = h.Services,
                },
            }
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                authority.AuthorizeAsync(
                    new OidcReauthenticationContext(
                        null!,
                        Guid.NewGuid(),
                        "binding",
                        "issuer",
                        "external-subject",
                        "action",
                        TimeSpan.FromMinutes(5)
                    ),
                    default
                )
            );
        Assert.Equal("Authentication.ReauthenticationRejected", error.Message);
    }

    // A revoke-all from another session lands between the session check and
    // the begin's account read: the begin ends with the session.
    [Fact]
    public async Task ASessionEndedDuringTheBeginIsRefused()
    {
        var race = new Race();
        await using Harness h = await Harness.StartAsync(
            native: true,
            // Unrestricted sessions, so the other one may revoke them all.
            identity: options => options.Mfa.Required = false,
            services: services =>
                services.AddScoped<IAuthenticationAttemptLimiter>(
                    provider => new RacingLimiter(
                        new EfAuthenticationAttemptLimiter<PasswordContext>(
                            provider.GetRequiredService<
                                IDbContextFactory<PasswordContext>
                            >(),
                            provider
                                .GetRequiredService<
                                    IOptions<ActionLimiterOptions>
                                >()
                                .Value
                        ),
                        race
                    )
                )
        );
        NativeClient app = await h.NativeSignedInAsync();
        NativeClient other = await h.NativeSignedInAsync();
        race.Run = async () =>
        {
            using HttpResponseMessage all = await other.PostAsync(
                "/auth/session/native/revoke-all",
                new { }
            );
            Assert.Equal(HttpStatusCode.NoContent, all.StatusCode);
        };

        await ErrorAsync(
            await app.PostAsync(
                Identity + "/reauthentication/external/test-provider/begin",
                new { clientId = "mobile" }
            ),
            HttpStatusCode.Unauthorized,
            "Authentication.InvalidSession"
        );
        Assert.Null(race.Run);
    }

    [Fact]
    public async Task BeginTakesTheExternalReauthenticationNetworkLimit()
    {
        await using Harness h = await Harness.StartAsync(
            native: true,
            identity: options =>
                options.Password.NetworkLimit = new(TimeSpan.FromMinutes(1), 1),
            services: services =>
                services.AddSingleton<IStartupFilter>(new ClientAddress())
        );
        NativeClient app = await h.NativeSignedInAsync();
        await h.NativeBeginAsync(app);
        using HttpResponseMessage limited = await app.PostAsync(
            Identity + "/reauthentication/external/test-provider/begin",
            new { clientId = "mobile" }
        );
        Assert.True(limited.Headers.Contains("Retry-After"));
        await ErrorAsync(
            limited,
            HttpStatusCode.TooManyRequests,
            "Authentication.AttemptsExceeded"
        );
    }

    // A begin after the link port recovered.
    // ---- RFC 0002: the StepUp point of the minting routes ----------------

    [Fact]
    public async Task AStepUpDenyAtTheBrowserCompletionLeavesTheHandoffUnconsumed()
    {
        AccessPeer peer = new() { Address = OfficeAddress };
        await using Harness h = await Harness.StartAsync(
            services: Access(peer, OutsideOffice(AccessOutcome.Deny))
        );
        Browser browser = await h.SignedInAsync();
        using (
            HttpResponseMessage callback = await h.ReauthenticateAsync(browser)
        )
        {
            Assert.True(
                callback.StatusCode == HttpStatusCode.Redirect,
                h.Oidc.Failure
            );
        }
        peer.Address = OutsideAddress;

        await ErrorAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            ),
            HttpStatusCode.Forbidden,
            "Authentication.AccessDenied"
        );

        peer.Address = OfficeAddress;
        JsonElement proof = await LoginHost.ValueAsync(
            await browser.PostAsync(
                Identity + "/reauthentication/external/complete",
                new { }
            )
        );
        Assert.Equal("primary", proof.GetProperty("assurance").GetString());
    }

    [Fact]
    public async Task AStepUpDenyAtTheNativeCompletionLeavesTheChallengeUnconsumed()
    {
        AccessPeer peer = new() { Address = OfficeAddress };
        await using Harness h = await Harness.StartAsync(
            native: true,
            services: Access(peer, OutsideOffice(AccessOutcome.Deny))
        );
        NativeClient app = await h.NativeSignedInAsync();
        OidcNativeChallenge challenge = await h.NativeBeginAsync(app);
        string token = h.Oidc.NativeToken(challenge);
        peer.Address = OutsideAddress;

        await ErrorAsync(
            await h.NativeCompleteAsync(app, challenge, token),
            HttpStatusCode.Forbidden,
            "Authentication.AccessDenied"
        );

        peer.Address = OfficeAddress;
        JsonElement proof = await LoginHost.ValueAsync(
            await h.NativeCompleteAsync(app, challenge, token)
        );
        Assert.Equal("primary", proof.GetProperty("assurance").GetString());
    }

    [Fact]
    public async Task ARecentProviderSessionOlderThanTheRuleAgeIsRefusedAtTheWrapper()
    {
        AccessPeer peer = new() { Address = OfficeAddress };
        await using Harness h = await Harness.StartAsync(
            provider: RecentSession(TimeSpan.FromMinutes(10)),
            services: Access(
                peer,
                OutsideOffice(AccessOutcome.RequireFreshStepUp) with
                {
                    StepUpMaximumAge = TimeSpan.FromMinutes(1),
                }
            )
        );
        Browser browser = await h.SignedInAsync();
        // The provider session is five minutes old.
        h.Oidc.AuthTimeOffset = TimeSpan.FromMinutes(-5);
        using (
            HttpResponseMessage callback = await h.ReauthenticateAsync(browser)
        )
        {
            Assert.True(
                callback.StatusCode == HttpStatusCode.Redirect,
                h.Oidc.Failure
            );
        }
        string proof = (
            await LoginHost.ValueAsync(
                await browser.PostAsync(
                    Identity + "/reauthentication/external/complete",
                    new { }
                )
            )
        )
            .GetProperty("proof")
            .GetString()!;
        peer.Address = OutsideAddress;
        JsonElement totp = await h.BeginTotpAsync(browser);

        // The rule's minute counts from the provider's auth_time.
        await ErrorAsync(
            await h.CompleteTotpAsync(browser, totp, proof),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        // Unspent: inside the office the same proof raises the session.
        peer.Address = OfficeAddress;
        JsonElement enrolled = await LoginHost.ValueAsync(
            await h.CompleteTotpAsync(browser, totp, proof)
        );
        Assert.True(enrolled.TryGetProperty("session", out _));
    }

    private static AccessRule OutsideOffice(AccessOutcome outcome) =>
        new("outside-office", AccessPoint.StepUp, outcome)
        {
            Zone = ZoneCondition.OutsideZone,
            ZoneId = "office",
        };

    // Access policy with the office zone and one rule, the socket peer the
    // test chooses.
    private static Action<IServiceCollection> Access(
        AccessPeer peer,
        AccessRule rule
    ) =>
        services =>
        {
            services.AddSingleton<IStartupFilter>(new AccessPeerFilter(peer));
            services.AddScoped<IAccessPolicyStore, NoAccessStore>();
            services.AddTasselliAccess(options =>
            {
                options.AddressSource = ClientAddressSource.SocketPeer;
                options.HostZones =
                [
                    new NetworkZone("office", "Office", ["198.51.100.0/24"]),
                ];
                options.HostRules = [rule];
            });
        };

    private static Func<OidcProvider, OidcProvider> RecentSession(
        TimeSpan age
    ) =>
        provider =>
            provider with
            {
                ReauthenticationFreshness =
                    OidcReauthenticationFreshness.RecentSession,
                ReauthenticationMaximumSessionAge = age,
            };

    private static async Task<OidcNativeChallenge> RetryBeginAsync(
        Harness h,
        NativeClient app
    )
    {
        h.Links.Failure = null;
        return await h.NativeBeginAsync(app);
    }

    private static async Task<JsonElement> ErrorAsync(
        HttpResponseMessage response,
        HttpStatusCode status,
        string code
    )
    {
        using (response)
        {
            JsonElement error = await LoginHost.ErrorAsync(response, status);
            Assert.Equal(code, error.GetProperty("code").GetString());
            return error;
        }
    }

    private sealed class Harness : IAsyncDisposable
    {
        public LoginHost Host { get; private set; } = null!;
        public OidcFixture Oidc { get; private set; } = null!;
        public Links Links { get; private set; } = null!;
        public IServiceProvider Services { get; private set; } = null!;
        private bool _seeded;

        public static async Task<Harness> StartAsync(
            bool reauthentication = true,
            bool productAuthority = false,
            TimeSpan? stepUpMaximumAge = null,
            bool native = false,
            Action<TasselliIdentityOptions>? identity = null,
            ILoginProviderLinks? port = null,
            Func<OidcProvider, OidcProvider>? provider = null,
            Action<IServiceCollection>? services = null
        )
        {
            Harness harness = new();
            try
            {
                harness.Host = await LoginHost.PrepareAsync(identity: options =>
                {
                    options.LoginMethods |= LoginMethods.ExternalProvider;
                    // The provider-only user signs in to a SetupRequired session.
                    options.Mfa.Required = true;
                    if (stepUpMaximumAge is { } age)
                    {
                        options.StepUpMaximumAge = age;
                    }
                    identity?.Invoke(options);
                });
                harness.Links = new(harness.Host.F.Subject);
                await harness.StartOidcAsync(
                    reauthentication,
                    productAuthority,
                    native,
                    port,
                    provider,
                    services
                );
                return harness;
            }
            catch
            {
                await harness.DisposeAsync();
                throw;
            }
        }

        // A native session; Tasselli has no built-in native OIDC login, so
        // it starts from a password login of the same subject.
        public async Task<NativeClient> NativeSignedInAsync()
        {
            if (!_seeded)
            {
                await Host.SeedAsync();
                _seeded = true;
            }
            var app = new NativeClient(Oidc.Browser);
            await app.ContextAsync();
            JsonElement signedIn = await LoginHost.ValueAsync(
                await app.PostAsync(
                    Identity + "/login/native/password",
                    new
                    {
                        login = LoginHostDefaults.Login,
                        password = PasswordFixture.Password,
                        requestId = InteractiveSessionService.NewRequestId(),
                    }
                )
            );
            app.Remember(signedIn);
            return app;
        }

        public async Task<OidcNativeChallenge> NativeBeginAsync(
            NativeClient app
        )
        {
            JsonElement value = await LoginHost.ValueAsync(
                await app.PostAsync(
                    Identity + "/reauthentication/external/test-provider/begin",
                    new { clientId = "mobile" }
                )
            );
            return new(
                value.GetProperty("challengeId").GetString()!,
                value.GetProperty("nonce").GetString()!,
                value.GetProperty("expiresAt").GetDateTimeOffset()
            );
        }

        public Task<HttpResponseMessage> NativeCompleteAsync(
            NativeClient app,
            OidcNativeChallenge challenge,
            string token
        ) =>
            app.PostAsync(
                Identity
                    + "/reauthentication/external/test-provider/native/complete",
                new
                {
                    clientId = "mobile",
                    challengeId = challenge.Id,
                    nonce = challenge.Nonce,
                    idToken = token,
                }
            );

        // A session through Tasselli OIDC login, with no password; with a
        // factor, the second factor named by method.
        public async Task<Browser> SignedInAsync(
            string? method = null,
            string? code = null
        )
        {
            var browser = new Browser(
                Oidc.Browser,
                Oidc.Provider.PublicOrigin.GetLeftPart(UriPartial.Authority)
            );
            await browser.ContextAsync();
            using HttpResponseMessage begin = await browser.PostAsync(
                "/tasselli/start",
                new { },
                record: false
            );
            OidcBrowserStart start = ProviderStart(
                begin,
                begin.Headers.Location!
            );
            using (
                HttpResponseMessage callback = await Oidc.CallbackAsync(
                    start,
                    await Oidc.AuthorizeAsync(start)
                )
            )
            {
                browser.Record(callback);
            }
            JsonElement signedIn = await LoginHost.ValueAsync(
                await browser.PostAsync(
                    Identity + "/login/browser/oidc/complete",
                    new { requestId = InteractiveSessionService.NewRequestId() }
                )
            );
            if (method is not null)
            {
                signedIn = await LoginHost.ValueAsync(
                    await browser.PostAsync(
                        Identity + "/login/browser/second-factor/" + method,
                        new
                        {
                            continuation = signedIn
                                .GetProperty("continuation")
                                .GetString(),
                            code,
                            requestId = InteractiveSessionService.NewRequestId(),
                        }
                    )
                );
            }
            Assert.Equal(
                "signedIn",
                signedIn.GetProperty("status").GetString()
            );
            browser.Record(signedIn);
            return browser;
        }

        public Task<HttpResponseMessage> BeginResponseAsync(
            Browser browser,
            string returnPath = "/settings"
        ) =>
            browser.PostAsync(
                Identity + "/reauthentication/external/test-provider/begin",
                new { returnPath },
                record: false
            );

        public async Task<OidcBrowserStart> BeginAsync(
            Browser browser,
            string returnPath = "/settings"
        )
        {
            using HttpResponseMessage begin = await BeginResponseAsync(
                browser,
                returnPath
            );
            JsonElement value = await LoginHost.ValueAsync(begin);
            return ProviderStart(
                begin,
                new Uri(value.GetProperty("authorizationUrl").GetString()!)
            );
        }

        // Begin, the provider and the callback with only the provider's
        // cookies; the handoff cookie the callback sets goes to the browser.
        public async Task<HttpResponseMessage> ReauthenticateAsync(
            Browser browser,
            string returnPath = "/settings"
        )
        {
            OidcBrowserStart start = await BeginAsync(browser, returnPath);
            HttpResponseMessage callback = await Oidc.CallbackAsync(
                start,
                await Oidc.AuthorizeAsync(start)
            );
            browser.Record(callback);
            return callback;
        }

        public async Task<JsonElement> EnrollTotpAsync(
            Browser browser,
            string? proof
        ) =>
            await LoginHost.ValueAsync(
                await EnrollTotpResponseAsync(browser, proof)
            );

        public async Task<HttpResponseMessage> EnrollTotpResponseAsync(
            Browser browser,
            string? proof
        ) =>
            await CompleteTotpAsync(
                browser,
                await BeginTotpAsync(browser),
                proof
            );

        public async Task<JsonElement> BeginTotpAsync(
            Browser browser,
            string? proof = null
        ) =>
            await LoginHost.ValueAsync(
                await browser.PostAsync(
                    Identity + "/factors/totp/enrollment",
                    new { name = "Phone" },
                    stepUp: proof
                )
            );

        public async Task<HttpResponseMessage> CompleteTotpAsync(
            Browser browser,
            JsonElement totp,
            string? proof
        )
        {
            return await browser.PostAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = Totp.Compute(
                        totp.GetProperty("sharedSecret").GetString()!,
                        Oidc.Clock.GetUtcNow().ToUnixTimeSeconds() / 30
                    ),
                },
                stepUp: proof
            );
        }

        public async ValueTask DisposeAsync()
        {
            if (Oidc is not null)
            {
                await Oidc.DisposeAsync();
            }
            if (Host is not null)
            {
                await Host.DisposeAsync();
            }
        }

        internal static OidcBrowserStart ProviderStart(
            HttpResponseMessage begin,
            Uri location
        ) =>
            new(
                location,
                string.Join(
                    "; ",
                    begin
                        .Headers.GetValues("Set-Cookie")
                        .Select(value => value.Split(';')[0])
                        .Where(value =>
                            !value.StartsWith(
                                "__Host-tasselli-",
                                StringComparison.Ordinal
                            )
                        )
                )
            );

        private async Task StartOidcAsync(
            bool reauthentication,
            bool productAuthority,
            bool native,
            ILoginProviderLinks? port,
            Func<OidcProvider, OidcProvider>? provider,
            Action<IServiceCollection>? more
        )
        {
            LoginHost host = Host;
            Links links = Links;
            Oidc = await OidcFixture.StartAsync(
                reauthentication: reauthentication,
                registerAuthority: productAuthority,
                provider: provider,
                services: (fixture, services) =>
                {
                    host.AddServices(services);
                    services.AddSingleton<TimeProvider>(fixture.Clock);
                    services.Configure<SessionHttpOptions>(options =>
                        options.BrowserOrigins = [
                            LoginHost.Origin,
                            fixture.Provider.PublicOrigin.GetLeftPart(
                                UriPartial.Authority
                            ),
                        ]
                    );
                    links.Issuer = () => fixture.TokenIssuer;
                    services.AddSingleton<ILoginProviderLinks>(port ?? links);
                    services.AddTasselliIdentityOidcLogin();
                    OidcProvider Provider(string id) =>
                        id == fixture.Provider.Id
                            ? fixture.Provider
                            : throw new InvalidOperationException();
                    static OidcLoginBridge Bridge(HttpContext http) =>
                        http.RequestServices.GetRequiredService<OidcLoginBridge>();
                    if (native)
                    {
                        services.AddTasselliIdentityOidcReauthentication(
                            (http, id, context) =>
                                Bridge(http)
                                    .BeginAsync(http, Provider(id), context),
                            (http, id, client, context, binding) =>
                                Bridge(http)
                                    .BeginNativeAsync(
                                        http,
                                        Provider(id),
                                        client,
                                        context,
                                        binding
                                    ),
                            (http, id, client, exchange, binding) =>
                                Bridge(http)
                                    .CompleteNativeAsync(
                                        http,
                                        Provider(id),
                                        client,
                                        exchange,
                                        binding
                                    )
                        );
                    }
                    else
                    {
                        services.AddTasselliIdentityOidcReauthentication(
                            (http, id, context) =>
                                Bridge(http)
                                    .BeginAsync(http, Provider(id), context)
                        );
                    }
                    more?.Invoke(services);
                },
                map: (fixture, app) =>
                {
                    app.UseCors();
                    app.UseAuthorization();
                    app.MapTasselliSessions();
                    app.MapTasselliIdentity();
                    app.MapTasselliLogin();
                    app.MapPost(
                        "/tasselli/start",
                        async (HttpContext http, OidcLoginBridge bridge) =>
                            await bridge.BeginAsync(
                                http,
                                fixture.Provider,
                                TasselliOidcLogin.CreateContext(http, "/done")
                            )
                    );
                    Services = app.Services.CreateScope().ServiceProvider;
                }
            );
        }
    }

    private sealed class Links(AuthenticationSubject subject)
        : ILoginProviderLinks
    {
        public bool Linked { get; set; } = true;
        public Func<string> Issuer { get; set; } = () => "";
        public string ExternalSubject { get; set; } = "external-subject";
        public Exception? Failure { get; set; }

        public Task<ImmutableArray<string>> ListLinkedProvidersAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<ImmutableArray<string>>(
                Linked ? ["test-provider"] : []
            );

        public Task<AccountResolution?> ResolveAsync(
            OidcExternalIdentity identity,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<AccountResolution?>(
                new(subject, AccountResolutionStatus.Active)
            );

        public Task<LoginProviderLink?> FindLinkAsync(
            AuthenticationSubject linked,
            string providerId,
            CancellationToken cancellationToken
        ) =>
            Failure is { } failure
                ? throw failure
                : Task.FromResult<LoginProviderLink?>(
                    Linked && linked == subject && providerId == "test-provider"
                        ? new(Issuer(), ExternalSubject)
                        : null
                );
    }

    private sealed class NarrowingIntentStore(TimeSpan age)
        : IOidcLoginIntentStore
    {
        private readonly OidcMemoryStore _inner = new();

        public Task CreateAsync(
            OidcLoginIntent intent,
            CancellationToken cancellationToken
        ) => _inner.CreateAsync(intent, cancellationToken);

        public async Task<OidcLoginIntent?> TryConsumeAsync(
            string intentId,
            string providerId,
            string browserBindingHash,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            OidcLoginIntent? intent = await _inner.TryConsumeAsync(
                intentId,
                providerId,
                browserBindingHash,
                now,
                cancellationToken
            );
            return intent?.Context.Reauthentication is { } binding
                ? intent with
                {
                    Context = intent.Context with
                    {
                        Reauthentication = binding with
                        {
                            MaximumAuthenticationAge = age,
                        },
                    },
                }
                : intent;
        }
    }

    // A links port from before FindLinkAsync.
    private sealed class LegacyLinks : ILoginProviderLinks
    {
        public Task<ImmutableArray<string>> ListLinkedProvidersAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult<ImmutableArray<string>>(["test-provider"]);

        public Task<AccountResolution?> ResolveAsync(
            OidcExternalIdentity identity,
            CancellationToken cancellationToken
        ) => Task.FromResult<AccountResolution?>(null);
    }

    // A port that implements FindLinkAsync but refuses at run time.
    private sealed class RefusingLinks : ILoginProviderLinks
    {
        private readonly Links _links = new(
            new("cloud", TestUserIds.Of("user-1"))
        );

        public Task<ImmutableArray<string>> ListLinkedProvidersAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => _links.ListLinkedProvidersAsync(subject, cancellationToken);

        public Task<AccountResolution?> ResolveAsync(
            OidcExternalIdentity identity,
            CancellationToken cancellationToken
        ) => _links.ResolveAsync(identity, cancellationToken);

        public Task<LoginProviderLink?> FindLinkAsync(
            AuthenticationSubject subject,
            string providerId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    // A native app: its session binding and tokens, no cookies and no Origin.
    private sealed class NativeClient(HttpClient http)
    {
        private string _binding = "";

        public string Access { get; private set; } = "";

        public async Task ContextAsync()
        {
            using HttpResponseMessage response = await PostAsync(
                "/auth/session/native/ios/context",
                new { }
            );
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            _binding = json.RootElement.GetProperty("binding").GetString()!;
        }

        public void Remember(JsonElement grant)
        {
            if (grant.TryGetProperty("binding", out JsonElement binding))
            {
                _binding = binding.GetString()!;
            }
            Access = grant.GetProperty("accessToken").GetString()!;
        }

        public async Task<HttpResponseMessage> PostAsync(
            string path,
            object? body,
            string? stepUp = null
        )
        {
            using var request = new HttpRequestMessage(
                body is null ? HttpMethod.Get : HttpMethod.Post,
                path
            );
            if (body is not null)
            {
                request.Content = JsonContent.Create(body);
            }
            if (_binding.Length > 0)
            {
                request.Headers.Add(
                    SessionHttpTransport.BindingHeader,
                    _binding
                );
            }
            if (Access.Length > 0)
            {
                request.Headers.Authorization = new("Bearer", Access);
            }
            if (stepUp is not null)
            {
                request.Headers.Add(StepUpHeader, stepUp);
            }
            return await http.SendAsync(request);
        }
    }

    // A browser on the provider's public origin: its session cookies and CSRF
    // token. Provider cookies stay with the callback.
    private sealed class Browser(HttpClient http, string origin)
    {
        public string Origin { get; set; } = origin;

        private readonly Dictionary<string, string> _cookies = new(
            StringComparer.Ordinal
        );

        public string Csrf { get; set; } = "";

        public async Task ContextAsync()
        {
            using HttpResponseMessage response = await GetAsync(
                "/auth/session/browser/context"
            );
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            Csrf = json.RootElement.GetProperty("csrfToken").GetString()!;
        }

        public Dictionary<string, string> Save() => new(_cookies);

        public void Restore(Dictionary<string, string> saved)
        {
            _cookies.Clear();
            foreach ((string name, string value) in saved)
            {
                _cookies[name] = value;
            }
        }

        public string Cookie(string name) => _cookies[name];

        public void SetCookie(string name, string value) =>
            _cookies[name] = value;

        public void Record(JsonElement grant)
        {
            if (grant.TryGetProperty("csrfToken", out JsonElement csrf))
            {
                Csrf = csrf.GetString()!;
            }
        }

        public Task<HttpResponseMessage> GetAsync(string path) =>
            SendAsync(new HttpRequestMessage(HttpMethod.Get, path), true);

        public Task<HttpResponseMessage> PostAsync(
            string path,
            object body,
            bool record = true,
            string? stepUp = null
        )
        {
            var request = new HttpRequestMessage(HttpMethod.Post, path)
            {
                Content = JsonContent.Create(body),
            };
            request.Headers.Add(SessionHttpTransport.CsrfHeader, Csrf);
            if (stepUp is not null)
            {
                request.Headers.Add(StepUpHeader, stepUp);
            }
            return SendAsync(request, record);
        }

        public void Record(HttpResponseMessage response)
        {
            if (
                !response.Headers.TryGetValues(
                    "Set-Cookie",
                    out IEnumerable<string>? values
                )
            )
            {
                return;
            }
            foreach (string value in values)
            {
                string[] pair = value.Split(';')[0].Split('=', 2);
                if (
                    !pair[0]
                        .StartsWith(
                            "__Host-tasselli-",
                            StringComparison.Ordinal
                        )
                )
                {
                    continue;
                }
                if (pair[1].Length == 0)
                {
                    _cookies.Remove(pair[0]);
                }
                else
                {
                    _cookies[pair[0]] = pair[1];
                }
            }
        }

        private async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            bool record
        )
        {
            using (request)
            {
                request.Headers.Add("Origin", Origin);
                if (_cookies.Count > 0)
                {
                    request.Headers.Add(
                        "Cookie",
                        string.Join(
                            "; ",
                            _cookies.Select(value =>
                                value.Key + "=" + value.Value
                            )
                        )
                    );
                }
                HttpResponseMessage response = await http.SendAsync(request);
                if (record)
                {
                    Record(response);
                }
                return response;
            }
        }
    }

    // Every request comes from one client address, as behind a trusted
    // proxy, so the network buckets apply.
    private sealed class ClientAddress : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(
            Action<IApplicationBuilder> next
        ) =>
            app =>
            {
                app.Use(
                    async (http, call) =>
                    {
                        http.Connection.RemoteIpAddress = IPAddress.Parse(
                            "192.0.2.45"
                        );
                        await call(http);
                    }
                );
                next(app);
            };
    }

    private sealed class Race
    {
        public Func<Task>? Run { get; set; }
    }

    // Runs the armed race once, before the begin takes its subject bucket.
    private sealed class RacingLimiter(
        IAuthenticationAttemptLimiter inner,
        Race race
    ) : IAuthenticationAttemptLimiter
    {
        public async Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            if (
                race.Run is { } run
                && keys.Any(key => key.Name == "external.reauth")
            )
            {
                race.Run = null;
                await run();
            }
            return await inner.TryAcquireAsync(keys, now, cancellationToken);
        }

        public Task ReleaseAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        ) => inner.ReleaseAsync(keys, acquiredAt, cancellationToken);
    }
}
