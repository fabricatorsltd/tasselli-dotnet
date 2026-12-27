using System.Collections.Immutable;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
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

// Section 6.6: OIDC login through Tasselli, the provider simulated by
// OidcFixture and the session stack over the real stores (SQLite).
public sealed class OidcTasselliLoginTests
{
    private const string ContinuationCookie = "__Host-tasselli-continuation";

    private static readonly JsonSerializerOptions RegisterJson =
        new JsonSerializerOptions(
            JsonSerializerDefaults.Web
        ).AddErrorPolymorphism();

    [Theory]
    [InlineData(OidcProviderProfile.Google)]
    [InlineData(OidcProviderProfile.Apple)]
    public async Task ALinkedSubjectSignsInThroughTheFinishRoute(
        OidcProviderProfile profile
    )
    {
        var hook = new EmailLinkLoginTests.RecordingHook();
        await using Harness h = await Harness.StartAsync(profile, hook: hook);
        OidcBrowser browser = await h.BrowserAsync();

        // The callback carries only the provider cookies, never the session
        // binding cookie (Apple answers with a cross-site form POST).
        using (
            HttpResponseMessage callback = await h.SignInAtProviderAsync(
                browser
            )
        )
        {
            Assert.True(
                callback.StatusCode == HttpStatusCode.Redirect,
                h.Oidc.Failure
            );
            Assert.Equal("/done", callback.Headers.Location!.OriginalString);
            string cookie = Assert.Single(
                callback.Headers.GetValues("Set-Cookie"),
                value =>
                    value.StartsWith(
                        ContinuationCookie + "=",
                        StringComparison.Ordinal
                    )
            );
            Assert.Contains(
                "httponly",
                cookie,
                StringComparison.OrdinalIgnoreCase
            );
            Assert.Contains(
                "samesite=lax",
                cookie,
                StringComparison.OrdinalIgnoreCase
            );
        }
        Assert.Empty(hook.Logins);
        string requestId = InteractiveSessionService.NewRequestId();
        Dictionary<string, string> lost = browser.Save();
        using HttpResponseMessage finished = await browser.FinishAsync(
            requestId
        );
        Assert.Contains(finished.Headers.GetValues("Set-Cookie"), value =>
            value.StartsWith(
                ContinuationCookie + "=;",
                StringComparison.Ordinal
            )
        );
        JsonElement signedIn = await LoginHost.ValueAsync(finished);
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
        string id = signedIn
            .GetProperty("session")
            .GetProperty("id")
            .GetString()!;
        Assert.Equal(
            TestUserIds.Text("user-1"),
            signedIn.GetProperty("session").GetProperty("userId").GetString()
        );
        PostLoginContext context = Assert.Single(hook.Logins);
        Assert.Equal(LoginMethods.ExternalProvider, context.Method);
        Assert.False(context.SecondFactor);
        Assert.Equal("external-subject", context.ExternalIdentity!.Subject);
        Assert.Equal("test-provider", context.ExternalIdentity.ProviderId);

        // The response was lost: the cookie is still there, and the same
        // requestId gets the same session without running the hook again.
        browser.Restore(lost);
        JsonElement retried = await LoginHost.ValueAsync(
            await browser.FinishAsync(requestId)
        );
        Assert.Equal(
            id,
            retried.GetProperty("session").GetProperty("id").GetString()
        );
        Assert.Single(hook.Logins);
        browser.Restore(lost);
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    [Fact]
    public async Task ALinkedLoginNamesItsSubjectForTheProviderTokenSink()
    {
        var sink = new RecordingTokenSink();
        await using Harness h = await Harness.StartAsync(
            extra: services => services.AddSingleton<IProviderTokenSink>(sink),
            retention: ProviderTokenRetention.Revocation
        );
        OidcBrowser browser = await h.BrowserAsync();

        using (
            HttpResponseMessage callback = await h.SignInAtProviderAsync(
                browser
            )
        )
        {
            Assert.True(
                callback.StatusCode == HttpStatusCode.Redirect,
                h.Oidc.Failure
            );
        }

        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(h.Host.F.Subject, tokens.Subject);
        Assert.Equal("external-subject", tokens.Account.Subject);
        Assert.Equal(
            "provider-refresh-token-canary",
            tokens.RevealRefreshToken()
        );
        Assert.Equal(OidcLoginPurpose.Login, tokens.Purpose);
    }

    [Fact]
    public async Task ALinkedLoginWhoseRequestNamedAnotherSubjectSignsInAndNamesNone()
    {
        var sink = new RecordingTokenSink();
        var other = new AuthenticationSubject(
            "cloud",
            TestUserIds.Of("someone-else")
        );
        await using Harness h = await Harness.StartAsync(
            extra: services =>
            {
                services.AddSingleton<IProviderTokenSink>(sink);
                // A host step earlier in the request named another subject.
                services.AddScoped(_ =>
                {
                    var named = new ProviderTokenSubject();
                    named.Set(other);
                    return named;
                });
            },
            retention: ProviderTokenRetention.Revocation
        );
        OidcBrowser browser = await h.BrowserAsync();

        using (
            HttpResponseMessage callback = await h.SignInAtProviderAsync(
                browser
            )
        )
        {
            Assert.True(
                callback.StatusCode == HttpStatusCode.Redirect,
                h.Oidc.Failure
            );
            Assert.Equal("/done", callback.Headers.Location!.OriginalString);
        }

        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Null(tokens.Subject);
        JsonElement signedIn = await LoginHost.ValueAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId())
        );
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
    }

    [Fact]
    public async Task AnUnlinkedLoginGivesTheProviderTokenSinkNoSubject()
    {
        var sink = new RecordingTokenSink();
        await using Harness h = await Harness.StartAsync(
            extra: services => services.AddSingleton<IProviderTokenSink>(sink),
            retention: ProviderTokenRetention.Revocation
        );
        h.Links.Resolution = null;
        OidcBrowser browser = await h.BrowserAsync();

        _ = await h.NotLinkedHandleAsync(browser);

        // The tokens are keyed by the provider account; no local subject yet.
        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Null(tokens.Subject);
        Assert.Equal("external-subject", tokens.Account.Subject);
    }

    // The sinks run at the callback, before the finish route answers: a
    // blocked account is still named, and the finish refuses it afterwards.
    [Fact]
    public async Task ABlockedLoginStillNamesItsSubjectForTheProviderTokenSink()
    {
        var sink = new RecordingTokenSink();
        await using Harness h = await Harness.StartAsync(
            extra: services => services.AddSingleton<IProviderTokenSink>(sink),
            retention: ProviderTokenRetention.Revocation
        );
        h.Links.Resolution = new(
            h.Host.F.Subject,
            AccountResolutionStatus.Blocked
        );
        OidcBrowser browser = await h.BrowserAsync();

        (await h.SignInAtProviderAsync(browser)).Dispose();

        ProviderTokens tokens = Assert.Single(sink.Received);
        Assert.Equal(h.Host.F.Subject, tokens.Subject);
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.AccountBlocked"
        );
    }

    [Fact]
    public async Task ASecondFactorFollowsTheProviderAndAmrNeverCounts()
    {
        var hook = new EmailLinkLoginTests.RecordingHook();
        await using Harness h = await Harness.StartAsync(hook: hook);
        string secret = await h.Host.SeedFactorsAsync();
        OidcBrowser browser = await h.BrowserAsync();
        (await h.SignInAtProviderAsync(browser)).Dispose();

        // The provider token carries amr "mfa"; it is not local MFA.
        JsonElement prompt = await LoginHost.ValueAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId())
        );
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        Assert.Empty(hook.Logins);
        JsonElement signedIn = await LoginHost.ValueAsync(
            await browser.PostAsync(
                "/auth/identity/login/browser/second-factor/totp",
                new
                {
                    continuation = prompt
                        .GetProperty("continuation")
                        .GetString(),
                    code = Totp.Compute(
                        secret,
                        h.Oidc.Clock.GetUtcNow().ToUnixTimeSeconds() / 30
                    ),
                    requestId = InteractiveSessionService.NewRequestId(),
                }
            )
        );
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
        PostLoginContext context = Assert.Single(hook.Logins);
        Assert.Equal(LoginMethods.ExternalProvider, context.Method);
        Assert.True(context.SecondFactor);
        Assert.NotNull(context.ExternalIdentity);
    }

    [Fact]
    public async Task NotLinkedAndBlockedLinksAnswer403AtTheFinish()
    {
        await using Harness h = await Harness.StartAsync();
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        (await h.SignInAtProviderAsync(browser)).Dispose();
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );

        h.Links.Resolution = new(
            h.Host.F.Subject,
            AccountResolutionStatus.Blocked
        )
        {
            Reason = "suspended",
        };
        (await h.SignInAtProviderAsync(browser)).Dispose();
        JsonElement blocked = await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.AccountBlocked"
        );
        Assert.Equal("suspended", blocked.GetProperty("reason").GetString());
    }

    [Fact]
    public async Task NotLinkedAnswersAHandleThatRegistersAndSignsInOnce()
    {
        var hook = new EmailLinkLoginTests.RecordingHook();
        await using Harness h = await Harness.StartAsync(hook: hook);
        h.Oidc.ProfileClaims["name"] = "Owner Example";
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        (await h.SignInAtProviderAsync(browser)).Dispose();
        using HttpResponseMessage notLinked = await browser.FinishAsync(
            InteractiveSessionService.NewRequestId()
        );
        Assert.DoesNotContain(
            notLinked.Headers.GetValues("Set-Cookie"),
            value =>
                value.StartsWith(
                    "__Host-tasselli-access=",
                    StringComparison.Ordinal
                )
        );
        JsonElement error = await ErrorAsync(
            notLinked,
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );
        string handle = error.GetProperty("registration").GetString()!;
        Assert.Equal(66, handle.Length);
        Assert.Equal(
            h.Oidc.Clock.Now + TimeSpan.FromMinutes(10),
            error.GetProperty("registrationExpiresAt").GetDateTimeOffset()
        );
        // Resolved by provider and subject only; nothing was linked by email.
        OidcExternalIdentity resolved = Assert.Single(h.Links.Resolved);
        Assert.Equal("external-subject", resolved.Subject);
        Assert.Empty(hook.Logins);

        // The product registers: the identity exactly as asserted, once.
        JsonElement registered = await LoginHost.ValueAsync(
            await browser.RegisterAsync(handle, link: true)
        );
        Assert.Equal(
            "test-provider",
            registered.GetProperty("providerId").GetString()
        );
        Assert.Equal(
            "external-subject",
            registered.GetProperty("subject").GetString()
        );
        Assert.Equal(
            "owner@example.test",
            registered.GetProperty("email").GetString()
        );
        Assert.True(registered.GetProperty("emailVerified").GetBoolean());
        Assert.Equal(
            "Owner Example",
            registered.GetProperty("displayName").GetString()
        );
        Assert.Empty(hook.Logins);
        Dictionary<string, string> registeredContext = browser.Save();

        // Tasselli starts the session through the ordinary finish route.
        JsonElement signedIn = await LoginHost.ValueAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId())
        );
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
        Assert.Equal(
            TestUserIds.Text("user-1"),
            signedIn.GetProperty("session").GetProperty("userId").GetString()
        );
        PostLoginContext context = Assert.Single(hook.Logins);
        Assert.Equal(LoginMethods.ExternalProvider, context.Method);
        Assert.Equal("external-subject", context.ExternalIdentity!.Subject);

        // A replay of the spent handle, from the same client context, gets
        // nothing.
        browser.Restore(registeredContext);
        await ErrorAsync(
            await browser.RegisterAsync(handle, link: true),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    // The tokens of an unlinked login are stored with no subject; the
    // registration that gives the identity one binds them, and a store that
    // fails never fails the login.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARegistrationBindsTheProviderGrantsOfItsIdentity(
        bool failing
    )
    {
        var grants = new RecordingGrantStore
        {
            Failure = failing ? new InvalidOperationException("down") : null,
        };
        await using Harness h = await Harness.StartAsync(extra: services =>
            services.AddSingleton<IProviderGrantStore>(grants)
        );
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        (await h.SignInAtProviderAsync(browser)).Dispose();
        using HttpResponseMessage notLinked = await browser.FinishAsync(
            InteractiveSessionService.NewRequestId()
        );
        JsonElement error = await ErrorAsync(
            notLinked,
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );
        string handle = error.GetProperty("registration").GetString()!;
        Assert.Empty(grants.Bound);

        JsonElement registered = await LoginHost.ValueAsync(
            await browser.RegisterAsync(handle, link: true)
        );

        Assert.Equal(
            "external-subject",
            registered.GetProperty("subject").GetString()
        );
        (ProviderAccountKey account, AuthenticationSubject subject) =
            Assert.Single(grants.Bound);
        Assert.Equal("test-provider", account.ProviderId);
        Assert.Equal("external-subject", account.Subject);
        Assert.Equal(h.Host.F.Subject, subject);
        // The login goes on to the session either way.
        JsonElement signedIn = await LoginHost.ValueAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId())
        );
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
    }

    [Fact]
    public async Task AnotherClientContextCannotRedeemOrSpendTheHandle()
    {
        await using Harness h = await Harness.StartAsync();
        OidcBrowser victim = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(victim);
        OidcBrowser attacker = await h.BrowserAsync();
        await ErrorAsync(
            await attacker.RegisterAsync(handle, link: true),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        Assert.Equal(0, h.Links.Registered);
        // The owner still redeems it.
        await LoginHost.ValueAsync(
            await victim.RegisterAsync(handle, link: true)
        );
        Assert.Equal(1, h.Links.Registered);
    }

    [Fact]
    public async Task AnExpiredHandleIsRefused()
    {
        await using Harness h = await Harness.StartAsync(identity: options =>
            options.OidcRegistrationLifetime = TimeSpan.FromMinutes(2)
        );
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(browser);
        h.Oidc.Clock.Now += TimeSpan.FromMinutes(2);
        await ErrorAsync(
            await browser.RegisterAsync(handle, link: true),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        Assert.Equal(0, h.Links.Registered);
    }

    [Fact]
    public async Task TheHandleEndsWhenTheLoginIsTooOldToFinish()
    {
        await using Harness h = await Harness.StartAsync(identity: options =>
            options.StepUpMaximumAge = TimeSpan.FromMinutes(5)
        );
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        (await h.SignInAtProviderAsync(browser)).Dispose();
        DateTimeOffset callback = h.Oidc.Clock.Now;
        JsonElement error = await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );
        Assert.Equal(
            callback + TimeSpan.FromMinutes(5),
            error.GetProperty("registrationExpiresAt").GetDateTimeOffset()
        );
        string handle = error.GetProperty("registration").GetString()!;

        // Just inside the login age, the registration still signs in.
        h.Oidc.Clock.Now = callback + TimeSpan.FromMinutes(4.5);
        await LoginHost.ValueAsync(
            await browser.RegisterAsync(handle, link: true)
        );
        Assert.Equal(
            "signedIn",
            (
                await LoginHost.ValueAsync(
                    await browser.FinishAsync(
                        InteractiveSessionService.NewRequestId()
                    )
                )
            )
                .GetProperty("status")
                .GetString()
        );

        // A handle past the login age is refused at the redeem.
        OidcBrowser late = await h.BrowserAsync();
        h.Links.Resolution = null;
        (await h.SignInAtProviderAsync(late)).Dispose();
        string other = (
            await ErrorAsync(
                await late.FinishAsync(
                    InteractiveSessionService.NewRequestId()
                ),
                HttpStatusCode.Forbidden,
                "Authentication.AccountNotLinked"
            )
        )
            .GetProperty("registration")
            .GetString()!;
        h.Oidc.Clock.Now += TimeSpan.FromMinutes(5);
        await ErrorAsync(
            await late.RegisterAsync(other, link: true),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    // The callback outcome lasts five minutes: read one tick before, gone at.
    [Fact]
    public async Task TheCallbackOutcomeEndsExactlyAtItsLifetime()
    {
        await using Harness h = await Harness.StartAsync();
        h.Links.Resolution = null;
        OidcBrowser early = await h.BrowserAsync();
        (await h.SignInAtProviderAsync(early)).Dispose();
        h.Oidc.Clock.Now += TimeSpan.FromMinutes(5) - TimeSpan.FromTicks(1);
        await ErrorAsync(
            await early.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );

        OidcBrowser late = await h.BrowserAsync();
        (await h.SignInAtProviderAsync(late)).Dispose();
        h.Oidc.Clock.Now += TimeSpan.FromMinutes(5);
        await ErrorAsync(
            await late.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    [Fact]
    public async Task AnUnlinkedRegistrationGetsNoSessionAndNoNewHandle()
    {
        await using Harness h = await Harness.StartAsync();
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(browser);
        // The product did not link: Tasselli never falls back to the email.
        JsonElement error = await ErrorAsync(
            await browser.RegisterAsync(handle, link: false),
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );
        Assert.False(error.TryGetProperty("registration", out _));
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        // The handle was spent by the first redeem.
        h.Links.Resolution = new(
            h.Host.F.Subject,
            AccountResolutionStatus.Active
        );
        await ErrorAsync(
            await browser.RegisterAsync(handle, link: true),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    [Fact]
    public async Task HandlesAndLoginContinuationsNeverStandInForEachOther()
    {
        await using Harness h = await Harness.StartAsync();
        await h.Host.SeedFactorsAsync();
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(browser);
        foreach (string factor in new[] { "totp", "recovery" })
        {
            await ErrorAsync(
                await browser.PostAsync(
                    "/auth/identity/login/browser/second-factor/" + factor,
                    new
                    {
                        continuation = handle,
                        code = "000000",
                        requestId = InteractiveSessionService.NewRequestId(),
                    }
                ),
                HttpStatusCode.BadRequest,
                "Authentication.InvalidProof"
            );
        }
        await ErrorAsync(
            await browser.PostAsync(
                "/auth/identity/login/browser/second-factor/passkey",
                new { continuation = handle }
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );

        // A login continuation token does not redeem as a handle.
        h.Links.Resolution = new(
            h.Host.F.Subject,
            AccountResolutionStatus.Active
        );
        (await h.SignInAtProviderAsync(browser)).Dispose();
        JsonElement prompt = await LoginHost.ValueAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId())
        );
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        await ErrorAsync(
            await browser.RegisterAsync(
                prompt.GetProperty("continuation").GetString()!,
                link: true
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        Assert.Equal(0, h.Links.Registered);
        // The handle itself is still unspent.
        await LoginHost.ValueAsync(
            await browser.RegisterAsync(handle, link: true)
        );
    }

    [Fact]
    public async Task ACookieFromAnotherClientContextOrNoCookieGets400()
    {
        await using Harness h = await Harness.StartAsync();
        OidcBrowser victim = await h.BrowserAsync();
        (await h.SignInAtProviderAsync(victim)).Dispose();
        OidcBrowser attacker = await h.BrowserAsync();
        await ErrorAsync(
            await attacker.FinishAsync(
                InteractiveSessionService.NewRequestId()
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );

        attacker.Set(ContinuationCookie, victim.Get(ContinuationCookie));
        await ErrorAsync(
            await attacker.FinishAsync(
                InteractiveSessionService.NewRequestId()
            ),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        // The victim still finishes.
        Assert.Equal(
            "signedIn",
            (
                await LoginHost.ValueAsync(
                    await victim.FinishAsync(
                        InteractiveSessionService.NewRequestId()
                    )
                )
            )
                .GetProperty("status")
                .GetString()
        );
    }

    // Without a continuation cookie too: the request id is refused first.
    [Fact]
    public async Task AMalformedRequestIdIsRefusedBeforeTheContinuationCookie()
    {
        await using Harness h = await Harness.StartAsync();
        OidcBrowser browser = await h.BrowserAsync();

        await ErrorAsync(
            await browser.FinishAsync("not-a-request-id"),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidInput"
        );
    }

    [Fact]
    public async Task ACredentialChangeBetweenCallbackAndFinishEndsTheLogin()
    {
        await using Harness h = await Harness.StartAsync();
        OidcBrowser browser = await h.BrowserAsync();
        (await h.SignInAtProviderAsync(browser)).Dispose();

        await h.Host.SeedAsync();

        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    [Fact]
    public async Task AProductCompletionRegisteredFirstKeepsWorking()
    {
        await using Harness h = await Harness.StartAsync(productFirst: true);

        OidcBrowserStart start = await h.Oidc.BeginAsync();
        using HttpResponseMessage callback = await h.Oidc.CallbackAsync(
            start,
            await h.Oidc.AuthorizeAsync(start)
        );

        Assert.True(
            callback.StatusCode == HttpStatusCode.Redirect,
            h.Oidc.Failure
        );
        Assert.Single(h.Oidc.Completion.Logins);
        Assert.DoesNotContain(callback.Headers.GetValues("Set-Cookie"), value =>
            value.StartsWith(ContinuationCookie + "=", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task AProductContextOrADisabledMethodIsRejectedAtTheCallback()
    {
        await using Harness h = await Harness.StartAsync();
        // The fixture's own begin route makes a product context.
        OidcBrowserStart start = await h.Oidc.BeginAsync();
        using HttpResponseMessage callback = await h.Oidc.CallbackAsync(
            start,
            await h.Oidc.AuthorizeAsync(start)
        );
        Assert.Equal(HttpStatusCode.Unauthorized, callback.StatusCode);

        await using Harness off = await Harness.StartAsync(identity: options =>
            options.LoginMethods = LoginMethods.Password
        );
        OidcBrowser browser = await off.BrowserAsync();
        using HttpResponseMessage begin = await browser.PostAsync(
            "/tasselli/start",
            new { }
        );
        Assert.Equal(HttpStatusCode.Forbidden, begin.StatusCode);
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.MethodUnavailable"
        );
    }

    [Fact]
    public async Task ProviderIdentitiesTasselliRefusesAreAudited()
    {
        await using Harness h = await Harness.StartAsync();
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;

        string handle = await h.NotLinkedHandleAsync(browser);
        Assert.Equal(
            1,
            await h.Host.F.AuditCountAsync(
                "Authentication.ExternalLoginRejected"
            )
        );
        await ErrorAsync(
            await browser.RegisterAsync(handle, link: false),
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );
        Assert.Equal(
            2,
            await h.Host.F.AuditCountAsync(
                "Authentication.ExternalLoginRejected"
            )
        );
        // A context Tasselli did not make is refused at the callback.
        OidcBrowserStart start = await h.Oidc.BeginAsync();
        using HttpResponseMessage callback = await h.Oidc.CallbackAsync(
            start,
            await h.Oidc.AuthorizeAsync(start)
        );
        Assert.Equal(HttpStatusCode.Unauthorized, callback.StatusCode);
        Assert.Equal(
            3,
            await h.Host.F.AuditCountAsync(
                "Authentication.ExternalLoginRejected"
            )
        );
    }

    [Fact]
    public async Task OidcLoginChecksItsPortsAtStartAndMapTime()
    {
        LoginHost prepared = await LoginHost.PrepareAsync();
        await using (prepared)
        {
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            prepared.AddServices(builder.Services);
            builder.Services.AddTasselliIdentityOidcLogin();
            await using WebApplication app = builder.Build();
            Assert.Contains(
                "ILoginProviderLinks",
                Assert
                    .Throws<InvalidOperationException>(() =>
                        app.MapTasselliLogin()
                    )
                    .Message
            );
            // Every failing start validator is reported.
            Exception start = await Assert.ThrowsAnyAsync<Exception>(() =>
                app.StartAsync()
            );
            Assert.Contains("ILoginProviderLinks", start.Message);
        }
        WebApplicationBuilder bare = WebApplication.CreateBuilder();
        bare.WebHost.UseTestServer();
        bare.Services.AddTasselliIdentityOidcLogin();
        await using WebApplication without = bare.Build();
        Exception identity = await Assert.ThrowsAnyAsync<Exception>(() =>
            without.StartAsync()
        );
        Assert.Contains("AddTasselliIdentity", identity.Message);
    }

    // A status the port has no business returning is a host fault, not an
    // active account.
    [Fact]
    public async Task AnUndefinedResolutionStatusStartsNoLogin()
    {
        await using Harness h = await Harness.StartAsync();
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = new(h.Host.F.Subject, (AccountResolutionStatus)99);

        using HttpResponseMessage callback = await h.SignInAtProviderAsync(
            browser
        );

        Assert.Equal(HttpStatusCode.Unauthorized, callback.StatusCode);
        Assert.DoesNotContain(callback.Headers.GetValues("Set-Cookie"), value =>
            value.StartsWith(ContinuationCookie + "=", StringComparison.Ordinal)
        );
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    [Fact]
    public async Task ARegistrationRedeemsNothingWhileTheMethodIsDisabled()
    {
        var options = new List<TasselliIdentityOptions>();
        await using Harness h = await Harness.StartAsync(identity: options.Add);
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(browser);

        ExternalLogin(options, false);
        await ErrorAsync(
            await browser.RegisterAsync(handle, link: true),
            HttpStatusCode.Forbidden,
            "Authentication.MethodUnavailable"
        );
        Assert.Equal(0, h.Links.Registered);

        // The handle was not spent.
        ExternalLogin(options, true);
        await LoginHost.ValueAsync(
            await browser.RegisterAsync(handle, link: true)
        );
        Assert.Equal(1, h.Links.Registered);
    }

    [Fact]
    public async Task ARegistrationContinuesNothingOnceTheMethodIsDisabled()
    {
        var options = new List<TasselliIdentityOptions>();
        await using Harness h = await Harness.StartAsync(identity: options.Add);
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(browser);
        h.Links.Continuing = (_, _) =>
        {
            ExternalLogin(options, false);
            return Task.CompletedTask;
        };

        await ErrorAsync(
            await browser.RegisterAsync(handle, link: true),
            HttpStatusCode.Forbidden,
            "Authentication.MethodUnavailable"
        );
    }

    [Fact]
    public async Task ARedeemedRegistrationContinuesOnce()
    {
        await using Harness h = await Harness.StartAsync();
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(browser);
        // The product continues before the route does.
        h.Links.Continuing = (http, registration) =>
            TasselliOidcRegistration.ContinueLoginAsync(http, registration);

        await ErrorAsync(
            await browser.RegisterAsync(handle, link: true),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    // RFC 0027: the look before the sign-up.
    [Fact]
    public async Task ALookReturnsTheIdentityAndLeavesTheHandle()
    {
        await using Harness h = await Harness.StartAsync();
        h.Oidc.ProfileClaims["name"] = "Owner Example";
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        (await h.SignInAtProviderAsync(browser)).Dispose();
        JsonElement error = await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );
        string handle = error.GetProperty("registration").GetString()!;
        int resolved = h.Links.Resolved.Count;
        int audited = await h.AuditCountAsync();

        using HttpResponseMessage first = await browser.LookAsync(handle);
        Assert.False(first.Headers.Contains("Set-Cookie"));
        JsonElement seen = await LoginHost.ValueAsync(first);
        h.Oidc.Clock.Now += TimeSpan.FromMinutes(1);
        JsonElement again = await LoginHost.ValueAsync(
            await browser.LookAsync(handle)
        );

        Assert.Equal(seen.GetRawText(), again.GetRawText());
        Assert.Equal(
            error.GetProperty("registrationExpiresAt").GetDateTimeOffset(),
            seen.GetProperty("expiresAt").GetDateTimeOffset()
        );
        Assert.Equal(
            "Owner Example",
            seen.GetProperty("displayName").GetString()
        );
        // The look asks no link and leaves no trace.
        Assert.Equal(resolved, h.Links.Resolved.Count);
        Assert.Equal(audited, await h.AuditCountAsync());

        JsonElement registered = await LoginHost.ValueAsync(
            await browser.RegisterAsync(handle, link: true)
        );
        foreach (JsonProperty value in seen.EnumerateObject())
        {
            if (value.Name != "expiresAt")
            {
                Assert.Equal(
                    registered.GetProperty(value.Name).GetRawText(),
                    value.Value.GetRawText()
                );
            }
        }
        await ErrorAsync(
            await browser.LookAsync(handle),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    [Fact]
    public async Task ALookIsRefusedWhileTheMethodIsDisabledAndSpendsNothing()
    {
        var options = new List<TasselliIdentityOptions>();
        await using Harness h = await Harness.StartAsync(identity: options.Add);
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(browser);

        ExternalLogin(options, false);
        await ErrorAsync(
            await browser.LookAsync(handle),
            HttpStatusCode.BadRequest,
            "Authentication.MethodUnavailable"
        );

        ExternalLogin(options, true);
        await LoginHost.ValueAsync(await browser.LookAsync(handle));
        await LoginHost.ValueAsync(
            await browser.RegisterAsync(handle, link: true)
        );
    }

    [Fact]
    public async Task ALookNeedsTheOwnBrowserClientAndItsCsrfToken()
    {
        await using Harness h = await Harness.StartAsync();
        OidcBrowser owner = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(owner);
        OidcBrowser other = await h.BrowserAsync();

        await ErrorAsync(
            await other.LookAsync(handle),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        await ErrorAsync(
            await owner.LookAsync(handle, csrf: ""),
            HttpStatusCode.BadRequest,
            "Authentication.ClientRejected"
        );
        await ErrorAsync(
            await owner.LookAsync(handle, csrf: other.Csrf),
            HttpStatusCode.BadRequest,
            "Authentication.CsrfRejected"
        );
        // A native client: its binding header, no cookies and no Origin.
        using HttpResponseMessage context =
            await h.Oidc.Browser.PostAsJsonAsync(
                "/auth/session/native/ios/context",
                new { }
            );
        context.EnsureSuccessStatusCode();
        JsonElement native =
            await context.Content.ReadFromJsonAsync<JsonElement>();
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "/tasselli/look"
        )
        {
            Content = JsonContent.Create(new { handle }),
        };
        request.Headers.Add(
            SessionHttpTransport.BindingHeader,
            native.GetProperty("binding").GetString()
        );
        await ErrorAsync(
            await h.Oidc.Browser.SendAsync(request),
            HttpStatusCode.BadRequest,
            "Authentication.ClientRejected"
        );

        // The owner still looks and redeems.
        await LoginHost.ValueAsync(await owner.LookAsync(handle));
        await LoginHost.ValueAsync(
            await owner.RegisterAsync(handle, link: true)
        );
    }

    // RFC 0002, Composition with existing policy, OIDC login: the callback is
    // a request of the user's browser and is the primary step of the Login
    // point; the finish route is the next step.
    // The refusal comes before the account: nothing is created and the
    // handle still registers from an address the policy admits.
    [Theory]
    [InlineData(AccessPoint.Anonymous)]
    [InlineData(AccessPoint.Login)]
    public async Task ARegistrationFromADeniedSourceIsRefusedBeforeTheAccount(
        AccessPoint point
    )
    {
        AccessPeer peer = new() { Address = "198.51.100.7" };
        await using Harness h = await Harness.StartAsync(
            extra: LoginAccessHttpTests.Access(
                peer,
                null,
                [
                    new AccessRule("deny", point, AccessOutcome.Deny)
                    {
                        Zone = ZoneCondition.OutsideZone,
                        ZoneId = "office",
                    },
                ]
            )
        );
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(browser);
        peer.Address = "203.0.113.50";

        await ErrorAsync(
            await browser.LookAsync(handle),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        await ErrorAsync(
            await browser.RegisterAsync(handle, link: true),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        Assert.Equal(0, h.Links.Registered);

        peer.Address = "198.51.100.7";
        (await browser.LookAsync(handle)).EnsureSuccessStatusCode().Dispose();
        (await browser.RegisterAsync(handle, link: true))
            .EnsureSuccessStatusCode()
            .Dispose();
        Assert.Equal(1, h.Links.Registered);
    }

    // A rule for a role, or for another login method, says nothing about a
    // new account; the continue judges the subject.
    [Fact]
    public async Task ARuleThatNeedNotConcernTheNewAccountDoesNotStopItsRegistration()
    {
        AccessPeer peer = new() { Address = "203.0.113.50" };
        await using Harness h = await Harness.StartAsync(
            extra: LoginAccessHttpTests.Access(
                peer,
                null,
                [
                    new AccessRule(
                        "admins",
                        AccessPoint.Login,
                        AccessOutcome.Deny
                    )
                    {
                        SubjectRoles = ["admin"],
                    },
                    new AccessRule(
                        "passwords",
                        AccessPoint.Login,
                        AccessOutcome.Deny
                    )
                    {
                        Methods = LoginMethods.Password,
                    },
                    LoginAccessHttpTests.Rule(AccessOutcome.RequireMultiFactor),
                ]
            )
        );
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(browser);

        (await browser.RegisterAsync(handle, link: true))
            .EnsureSuccessStatusCode()
            .Dispose();

        Assert.Equal(1, h.Links.Registered);
    }

    // A rule with roles needs the subject: the account exists by then, and
    // the continue refuses its login.
    [Fact]
    public async Task ARuleForARoleOfTheNewAccountRefusesTheContinue()
    {
        AccessPeer peer = new() { Address = "203.0.113.50" };
        await using Harness h = await Harness.StartAsync(
            extra: LoginAccessHttpTests.Access(
                peer,
                null,
                [
                    new AccessRule(
                        "contractors",
                        AccessPoint.Login,
                        AccessOutcome.Deny
                    )
                    {
                        SubjectRoles = ["contractor"],
                    },
                ]
            )
        );
        await h.Host.SeedAsync();
        h.Host.Facts.Principals[h.Host.F.Subject] = new(
            h.Host.F.Subject,
            ["contractor"]
        );
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(browser);

        await ErrorAsync(
            await browser.RegisterAsync(handle, link: true),
            HttpStatusCode.BadRequest,
            "Authentication.ExternalRejected"
        );

        Assert.Equal(1, h.Links.Registered);
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    [Fact]
    public async Task AnUnreadablePolicyRefusesARegistrationAndLeavesTheHandle()
    {
        AccessPeer peer = new() { Address = "198.51.100.7" };
        var breaker = new RegistrationBreaker();
        await using Harness h = await Harness.StartAsync(extra: services =>
        {
            services.AddScoped<IAccessPolicyEvaluator>(
                provider => new BrokenLoginPoint(
                    provider.GetRequiredService<AccessPolicyEvaluator>(),
                    breaker
                )
            );
            LoginAccessHttpTests.Access(peer, null)(services);
        });
        OidcBrowser browser = await h.BrowserAsync();
        h.Links.Resolution = null;
        string handle = await h.NotLinkedHandleAsync(browser);
        breaker.Failing = true;

        await ErrorAsync(
            await browser.RegisterAsync(handle, link: true),
            HttpStatusCode.BadRequest,
            "Authentication.AccessPolicyUnavailable"
        );
        Assert.Equal(0, h.Links.Registered);

        breaker.Failing = false;
        (await browser.RegisterAsync(handle, link: true))
            .EnsureSuccessStatusCode()
            .Dispose();
        Assert.Equal(1, h.Links.Registered);
    }

    [Fact]
    public async Task ADenyAtTheCallbackForASubjectWithoutAFactorIsARejectedProviderLogin()
    {
        AccessPeer peer = new() { Address = "203.0.113.50" };
        await using Harness h = await Harness.StartAsync(
            extra: LoginAccessHttpTests.Access(peer, AccessOutcome.Deny)
        );
        await h.Host.SeedAsync();
        OidcBrowser browser = await h.BrowserAsync();

        using (
            HttpResponseMessage callback = await h.SignInAtProviderAsync(
                browser
            )
        )
        {
            // The bridge's answer for a rejected login, no continuation.
            Assert.Equal(HttpStatusCode.Unauthorized, callback.StatusCode);
            Assert.Contains(
                "Authentication.ExternalRejected",
                await callback.Content.ReadAsStringAsync()
            );
        }
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        // Not a failed login of the account: the access row says why.
        Assert.Equal(
            0,
            await h.Host.F.AuditCountAsync(
                "Authentication.ExternalLoginRejected"
            )
        );
        Assert.Equal(
            1,
            await h.Host.F.AuditCountAsync("Authentication.AccessEvaluated")
        );
    }

    [Fact]
    public async Task ACallbackInsideTheZoneSignsInAndTheFinishFromOutsideIsAStepOfItsOwn()
    {
        AccessPeer peer = new() { Address = "198.51.100.7" };
        await using Harness h = await Harness.StartAsync(
            extra: LoginAccessHttpTests.Access(peer, AccessOutcome.Deny)
        );
        await h.Host.SeedAsync();
        OidcBrowser browser = await h.BrowserAsync();
        (await h.SignInAtProviderAsync(browser)).Dispose();

        // The browser moved out of the zone between the callback and the
        // finish: no factor to ask, so the answer is the rejected proof.
        peer.Address = "203.0.113.50";
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
    }

    [Fact]
    public async Task ACallbackDenyForASubjectWithAFactorRefusesAfterTheFactor()
    {
        AccessPeer peer = new() { Address = "203.0.113.50" };
        await using Harness h = await Harness.StartAsync(
            extra: LoginAccessHttpTests.Access(peer, AccessOutcome.Deny)
        );
        string secret = await h.Host.SeedFactorsAsync();
        OidcBrowser browser = await h.BrowserAsync();
        using (
            HttpResponseMessage callback = await h.SignInAtProviderAsync(
                browser
            )
        )
        {
            Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        }

        JsonElement prompt = await LoginHost.ValueAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId())
        );
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        // The factor arrives from inside the zone; the callback's Deny holds.
        peer.Address = "198.51.100.7";
        await ErrorAsync(
            await browser.PostAsync(
                "/auth/identity/login/browser/second-factor/totp",
                new
                {
                    continuation = prompt
                        .GetProperty("continuation")
                        .GetString(),
                    code = Totp.Compute(
                        secret,
                        h.Oidc.Clock.GetUtcNow().ToUnixTimeSeconds() / 30
                    ),
                    requestId = InteractiveSessionService.NewRequestId(),
                }
            ),
            HttpStatusCode.Forbidden,
            "Authentication.AccessDenied"
        );
    }

    [Fact]
    public async Task ARequireMultiFactorCallbackForASubjectWithoutAFactorGetsASetupSession()
    {
        AccessPeer peer = new() { Address = "203.0.113.50" };
        await using Harness h = await Harness.StartAsync(
            extra: LoginAccessHttpTests.Access(
                peer,
                AccessOutcome.RequireMultiFactor
            )
        );
        await h.Host.SeedAsync();
        OidcBrowser browser = await h.BrowserAsync();
        (await h.SignInAtProviderAsync(browser)).Dispose();

        JsonElement value = await LoginHost.ValueAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId())
        );

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        Assert.NotEqual(
            JsonValueKind.Null,
            value.GetProperty("session").GetProperty("restriction").ValueKind
        );
    }

    [Fact]
    public async Task AnUnreadablePolicyIsARejectedCallbackAndA503AtTheFinish()
    {
        AccessPeer peer = new() { Address = "198.51.100.7" };
        var breaker = new LoginAccessHttpTests.BreakerSwitch { Failing = true };
        await using Harness h = await Harness.StartAsync(extra: services =>
        {
            services.AddScoped<IAccessPolicyEvaluator>(
                provider => new LoginAccessHttpTests.SubjectBreaker(
                    provider.GetRequiredService<AccessPolicyEvaluator>(),
                    breaker
                )
            );
            LoginAccessHttpTests.Access(peer, AccessOutcome.Deny)(services);
        });
        await h.Host.SeedAsync();
        OidcBrowser browser = await h.BrowserAsync();

        // The bridge can answer only a rejected login, and nothing is stored.
        using (
            HttpResponseMessage callback = await h.SignInAtProviderAsync(
                browser
            )
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, callback.StatusCode);
        }

        // Readable at the callback, unreadable at the finish: 503.
        breaker.Failing = false;
        OidcBrowser second = await h.BrowserAsync();
        (await h.SignInAtProviderAsync(second)).Dispose();
        breaker.Failing = true;
        await ErrorAsync(
            await second.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.ServiceUnavailable,
            "Authentication.AccessPolicyUnavailable"
        );
    }

    private static void ExternalLogin(
        List<TasselliIdentityOptions> options,
        bool enabled
    )
    {
        foreach (TasselliIdentityOptions value in options)
        {
            value.LoginMethods = enabled
                ? value.LoginMethods | LoginMethods.ExternalProvider
                : value.LoginMethods & ~LoginMethods.ExternalProvider;
        }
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

    // A LoginHost's services inside the OIDC fixture's product app.
    private sealed class Harness : IAsyncDisposable
    {
        public LoginHost Host { get; private set; } = null!;
        public OidcFixture Oidc { get; private set; } = null!;
        public OidcLinks Links { get; private set; } = null!;
        private ProviderTokenRetention _retention;

        public static async Task<Harness> StartAsync(
            OidcProviderProfile profile = OidcProviderProfile.Google,
            IPostLoginHook? hook = null,
            bool productFirst = false,
            Action<TasselliIdentityOptions>? identity = null,
            Action<IServiceCollection>? extra = null,
            ProviderTokenRetention retention = ProviderTokenRetention.None
        )
        {
            Harness harness = new() { _retention = retention };
            try
            {
                harness.Host = await LoginHost.PrepareAsync(
                    identity: options =>
                    {
                        options.LoginMethods |= LoginMethods.ExternalProvider;
                        identity?.Invoke(options);
                    },
                    services: services =>
                    {
                        if (hook is not null)
                        {
                            services.AddSingleton(hook);
                        }
                        extra?.Invoke(services);
                    }
                );
                harness.Links = new(harness.Host.F.Subject);
                await harness.StartOidcAsync(profile, productFirst);
                return harness;
            }
            catch
            {
                await harness.DisposeAsync();
                throw;
            }
        }

        public async Task<OidcBrowser> BrowserAsync()
        {
            var browser = new OidcBrowser(
                Oidc.Browser,
                Oidc.Provider.PublicOrigin.GetLeftPart(UriPartial.Authority)
            );
            await browser.BeginAsync();
            return browser;
        }

        // Begin (an XHR with the CSRF token), the provider, and the callback
        // with only the provider's cookies.
        public async Task<HttpResponseMessage> SignInAtProviderAsync(
            OidcBrowser browser
        )
        {
            using HttpResponseMessage begin = await browser.PostAsync(
                "/tasselli/start",
                new { },
                record: false
            );
            Assert.True(
                begin.StatusCode == HttpStatusCode.Redirect,
                await begin.Content.ReadAsStringAsync()
            );
            var start = new OidcBrowserStart(
                begin.Headers.Location!,
                string.Join(
                    "; ",
                    begin
                        .Headers.GetValues("Set-Cookie")
                        .Select(value => value.Split(';')[0])
                )
            );
            HttpResponseMessage callback = await Oidc.CallbackAsync(
                start,
                await Oidc.AuthorizeAsync(start)
            );
            browser.Record(callback);
            return callback;
        }

        public async Task<string> NotLinkedHandleAsync(OidcBrowser browser)
        {
            (await SignInAtProviderAsync(browser)).Dispose();
            JsonElement error = await ErrorAsync(
                await browser.FinishAsync(
                    InteractiveSessionService.NewRequestId()
                ),
                HttpStatusCode.Forbidden,
                "Authentication.AccountNotLinked"
            );
            return error.GetProperty("registration").GetString()!;
        }

        public async Task<int> AuditCountAsync()
        {
            await using PasswordContext context =
                Host.F.Factory.CreateDbContext();
            return await context.Set<AuthenticationAuditRecord>().CountAsync();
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

        private async Task StartOidcAsync(
            OidcProviderProfile profile,
            bool productFirst
        )
        {
            LoginHost host = Host;
            OidcLinks links = Links;
            Oidc = await OidcFixture.StartAsync(
                profile,
                provider: provider =>
                    provider with
                    {
                        TokenRetention = _retention,
                    },
                services: (fixture, services) =>
                {
                    host.AddServices(services);
                    // One clock for the provider handler and Tasselli.
                    services.AddSingleton<TimeProvider>(fixture.Clock);
                    services.Configure<SessionHttpOptions>(options =>
                        options.BrowserOrigins = [
                            LoginHost.Origin,
                            fixture.Provider.PublicOrigin.GetLeftPart(
                                UriPartial.Authority
                            ),
                        ]
                    );
                    services.AddSingleton<ILoginProviderLinks>(links);
                    if (productFirst)
                    {
                        services.AddSingleton<IOidcLoginCompletion>(
                            fixture.Completion
                        );
                    }
                    services.AddTasselliIdentityOidcLogin();
                },
                map: (fixture, app) =>
                {
                    app.UseCors();
                    app.UseAuthorization();
                    app.MapTasselliSessions();
                    app.MapTasselliIdentity();
                    app.MapTasselliLogin();
                    // The product's registration route: redeem, create and
                    // link the account (simulated), then let Tasselli
                    // continue the login.
                    app.MapPost(
                        "/tasselli/register",
                        async (HttpContext http, RegisterInput input) =>
                        {
                            http.Response.Headers.CacheControl = "no-store";
                            try
                            {
                                RedeemedOidcRegistration registration =
                                    await TasselliOidcRegistration.RedeemAsync(
                                        http,
                                        input.Handle
                                    );
                                links.Registered++;
                                if (input.Link)
                                {
                                    links.Resolution = new(
                                        host.F.Subject,
                                        AccountResolutionStatus.Active
                                    );
                                }
                                if (links.Continuing is { } continuing)
                                {
                                    await continuing(http, registration);
                                }
                                await TasselliOidcRegistration.ContinueLoginAsync(
                                    http,
                                    registration
                                );
                                return Results.Json(
                                    new ResultEnvelope<OidcExternalIdentity>(
                                        true,
                                        registration.Identity,
                                        null
                                    ),
                                    RegisterJson
                                );
                            }
                            catch (StrongAuthenticationException error)
                            {
                                Error client = error.ClientError
                                    ?? Error.Failure(error.Code, error.Code);
                                return Results.Json(
                                    new ResultEnvelope<object>(
                                        false,
                                        null,
                                        client
                                    ),
                                    RegisterJson,
                                    statusCode: client.Type
                                    == ErrorType.Forbidden
                                        ? StatusCodes.Status403Forbidden
                                        : StatusCodes.Status400BadRequest
                                );
                            }
                        }
                    );
                    // The product's check before the sign-up.
                    app.MapPost(
                        "/tasselli/look",
                        async (HttpContext http, LookInput input) =>
                        {
                            http.Response.Headers.CacheControl = "no-store";
                            try
                            {
                                return Results.Json(
                                    new ResultEnvelope<OidcRegistrationPreview>(
                                        true,
                                        await TasselliOidcRegistration.PeekAsync(
                                            http,
                                            input.Handle
                                        ),
                                        null
                                    ),
                                    RegisterJson
                                );
                            }
                            catch (StrongAuthenticationException error)
                            {
                                return Results.Json(
                                    new ResultEnvelope<object>(
                                        false,
                                        null,
                                        Error.Failure(error.Code, error.Code)
                                    ),
                                    RegisterJson,
                                    statusCode: StatusCodes.Status400BadRequest
                                );
                            }
                        }
                    );
                    // The product's begin route.
                    app.MapPost(
                        "/tasselli/start",
                        async (HttpContext http, OidcLoginBridge bridge) =>
                        {
                            OidcLoginContext context;
                            try
                            {
                                context = TasselliOidcLogin.CreateContext(
                                    http,
                                    "/done"
                                );
                            }
                            catch (StrongAuthenticationException)
                            {
                                http.Response.StatusCode =
                                    StatusCodes.Status403Forbidden;
                                return;
                            }
                            await bridge.BeginAsync(
                                http,
                                fixture.Provider,
                                context
                            );
                        }
                    );
                }
            );
        }
    }

    // A browser on the product origin: the session context, its cookies and
    // the CSRF token.
    private sealed class OidcBrowser(HttpClient http, string origin)
    {
        private readonly Dictionary<string, string> _cookies = new(
            StringComparer.Ordinal
        );

        public string Csrf { get; private set; } = "";

        public async Task BeginAsync()
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Get,
                "/auth/session/browser/context"
            );
            request.Headers.Add("Origin", origin);
            using HttpResponseMessage response = await http.SendAsync(request);
            Record(response);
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

        public string Get(string name) => _cookies[name];

        public void Set(string name, string value) => _cookies[name] = value;

        public Task<HttpResponseMessage> RegisterAsync(
            string handle,
            bool link
        ) => PostAsync("/tasselli/register", new { handle, link });

        // csrf: null for the own token, "" for no header.
        public Task<HttpResponseMessage> LookAsync(
            string handle,
            string? csrf = null
        ) => PostAsync("/tasselli/look", new { handle }, csrf: csrf);

        public Task<HttpResponseMessage> FinishAsync(string requestId) =>
            PostAsync(
                "/auth/identity/login/browser/oidc/complete",
                new { requestId }
            );

        public async Task<HttpResponseMessage> PostAsync(
            string path,
            object body,
            bool record = true,
            string? csrf = null
        )
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path)
            {
                Content = JsonContent.Create(body),
            };
            request.Headers.Add("Origin", origin);
            if (csrf is not { Length: 0 })
            {
                request.Headers.Add(
                    SessionHttpTransport.CsrfHeader,
                    csrf ?? Csrf
                );
            }
            if (_cookies.Count > 0)
            {
                request.Headers.Add(
                    "Cookie",
                    string.Join(
                        "; ",
                        _cookies.Select(value => value.Key + "=" + value.Value)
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
                // Only the session cookies; the provider's stay with the
                // fixture's callback.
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
    }

    private sealed class OidcLinks(AuthenticationSubject subject)
        : ILoginProviderLinks
    {
        public AccountResolution? Resolution { get; set; } =
            new(subject, AccountResolutionStatus.Active);

        public List<OidcExternalIdentity> Resolved { get; } = [];

        public int Registered { get; set; }

        // Runs in the registration route between the redeem and its
        // continue.
        public Func<
            HttpContext,
            RedeemedOidcRegistration,
            Task
        >? Continuing { get; set; }

        public Task<ImmutableArray<string>> ListLinkedProvidersAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult<ImmutableArray<string>>(["test-provider"]);

        public Task<AccountResolution?> ResolveAsync(
            OidcExternalIdentity identity,
            CancellationToken cancellationToken
        )
        {
            Resolved.Add(identity);
            return Task.FromResult(Resolution);
        }
    }

    private sealed class RegistrationBreaker
    {
        public bool Failing { get; set; }
    }

    // The Login point cannot be read while the breaker fails.
    private sealed class BrokenLoginPoint(
        IAccessPolicyEvaluator inner,
        RegistrationBreaker breaker
    ) : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) =>
            breaker.Failing && request.Point == AccessPoint.Login
                ? throw new InvalidOperationException("The policy is down.")
                : inner.EvaluateAsync(request, cancellationToken);
    }

    private sealed record RegisterInput(string Handle, bool Link);

    private sealed record LookInput(string Handle);
}
