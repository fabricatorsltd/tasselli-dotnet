using System.Collections.Immutable;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Authentication.OpenIdConnect;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// Login through Tasselli for runtime providers: the fake OIDC issuer and the
// fake plain OAuth2 provider of ExternalRuntimeFixture, the real callback
// /auth/external/callback, the EF intent store and the session stack over
// the real stores (SQLite).
public sealed class ExternalTasselliLoginTests
{
    private const string ContinuationCookie = "__Host-tasselli-continuation";
    private const string PublicOrigin = "https://login.example.test";

    private static readonly JsonSerializerOptions RegisterJson =
        new JsonSerializerOptions(
            JsonSerializerDefaults.Web
        ).AddErrorPolymorphism();

    public static TheoryData<string> Providers => ["same", "oauth"];

    [Theory]
    [MemberData(nameof(Providers))]
    public async Task AnExistingLinkSignsInByNamespaceIssuerAndSubject(
        string provider
    )
    {
        var hook = new EmailLinkLoginTests.RecordingHook();
        await using Harness h = await Harness.StartAsync(hook);
        h.Link("tenant-a", provider, h.Subject(provider), h.Host.F.Subject);
        RuntimeBrowser browser = await h.BrowserAsync();

        using (
            HttpResponseMessage callback = await h.SignInAsync(
                browser,
                "tenant-a",
                provider
            )
        )
        {
            Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
            Assert.Equal("/done", callback.Headers.Location!.OriginalString);
            Assert.Contains(callback.Headers.GetValues("Set-Cookie"), value =>
                value.StartsWith(
                    ContinuationCookie + "=",
                    StringComparison.Ordinal
                )
            );
        }
        Assert.Empty(hook.Logins);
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
        Assert.False(context.SecondFactor);
        OidcExternalIdentity identity = context.ExternalIdentity!;
        ExternalAccountNamespace account = identity.ExternalAccount!;
        Assert.Equal(h.Subject(provider), identity.Subject);
        Assert.Equal(
            h.Runtime.Origin.AbsoluteUri.TrimEnd('/'),
            identity.Issuer
        );
        Assert.Equal(account.LinkProviderId, identity.ProviderId);
        Assert.StartsWith(
            "external.",
            identity.ProviderId,
            StringComparison.Ordinal
        );
        Assert.Equal(52, identity.ProviderId.Length);
        Assert.Equal(
            new ExternalAccountNamespace(
                provider == "oauth"
                    ? ExternalLoginProtocol.OAuth2
                    : ExternalLoginProtocol.OpenIdConnect,
                provider == "oauth" ? "oauth" : "oidc",
                "tenant-a",
                provider,
                "client-tenant-a"
            ),
            account
        );
        // OAuth API data is never fresh authentication evidence.
        if (provider == "oauth")
        {
            Assert.Null(identity.ProviderAuthenticatedAt);
        }
        Assert.Equal(0, await h.PendingIntentsAsync());
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public async Task ANewAccountRegistersThroughTheHandleAndSignsInOnce(
        string provider
    )
    {
        var hook = new EmailLinkLoginTests.RecordingHook();
        await using Harness h = await Harness.StartAsync(hook);
        RuntimeBrowser browser = await h.BrowserAsync();

        (await h.SignInAsync(browser, "tenant-a", provider)).Dispose();
        JsonElement notLinked = await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );
        string handle = notLinked.GetProperty("registration").GetString()!;
        Assert.Equal(
            1,
            await h.Host.F.AuditCountAsync(
                "Authentication.ExternalLoginRejected"
            )
        );

        using HttpResponseMessage registered = await browser.PostAsync(
            "/tasselli/register",
            new { handle }
        );
        Assert.True(
            registered.IsSuccessStatusCode,
            await registered.Content.ReadAsStringAsync()
        );
        OidcExternalIdentity created = Assert.Single(h.Links.Created);
        Assert.Equal(h.Subject(provider), created.Subject);
        Assert.NotNull(created.ExternalAccount);

        // The handle registers once.
        await ErrorAsync(
            await browser.PostAsync("/tasselli/register", new { handle }),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        JsonElement signedIn = await LoginHost.ValueAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId())
        );
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
        Assert.Single(hook.Logins);
    }

    // Once the provider has come back, the finish does not compare the
    // fingerprint: a change of the address does not stop it.
    [Theory]
    [InlineData("same", true)]
    [InlineData("same", false)]
    [InlineData("oauth", true)]
    [InlineData("oauth", false)]
    public async Task AProviderWithItsOwnAddressSignsIn(
        string provider,
        bool stays
    )
    {
        await using Harness h = await Harness.StartAsync();
        h.Link("tenant-a", provider, h.Subject(provider), h.Host.F.Subject);
        var key = new ExternalProviderKey("tenant-a", provider);
        ExternalProviderDefinition definition =
            provider == "oauth"
                ? h.Runtime.OAuth(key.TenantId, key.ProviderId)
                : h.Runtime.Oidc(key.TenantId, key.ProviderId);
        h.Runtime.Source.Set(definition with { UseOwnCallback = true });
        RuntimeBrowser browser = await h.BrowserAsync();

        ExternalStart start = await h.BeginAsync(browser, "tenant-a", provider);
        Assert.Equal(
            ExternalLoginBridge.CallbackPathFor(key),
            h.Runtime.CallbackPathOf(start.Url)
        );
        using (
            HttpResponseMessage callback = await h.Runtime.CompleteAsync(start)
        )
        {
            Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
            browser.Record(callback);
        }
        h.Runtime.Source.Set(definition with { UseOwnCallback = stays });
        JsonElement signedIn = await LoginHost.ValueAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId())
        );

        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
    }

    // The real completion, links, intents and audit of a host that also signs
    // in: a test of the connection leaves nothing in any of them.
    [Theory]
    [MemberData(nameof(Providers))]
    public async Task AConnectionTestLeavesNoSessionLinkIntentOrAuditEntry(
        string provider
    )
    {
        var hook = new EmailLinkLoginTests.RecordingHook();
        await using Harness h = await Harness.StartAsync(hook);
        h.Link("tenant-a", provider, h.Subject(provider), h.Host.F.Subject);
        ConnectionTestBrowser admin = h.ConnectionTest;
        admin.Key = new("tenant-a", provider);
        admin.Configure(value => value with { Enabled = false });
        int audited = await h.AuditCountAsync();

        ExternalLoginTest test = await admin.RunAsync();

        Assert.Null(test.Failure);
        Assert.Equal(
            ConnectionTestBrowser.ResultCookie,
            Assert.Single(admin.Cookies).Key
        );
        Assert.Empty(h.Links.Resolved);
        Assert.Empty(h.Links.Created);
        Assert.Empty(hook.Logins);
        Assert.Equal(0, await h.PendingIntentsAsync(all: true));
        Assert.Equal(audited, await h.AuditCountAsync());
    }

    [Fact]
    public async Task ABlockedAccountAnswers403AtTheFinish()
    {
        await using Harness h = await Harness.StartAsync();
        h.Link(
            "tenant-a",
            "oauth",
            "oauth-subject",
            h.Host.F.Subject,
            AccountResolutionStatus.Blocked
        );
        RuntimeBrowser browser = await h.BrowserAsync();
        (await h.SignInAsync(browser, "tenant-a", "oauth")).Dispose();
        JsonElement blocked = await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.AccountBlocked"
        );
        Assert.Equal("suspended", blocked.GetProperty("reason").GetString());
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public async Task ASecondFactorFollowsTheProvider(string provider)
    {
        var hook = new EmailLinkLoginTests.RecordingHook();
        await using Harness h = await Harness.StartAsync(hook);
        string secret = await h.Host.SeedFactorsAsync();
        h.Link("tenant-a", provider, h.Subject(provider), h.Host.F.Subject);
        RuntimeBrowser browser = await h.BrowserAsync();
        (await h.SignInAsync(browser, "tenant-a", provider)).Dispose();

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
                        h.Runtime.Clock.GetUtcNow().ToUnixTimeSeconds() / 30
                    ),
                    requestId = InteractiveSessionService.NewRequestId(),
                }
            )
        );
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
        Assert.True(Assert.Single(hook.Logins).SecondFactor);
    }

    [Fact]
    public async Task AReplayedOrExpiredIntentIsRejectedAtTheCallback()
    {
        await using Harness h = await Harness.StartAsync();
        h.Link("tenant-a", "same", "oidc-subject", h.Host.F.Subject);
        RuntimeBrowser browser = await h.BrowserAsync();

        ExternalStart start = await h.BeginAsync(browser, "tenant-a", "same");
        ExternalCallback callback = await h.Runtime.AuthorizeAsync(start);
        using (
            HttpResponseMessage first = await h.Runtime.CallbackAsync(
                callback,
                start.Cookies
            )
        )
        {
            Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        }
        // The same state, code and browser cookie again: the intent is spent.
        using (
            HttpResponseMessage replay = await h.Runtime.CallbackAsync(
                callback,
                start.Cookies
            )
        )
        {
            await RejectedAsync(replay);
        }

        // A second login whose callback arrives after the five-minute lifetime.
        ExternalStart late = await h.BeginAsync(browser, "tenant-a", "same");
        ExternalCallback lateCallback = await h.Runtime.AuthorizeAsync(late);
        h.Runtime.Clock.Now += TimeSpan.FromMinutes(6);
        using (
            HttpResponseMessage expired = await h.Runtime.CallbackAsync(
                lateCallback,
                late.Cookies
            )
        )
        {
            await RejectedAsync(expired);
        }
        Assert.Equal(1, await h.PendingIntentsAsync());
    }

    [Fact]
    public async Task AnotherIssuerTenantOrSubjectIsNotTheLinkedAccount()
    {
        await using Harness h = await Harness.StartAsync();
        h.Link("tenant-a", "same", "oidc-subject", h.Host.F.Subject);
        RuntimeBrowser browser = await h.BrowserAsync();

        // Same issuer and subject under another tenant's client namespace.
        (await h.SignInAsync(browser, "tenant-b", "same")).Dispose();
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );

        // Same namespace and issuer, another subject.
        h.Runtime.OidcSubject = "other-subject";
        (await h.SignInAsync(browser, "tenant-a", "same")).Dispose();
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );

        // The linked subject in a token signed by the provider's key but
        // issued under another issuer never reaches the links.
        h.Runtime.OidcSubject = "oidc-subject";
        h.Runtime.RawIdToken = (nonce, client) =>
        {
            Dictionary<string, object?> claims = h.Runtime.Claims(
                nonce,
                client
            );
            claims["iss"] = "https://other-issuer.example.test";
            return h.Runtime.Sign(claims);
        };
        int resolved = h.Links.Resolved.Count;
        using (
            HttpResponseMessage mismatch = await h.SignInAsync(
                browser,
                "tenant-a",
                "same"
            )
        )
        {
            await RejectedAsync(mismatch);
        }
        Assert.Equal(resolved, h.Links.Resolved.Count);
        Assert.All(h.Links.Resolved, identity =>
            Assert.NotEqual(
                ("tenant-a", "oidc-subject"),
                (identity.ExternalAccount!.TenantId, identity.Subject)
            )
        );
    }

    [Fact]
    public async Task AMatchingVerifiedEmailNeverLinks()
    {
        await using Harness h = await Harness.StartAsync();
        // The existing account owns the provider's verified email as its
        // login name, and is linked to another subject of the same provider.
        h.Host.Resolver.Add("oidc@example.test", h.Host.F.Subject);
        h.Link("tenant-a", "same", "someone-else", h.Host.F.Subject);
        RuntimeBrowser browser = await h.BrowserAsync();

        (await h.SignInAsync(browser, "tenant-a", "same")).Dispose();
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );
        OidcExternalIdentity resolved = Assert.Single(h.Links.Resolved);
        Assert.True(resolved.EmailVerified);
        Assert.Equal("oidc@example.test", resolved.Email);
    }

    [Fact]
    public async Task LinkReauthenticationAndProductContextsStayProductOwned()
    {
        await using Harness h = await Harness.StartAsync();
        RuntimeBrowser browser = await h.BrowserAsync();
        // The fixture's provider does not allow reauthentication, so the
        // bridge refuses that one before the completion sees it.
        foreach (
            (string purpose, string code) in new[]
            {
                ("link", "Authentication.ExternalRejected"),
                ("product", "Authentication.ExternalRejected"),
                (
                    "reauthenticate",
                    "Authentication.ReauthenticationUnavailable"
                ),
            }
        )
        {
            using HttpResponseMessage begin = await browser.PostAsync(
                "/tasselli/other/" + purpose + "/tenant-a/same",
                new { },
                record: false
            );
            Assert.Equal(HttpStatusCode.Forbidden, begin.StatusCode);
            Assert.Equal(code, await begin.Content.ReadAsStringAsync());
        }
        Assert.Equal(0, await h.PendingIntentsAsync(all: true));
        // Refused before any provider identity exists: nothing is audited.
        Assert.Equal(
            0,
            await h.Host.F.AuditCountAsync(
                "Authentication.ExternalLoginRejected"
            )
        );
    }

    [Fact]
    public async Task AReauthenticationContextIsRefusedByTheTasselliCompletion()
    {
        // The provider allows reauthentication, so the bridge passes the
        // context on and the Tasselli completion refuses it.
        await using Harness h = await Harness.StartAsync(
            oidcReauthentication: true
        );
        RuntimeBrowser browser = await h.BrowserAsync();
        using HttpResponseMessage begin = await browser.PostAsync(
            "/tasselli/other/reauthenticate/tenant-a/same",
            new { },
            record: false
        );
        Assert.Equal(HttpStatusCode.Forbidden, begin.StatusCode);
        Assert.Equal(
            "Authentication.ExternalRejected",
            await begin.Content.ReadAsStringAsync()
        );
        Assert.Equal(0, await h.PendingIntentsAsync(all: true));
    }

    [Fact]
    public async Task AProviderDisabledAfterTheCallbackCannotFinish()
    {
        await using Harness h = await Harness.StartAsync();
        h.Link("tenant-a", "same", "oidc-subject", h.Host.F.Subject);
        RuntimeBrowser browser = await h.BrowserAsync();
        (await h.SignInAsync(browser, "tenant-a", "same")).Dispose();

        h.Runtime.Source.Set(
            h.Runtime.Oidc("tenant-a", "same") with
            {
                Enabled = false,
            }
        );
        await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.MethodUnavailable"
        );

        // Enabled again, but under another client namespace: a new one.
        h.Runtime.Source.Set(
            h.Runtime.Oidc("tenant-a", "same") with
            {
                ClientNamespace = "recreated-client",
            }
        );
        Assert.False(
            await h.AdmitAsync(
                new(
                    ExternalLoginProtocol.OpenIdConnect,
                    "oidc",
                    "tenant-a",
                    "same",
                    "client-tenant-a"
                )
            )
        );
    }

    [Fact]
    public async Task AProviderDisabledBeforeTheSecondFactorCannotFinish()
    {
        await using Harness h = await Harness.StartAsync();
        string secret = await h.Host.SeedFactorsAsync();
        h.Link("tenant-a", "oauth", "oauth-subject", h.Host.F.Subject);
        RuntimeBrowser browser = await h.BrowserAsync();
        (await h.SignInAsync(browser, "tenant-a", "oauth")).Dispose();
        JsonElement prompt = await LoginHost.ValueAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId())
        );
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );

        h.Runtime.Source.Remove(new("tenant-a", "oauth"));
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
                        h.Runtime.Clock.GetUtcNow().ToUnixTimeSeconds() / 30
                    ),
                    requestId = InteractiveSessionService.NewRequestId(),
                }
            ),
            HttpStatusCode.Forbidden,
            "Authentication.MethodUnavailable"
        );
    }

    [Fact]
    public async Task AProviderDisabledBeforeRegistrationRegistersNothing()
    {
        await using Harness h = await Harness.StartAsync();
        RuntimeBrowser browser = await h.BrowserAsync();
        (await h.SignInAsync(browser, "tenant-a", "same")).Dispose();
        JsonElement notLinked = await ErrorAsync(
            await browser.FinishAsync(InteractiveSessionService.NewRequestId()),
            HttpStatusCode.Forbidden,
            "Authentication.AccountNotLinked"
        );

        h.Runtime.Source.Remove(new("tenant-a", "same"));
        await ErrorAsync(
            await browser.PostAsync(
                "/tasselli/register",
                new
                {
                    handle = notLinked.GetProperty("registration").GetString(),
                }
            ),
            HttpStatusCode.BadRequest,
            "Authentication.MethodUnavailable"
        );
        Assert.Empty(h.Links.Created);
    }

    // RFC 0027: the look before the sign-up.
    [Theory]
    [MemberData(nameof(Providers))]
    public async Task ALookReturnsTheRuntimeIdentityAndLeavesTheHandle(
        string provider
    )
    {
        await using Harness h = await Harness.StartAsync();
        RuntimeBrowser browser = await h.BrowserAsync();
        string handle = await h.NotLinkedHandleAsync(browser, provider);
        int resolved = h.Links.Resolved.Count;
        int audited = await h.AuditCountAsync();

        JsonElement seen = await LoginHost.ValueAsync(
            await browser.LookAsync(handle)
        );
        JsonElement again = await LoginHost.ValueAsync(
            await browser.LookAsync(handle)
        );

        Assert.Equal(seen.GetRawText(), again.GetRawText());
        Assert.Equal(resolved, h.Links.Resolved.Count);
        Assert.Equal(audited, await h.AuditCountAsync());
        using HttpResponseMessage registered = await browser.PostAsync(
            "/tasselli/register",
            new { handle }
        );
        registered.EnsureSuccessStatusCode();
        JsonElement created = JsonSerializer.SerializeToElement(
            Assert.Single(h.Links.Created),
            RegisterJson
        );
        Assert.Equal(
            provider,
            seen.GetProperty("externalAccount")
                .GetProperty("providerId")
                .GetString()
        );
        foreach (JsonProperty value in seen.EnumerateObject())
        {
            if (value.Name != "expiresAt")
            {
                Assert.Equal(
                    created.GetProperty(value.Name).GetRawText(),
                    value.Value.GetRawText()
                );
            }
        }
    }

    [Fact]
    public async Task ALookAtADisabledProviderIsRefusedAndLeavesTheHandle()
    {
        await using Harness h = await Harness.StartAsync();
        RuntimeBrowser browser = await h.BrowserAsync();
        string handle = await h.NotLinkedHandleAsync(browser, "same");
        ExternalProviderDefinition enabled = h.Runtime.Oidc("tenant-a", "same");

        h.Runtime.Source.Set(enabled with { Enabled = false });
        await ErrorAsync(
            await browser.LookAsync(handle),
            HttpStatusCode.BadRequest,
            "Authentication.MethodUnavailable"
        );

        h.Runtime.Source.Set(enabled);
        await LoginHost.ValueAsync(await browser.LookAsync(handle));
        using HttpResponseMessage registered = await browser.PostAsync(
            "/tasselli/register",
            new { handle }
        );
        registered.EnsureSuccessStatusCode();
        Assert.Single(h.Links.Created);
    }

    [Fact]
    public async Task ALookWhoseAdmissionThrowsFailsAndLeavesTheHandle()
    {
        var admission = new FailingAdmission();
        await using Harness h = await Harness.StartAsync(admission: admission);
        RuntimeBrowser browser = await h.BrowserAsync();
        string handle = await h.NotLinkedHandleAsync(browser, "same");

        // The provider is checked only after the client matched.
        RuntimeBrowser other = await h.BrowserAsync();
        await ErrorAsync(
            await other.LookAsync(handle),
            HttpStatusCode.BadRequest,
            "Authentication.InvalidProof"
        );
        Assert.Equal(0, admission.Calls);

        admission.Failing = true;
        await ErrorAsync(
            await browser.LookAsync(handle),
            HttpStatusCode.InternalServerError,
            "Test.ProviderSourceDown"
        );
        Assert.Equal(1, admission.Calls);

        admission.Failing = false;
        await LoginHost.ValueAsync(await browser.LookAsync(handle));
        using HttpResponseMessage registered = await browser.PostAsync(
            "/tasselli/register",
            new { handle }
        );
        registered.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task TheCallbackWorksThroughTheTrustedBffAndRefusesAnUnadmittedProxy()
    {
        var options = new OidcBffOptions(new Uri(PublicOrigin));
        await using ExternalRuntimeFixture f =
            await ExternalRuntimeFixture.StartAsync(pipeline: app =>
                app.UseTasselliOidcBff(options, (http, _) =>
                    ValueTask.FromResult(
                        http.Request.Headers["X-Bff-Proof"] == "bff-proof"
                    )
                )
            );
        f.ProxyHeaders["X-Bff-Proof"] = "bff-proof";
        ExternalStart start = await f.BeginAsync("tenant-a", "same");
        ExternalCallback callback = await f.AuthorizeAsync(start);

        // Without the proxy credential: 403 before the bridge runs.
        f.ProxyHeaders.Clear();
        using (
            HttpResponseMessage refused = await f.CallbackAsync(
                callback,
                start.Cookies
            )
        )
        {
            Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
            using var json = JsonDocument.Parse(
                await refused.Content.ReadAsStringAsync()
            );
            Assert.Equal(
                "Authentication.BffRejected",
                json.RootElement.GetProperty("code").GetString()
            );
        }
        Assert.Empty(f.Completion.Logins);

        // The admitted BFF reaches the API on its private host; the public
        // origin comes from the admission, not from the request.
        f.ProxyHeaders["X-Bff-Proof"] = "bff-proof";
        f.PublicOrigin = new Uri("https://api.internal.test");
        using HttpResponseMessage admitted = await f.CallbackAsync(
            callback,
            start.Cookies
        );
        Assert.Equal(HttpStatusCode.Redirect, admitted.StatusCode);
        Assert.Equal("/done", admitted.Headers.Location!.OriginalString);
        Assert.Single(f.Completion.Logins);
    }

    [Fact]
    public async Task TheDefaultAdmissionRequiresTheSameDriverAndProtocol()
    {
        await using Harness h = await Harness.StartAsync();
        var account = new ExternalAccountNamespace(
            ExternalLoginProtocol.OpenIdConnect,
            "oidc",
            "tenant-a",
            "same",
            "client-tenant-a"
        );
        Assert.True(await h.AdmitAsync(account));
        // The namespace names another protocol than its driver's.
        Assert.False(
            await h.AdmitAsync(
                account with
                {
                    Protocol = ExternalLoginProtocol.OAuth2,
                }
            )
        );
        // The provider moved to another registered driver.
        h.Runtime.Source.Set(
            h.Runtime.Oidc("tenant-a", "same") with
            {
                DriverId = "oauth",
            }
        );
        Assert.False(await h.AdmitAsync(account));
    }

    [Fact]
    public async Task ARuntimeIdentityWithoutAnAdmissionIsRefused()
    {
        var account = new ExternalAccountNamespace(
            ExternalLoginProtocol.OAuth2,
            "oauth",
            "tenant-a",
            "oauth",
            "client-tenant-a"
        );
        Assert.False(
            await LoginFlowService.IsActiveAsync(
                null,
                account,
                CancellationToken.None
            )
        );
    }

    // The link key is stored by products: these values never change.
    [Theory]
    [InlineData(
        ExternalLoginProtocol.OAuth2,
        "oauth",
        "tenant-\u00e4+<1>",
        "discord",
        "app-1",
        "external.UBlJtWDJlyeu4TowuAb3UlfFUadHWZIJaGoJGO_O1A4"
    )]
    [InlineData(
        ExternalLoginProtocol.OpenIdConnect,
        "oidc",
        "",
        "same",
        "client",
        "external.9aSJt1ZnlbAz9jQht-WAMrW_MxjtqIg8VRCBlPeEfGg"
    )]
    public void TheLinkProviderIdIsFrozen(
        ExternalLoginProtocol protocol,
        string driver,
        string tenant,
        string provider,
        string clientNamespace,
        string expected
    )
    {
        Assert.Equal(
            expected,
            new ExternalAccountNamespace(
                protocol,
                driver,
                tenant,
                provider,
                clientNamespace
            ).LinkProviderId
        );
    }

    private static async Task RejectedAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            "Authentication.ExternalRejected",
            json.RootElement.GetProperty("code").GetString()
        );
        Assert.False(
            response.Headers.TryGetValues(
                "Set-Cookie",
                out IEnumerable<string>? cookies
            )
                && cookies.Any(value =>
                    value.StartsWith(
                        ContinuationCookie + "=",
                        StringComparison.Ordinal
                    )
                )
        );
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
        public ExternalRuntimeFixture Runtime { get; private set; } = null!;
        public KeyedLinks Links { get; } = new();
        public ConnectionTestBrowser ConnectionTest { get; } = new();

        // The runtime intents in their own database, as a product context
        // that maps ExternalLoginIntentConfiguration.
        public SqliteConnection Intents { get; } = new("Data Source=:memory:");

        public LoginIntentStoreTests.IntentFactory IntentFactory
        {
            get;
            private set;
        } = null!;

        public static async Task<Harness> StartAsync(
            IPostLoginHook? hook = null,
            bool oidcReauthentication = false,
            IExternalAccountAdmission? admission = null
        )
        {
            Harness harness = new();
            try
            {
                harness.Host = await LoginHost.PrepareAsync(
                    identity: options =>
                        options.LoginMethods |= LoginMethods.ExternalProvider,
                    services: services =>
                    {
                        if (hook is not null)
                        {
                            services.AddSingleton(hook);
                        }
                        if (admission is not null)
                        {
                            services.AddSingleton(admission);
                        }
                    }
                );
                await harness.StartRuntimeAsync(oidcReauthentication);
                return harness;
            }
            catch
            {
                await harness.DisposeAsync();
                throw;
            }
        }

        public string Subject(string provider) =>
            provider == "oauth" ? Runtime.OAuthSubject : Runtime.OidcSubject;

        public void Link(
            string tenant,
            string provider,
            string subject,
            AuthenticationSubject account,
            AccountResolutionStatus status = AccountResolutionStatus.Active
        )
        {
            var key = new ExternalAccountNamespace(
                provider == "oauth"
                    ? ExternalLoginProtocol.OAuth2
                    : ExternalLoginProtocol.OpenIdConnect,
                provider == "oauth" ? "oauth" : "oidc",
                tenant,
                provider,
                "client-" + tenant
            );
            Links.Accounts[
                (
                    key.LinkProviderId,
                    Runtime.Origin.AbsoluteUri.TrimEnd('/'),
                    subject
                )
            ] = new(account, status)
            {
                Reason =
                    status == AccountResolutionStatus.Blocked
                        ? "suspended"
                        : null,
            };
        }

        public async Task<RuntimeBrowser> BrowserAsync()
        {
            var browser = new RuntimeBrowser(Runtime.Browser, PublicOrigin);
            await browser.BeginAsync();
            return browser;
        }

        public async Task<ExternalStart> BeginAsync(
            RuntimeBrowser browser,
            string tenant,
            string provider
        )
        {
            using HttpResponseMessage begin = await browser.PostAsync(
                "/tasselli/external/" + tenant + "/" + provider,
                new { },
                record: false
            );
            Assert.True(
                begin.StatusCode == HttpStatusCode.Redirect,
                await begin.Content.ReadAsStringAsync()
            );
            return new(
                begin.Headers.Location!,
                string.Join(
                    "; ",
                    begin
                        .Headers.GetValues("Set-Cookie")
                        .Select(value => value.Split(';')[0])
                        .Where(value =>
                            value.StartsWith(
                                "__Host-tasselli.external.",
                                StringComparison.Ordinal
                            )
                        )
                )
            );
        }

        // Begin (an XHR with the CSRF token), the provider, and the callback
        // with only the provider flow's cookie.
        public async Task<HttpResponseMessage> SignInAsync(
            RuntimeBrowser browser,
            string tenant,
            string provider
        )
        {
            ExternalStart start = await BeginAsync(browser, tenant, provider);
            HttpResponseMessage callback = await Runtime.CompleteAsync(start);
            browser.Record(callback);
            return callback;
        }

        public async Task<string> NotLinkedHandleAsync(
            RuntimeBrowser browser,
            string provider
        )
        {
            (await SignInAsync(browser, "tenant-a", provider)).Dispose();
            JsonElement error = await ErrorAsync(
                await browser.FinishAsync(
                    InteractiveSessionService.NewRequestId()
                ),
                HttpStatusCode.Forbidden,
                "Authentication.AccountNotLinked"
            );
            return error.GetProperty("registration").GetString()!;
        }

        public async Task<bool> AdmitAsync(ExternalAccountNamespace account)
        {
            await using AsyncServiceScope scope =
                Runtime.Services.CreateAsyncScope();
            return await scope
                .ServiceProvider.GetRequiredService<IExternalAccountAdmission>()
                .IsActiveAsync(account, CancellationToken.None);
        }

        public async Task<int> AuditCountAsync()
        {
            await using PasswordContext context =
                Host.F.Factory.CreateDbContext();
            return await context.Set<AuthenticationAuditRecord>().CountAsync();
        }

        public async Task<int> PendingIntentsAsync(bool all = false)
        {
            await using LoginIntentStoreTests.IntentContext context =
                IntentFactory.CreateDbContext();
            return await context
                .Set<ExternalLoginIntentRecord>()
                .CountAsync(row => all || row.ConsumedUtcTicks == null);
        }

        public async ValueTask DisposeAsync()
        {
            if (Runtime is not null)
            {
                await Runtime.DisposeAsync();
            }
            if (Host is not null)
            {
                await Host.DisposeAsync();
            }
            await Intents.DisposeAsync();
        }

        private async Task StartRuntimeAsync(bool oidcReauthentication)
        {
            LoginHost host = Host;
            KeyedLinks links = Links;
            await Intents.OpenAsync();
            IntentFactory = new(
                new DbContextOptionsBuilder<LoginIntentStoreTests.IntentContext>()
                    .UseSqlite(Intents)
                    .Options
            );
            await using (
                LoginIntentStoreTests.IntentContext setup =
                    IntentFactory.CreateDbContext()
            )
            {
                await setup.Database.EnsureCreatedAsync();
            }
            LoginIntentStoreTests.IntentFactory intents = IntentFactory;
            IConfiguration secrets = new ConfigurationBuilder()
                .AddInMemoryCollection(
                    new Dictionary<string, string?>
                    {
                        ["ClientSecrets:0:TenantId"] = "tenant-a",
                        ["ClientSecrets:0:ProviderId"] = "same",
                        ["ClientSecrets:0:ClientNamespace"] = "client-tenant-a",
                        ["ClientSecrets:0:Revision"] = "1",
                        ["ClientSecrets:0:Secret"] = "runtime-secret-canary",
                        ["ClientSecrets:1:TenantId"] = "tenant-b",
                        ["ClientSecrets:1:ProviderId"] = "same",
                        ["ClientSecrets:1:ClientNamespace"] = "client-tenant-b",
                        ["ClientSecrets:1:Revision"] = "1",
                        ["ClientSecrets:1:Secret"] = "runtime-secret-canary",
                        ["ClientSecrets:2:TenantId"] = "tenant-a",
                        ["ClientSecrets:2:ProviderId"] = "oauth",
                        ["ClientSecrets:2:ClientNamespace"] = "client-tenant-a",
                        ["ClientSecrets:2:Revision"] = "1",
                        ["ClientSecrets:2:Secret"] = "runtime-secret-canary",
                    }
                )
                .Build();
            Runtime = await ExternalRuntimeFixture.StartAsync(
                oidcReauthentication: oidcReauthentication,
                services: (fixture, services) =>
                {
                    host.AddServices(services);
                    // One clock for the provider handlers and Tasselli.
                    services.AddSingleton<TimeProvider>(fixture.Clock);
                    services.Configure<SessionHttpOptions>(options =>
                        options.BrowserOrigins = [
                            LoginHost.Origin,
                            PublicOrigin,
                        ]
                    );
                    services.AddSingleton<ILoginProviderLinks>(links);
                    services.AddSingleton<
                        IDbContextFactory<LoginIntentStoreTests.IntentContext>
                    >(intents);
                    services.AddTasselliExternalLoginIntentStore<LoginIntentStoreTests.IntentContext>();
                    services.AddTasselliExternalProviderSecrets(secrets);
                    services.AddTasselliIdentityExternalLogin();
                },
                map: (fixture, app) =>
                {
                    app.UseCors();
                    app.UseAuthorization();
                    app.MapTasselliSessions();
                    app.MapTasselliIdentity();
                    app.MapTasselliLogin();
                    ConnectionTest.Map(fixture, app);
                    // The product's begin route.
                    app.MapPost(
                        "/tasselli/external/{tenant}/{provider}",
                        async (
                            HttpContext http,
                            string tenant,
                            string provider,
                            ExternalLoginBridge bridge
                        ) =>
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
                                new(tenant, provider),
                                context
                            );
                        }
                    );
                    // Contexts the Tasselli completion does not handle.
                    app.MapPost(
                        "/tasselli/other/{purpose}/{tenant}/{provider}",
                        async (
                            HttpContext http,
                            string purpose,
                            string tenant,
                            string provider,
                            ExternalLoginBridge bridge
                        ) =>
                        {
                            OidcLoginContext tasselli =
                                TasselliOidcLogin.CreateContext(http, "/done");
                            OidcLoginContext context = purpose switch
                            {
                                "link" => tasselli with
                                {
                                    Purpose = OidcLoginPurpose.Link,
                                },
                                "reauthenticate" => tasselli with
                                {
                                    Purpose = OidcLoginPurpose.Reauthenticate,
                                    Reauthentication = new(
                                        host.F.Subject,
                                        Guid.NewGuid(),
                                        new string('a', 64),
                                        fixture.Origin.AbsoluteUri.TrimEnd('/'),
                                        "oidc-subject",
                                        new string('b', 64),
                                        TimeSpan.FromMinutes(5)
                                    ),
                                },
                                _ => new(
                                    "product-intent",
                                    OidcLoginPurpose.Login,
                                    "/done"
                                ),
                            };
                            try
                            {
                                await bridge.BeginAsync(
                                    http,
                                    new(tenant, provider),
                                    context
                                );
                            }
                            catch (InvalidOperationException error)
                            {
                                http.Response.StatusCode =
                                    StatusCodes.Status403Forbidden;
                                await http.Response.WriteAsync(error.Message);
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
                            catch (InvalidOperationException error)
                            {
                                return Results.Json(
                                    new ResultEnvelope<object>(
                                        false,
                                        null,
                                        Error.Failure(
                                            error.Message,
                                            error.Message
                                        )
                                    ),
                                    RegisterJson,
                                    statusCode: StatusCodes.Status500InternalServerError
                                );
                            }
                        }
                    );
                    // The product's registration route: redeem, create and
                    // link the account by namespace, issuer and subject, then
                    // let Tasselli continue the login.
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
                                OidcExternalIdentity identity =
                                    registration.Identity;
                                links.Created.Add(identity);
                                links.Accounts[
                                    (
                                        identity.ProviderId,
                                        identity.Issuer,
                                        identity.Subject
                                    )
                                ] = new(
                                    host.F.Subject,
                                    AccountResolutionStatus.Active
                                );
                                await TasselliOidcRegistration.ContinueLoginAsync(
                                    http,
                                    registration
                                );
                                return Results.Json(
                                    new ResultEnvelope<string>(
                                        true,
                                        "registered",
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
                }
            );
        }
    }

    // A browser on the public origin: the session context, its cookies and
    // the CSRF token.
    private sealed class RuntimeBrowser(HttpClient http, string origin)
    {
        private readonly Dictionary<string, string> _cookies = new(
            StringComparer.Ordinal
        );
        private string _csrf = "";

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
            _csrf = json.RootElement.GetProperty("csrfToken").GetString()!;
        }

        public Task<HttpResponseMessage> FinishAsync(string requestId) =>
            PostAsync(
                "/auth/identity/login/browser/oidc/complete",
                new { requestId }
            );

        public Task<HttpResponseMessage> LookAsync(string handle) =>
            PostAsync("/tasselli/look", new { handle });

        public async Task<HttpResponseMessage> PostAsync(
            string path,
            object body,
            bool record = true
        )
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path)
            {
                Content = JsonContent.Create(body),
            };
            request.Headers.Add("Origin", origin);
            request.Headers.Add(SessionHttpTransport.CsrfHeader, _csrf);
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
                // Only the session cookies; the provider flow's stay with the
                // callback.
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

    // A product link table keyed by provider id (the runtime namespace),
    // issuer and subject.
    private sealed class KeyedLinks : ILoginProviderLinks
    {
        public Dictionary<
            (string, string, string),
            AccountResolution
        > Accounts { get; } = [];

        public List<OidcExternalIdentity> Resolved { get; } = [];

        public List<OidcExternalIdentity> Created { get; } = [];

        public Task<ImmutableArray<string>> ListLinkedProvidersAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<ImmutableArray<string>>([
                .. Accounts
                    .Where(value => value.Value.Subject == subject)
                    .Select(value => value.Key.Item1)
                    .Distinct(),
            ]);

        public Task<AccountResolution?> ResolveAsync(
            OidcExternalIdentity identity,
            CancellationToken cancellationToken
        )
        {
            Resolved.Add(identity);
            return Task.FromResult(
                Accounts.GetValueOrDefault(
                    (identity.ProviderId, identity.Issuer, identity.Subject)
                )
            );
        }
    }

    private sealed class FailingAdmission : IExternalAccountAdmission
    {
        public bool Failing { get; set; }

        public int Calls { get; private set; }

        public Task<bool> IsActiveAsync(
            ExternalAccountNamespace account,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            return Failing
                ? throw new InvalidOperationException("Test.ProviderSourceDown")
                : Task.FromResult(true);
        }
    }

    private sealed record RegisterInput(string Handle);

    private sealed record LookInput(string Handle);
}
