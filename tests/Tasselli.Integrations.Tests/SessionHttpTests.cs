using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task RevokeOthersUsesTheAuthenticatedCallerAndRetainsItsCredentials(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        var other = new Browser(host);
        await other.BeginAsync();
        JsonElement otherGrant = await other.JsonAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = await other.PrimaryProofAsync(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        var caller = new Browser(host);
        string? binding = null,
            access = null;
        if (profile == SessionProfile.Browser)
        {
            await caller.BeginAsync();
            await caller.JsonAsync(
                "/auth/session/browser/login",
                new
                {
                    userId = TestUserIds.Text("user-1"),
                    proof = await caller.PrimaryProofAsync(),
                    requestId = InteractiveSessionService.NewRequestId(),
                }
            );
            using HttpResponseMessage csrfDenied = await caller.SendAsync(
                "/auth/session/browser/revoke-others",
                new { },
                csrf: false
            );
            Assert.False(csrfDenied.IsSuccessStatusCode);
        }
        else
        {
            binding = await host.NativeContextAsync("ios");
            JsonElement proof = await host.JsonAsync(
                "/fixture/native/primary",
                new { },
                binding
            );
            JsonElement grant = await host.JsonAsync(
                "/auth/session/native/login",
                new
                {
                    userId = TestUserIds.Text("user-1"),
                    proof = proof.GetProperty("token").GetString(),
                    requestId = InteractiveSessionService.NewRequestId(),
                },
                binding
            );
            binding = grant.GetProperty("binding").GetString();
            access = grant.GetProperty("accessToken").GetString();
        }
        object misleadingInput = new
        {
            sessionId = otherGrant
                .GetProperty("session")
                .GetProperty("id")
                .GetGuid(),
        };
        using HttpResponseMessage revoke =
            profile == SessionProfile.Browser
                ? await caller.SendAsync(
                    "/auth/session/browser/revoke-others",
                    misleadingInput
                )
                : await host.SendAsync(
                    "/auth/session/native/revoke-others",
                    misleadingInput,
                    binding,
                    access
                );
        Assert.Equal(HttpStatusCode.NoContent, revoke.StatusCode);
        using HttpResponseMessage kept =
            profile == SessionProfile.Browser
                ? await caller.SendAsync("/auth/session/me")
                : await host.SendAsync(
                    "/auth/session/me",
                    binding: binding,
                    access: access
                );
        kept.EnsureSuccessStatusCode();
        using HttpResponseMessage rejected = await other.SendAsync(
            "/auth/session/me"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, rejected.StatusCode);
    }

    [Fact]
    public async Task PasskeyEnrollmentPreservesAnExistingCookieSession()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        var browser = new Browser(host);
        await browser.BeginAsync();
        await browser.JsonAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = await browser.PrimaryProofAsync(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        JsonElement registration = await browser.JsonAsync(
            "/fixture/browser/enroll/options",
            new { }
        );
        await browser.JsonAsync(
            "/fixture/browser/enroll/complete",
            new
            {
                challengeId = registration
                    .GetProperty("challengeId")
                    .GetString(),
                credential = device.Register(
                    registration.GetProperty("publicKeyJson").GetString()!
                ),
            }
        );
        using HttpResponseMessage stillAuthenticated = await browser.SendAsync(
            "/auth/session/me"
        );
        stillAuthenticated.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task OptionalLoginInformationUsesServerIpAndRejectsGpsWithoutDeclaredConsent()
    {
        await using var host = new HttpFixture();
        await host.StartAsync(options =>
        {
            options.CaptureUserAgent = true;
            options.CaptureIpAddress = true;
            options.CaptureDeviceInformation = true;
            options.CaptureClientLocation = true;
        });
        host.Client.DefaultRequestHeaders.UserAgent.ParseAdd(
            "fixture-agent/1.0"
        );
        host.Client.DefaultRequestHeaders.Add(
            "X-Forwarded-For",
            "203.0.113.99"
        );
        var browser = new Browser(host);
        await browser.BeginAsync();
        string proof = await browser.PrimaryProofAsync();
        var location = new ClientReportedLocation(
            45,
            9,
            20,
            host.State.Base.Clock.GetUtcNow(),
            false
        );
        using HttpResponseMessage denied = await browser.SendAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof,
                requestId = InteractiveSessionService.NewRequestId(),
                loginInformation = new SessionClientInformation(
                    "test phone",
                    "1.2.3",
                    location
                ),
            }
        );
        Assert.Equal(HttpStatusCode.BadRequest, denied.StatusCode);
        using HttpResponseMessage forgedIp = await browser.SendAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof,
                requestId = InteractiveSessionService.NewRequestId(),
                loginInformation = new { ipAddress = "203.0.113.99" },
            }
        );
        Assert.Equal(HttpStatusCode.BadRequest, forgedIp.StatusCode);
        JsonElement login = await browser.JsonAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof,
                requestId = InteractiveSessionService.NewRequestId(),
                loginInformation = new SessionClientInformation(
                    "test phone",
                    "1.2.3",
                    location with
                    {
                        ConsentReported = true,
                    }
                ),
            }
        );
        JsonElement information = login
            .GetProperty("session")
            .GetProperty("loginInformation");
        Assert.Equal(
            "192.0.2.45",
            information.GetProperty("ipAddress").GetString()
        );
        Assert.Equal(
            "fixture-agent/1.0",
            information.GetProperty("userAgent").GetString()
        );
        Assert.Equal(
            "test phone",
            information.GetProperty("deviceName").GetString()
        );
        using HttpResponseMessage me = await browser.SendAsync(
            "/auth/session/me"
        );
        me.EnsureSuccessStatusCode();
        Assert.Contains("test phone", await me.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task LoginInformationCaptureIsDisabledByDefault()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        host.Client.DefaultRequestHeaders.UserAgent.ParseAdd(
            "fixture-agent/1.0"
        );
        var browser = new Browser(host);
        await browser.BeginAsync();
        string proof = await browser.PrimaryProofAsync();
        using HttpResponseMessage denied = await browser.SendAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof,
                requestId = InteractiveSessionService.NewRequestId(),
                loginInformation = new SessionClientInformation("test phone"),
            }
        );
        Assert.Equal(HttpStatusCode.BadRequest, denied.StatusCode);
        JsonElement login = await browser.JsonAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof,
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        Assert.Equal(
            JsonValueKind.Null,
            login
                .GetProperty("session")
                .GetProperty("loginInformation")
                .ValueKind
        );
    }

    [Fact]
    public async Task BrowserPasskeyProofBecomesAnAuthenticatedCookieSession()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        var browser = new Browser(host);
        await browser.BeginAsync();
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        JsonElement registration = await browser.JsonAsync(
            "/fixture/browser/enroll/options",
            new { }
        );
        await browser.JsonAsync(
            "/fixture/browser/enroll/complete",
            new
            {
                challengeId = registration
                    .GetProperty("challengeId")
                    .GetString(),
                credential = device.Register(
                    registration.GetProperty("publicKeyJson").GetString()!
                ),
            }
        );
        JsonElement options = await browser.JsonAsync(
            "/fixture/browser/login/options",
            new { }
        );
        JsonElement proof = await browser.JsonAsync(
            "/fixture/browser/login/complete",
            new
            {
                challengeId = options.GetProperty("challengeId").GetString(),
                credential = device.Assert(
                    options.GetProperty("publicKeyJson").GetString()!
                ),
            }
        );
        JsonElement grant = await browser.JsonAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = proof.GetProperty("token").GetString(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        Assert.Equal(
            (int)AuthenticationAssurance.PhishingResistant,
            grant.GetProperty("session").GetProperty("assurance").GetInt32()
        );
        using HttpResponseMessage protectedWrite = await browser.SendAsync(
            "/protected-write",
            new { }
        );
        protectedWrite.EnsureSuccessStatusCode();
    }

    [Theory]
    [InlineData("https://example.test")]
    [InlineData(
        "android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    )]
    public async Task AndroidProfileRejectsUnpinnedCredentialOrigins(
        string origin
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        string binding = await host.NativeContextAsync("android");
        JsonElement registration = await host.JsonAsync(
            "/fixture/native/enroll/options",
            new { },
            binding
        );
        using var device = new PasskeyTests.SoftwareAuthenticator(origin);
        using HttpResponseMessage rejected = await host.SendAsync(
            "/fixture/native/enroll/complete",
            new
            {
                challengeId = registration
                    .GetProperty("challengeId")
                    .GetString(),
                credential = device.Register(
                    registration.GetProperty("publicKeyJson").GetString()!
                ),
            },
            binding
        );
        Assert.Equal(HttpStatusCode.Unauthorized, rejected.StatusCode);
    }

    [Fact]
    public async Task CorsPreflightUsesExplicitNativeOriginsWithoutCookieCredentials()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        foreach (
            string origin in new[]
            {
                "capacitor://localhost",
                "https://evil.test",
            }
        )
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Options,
                "/auth/session/native/login"
            );
            request.Headers.Add("Origin", origin);
            request.Headers.Add("Access-Control-Request-Method", "POST");
            request.Headers.Add(
                "Access-Control-Request-Headers",
                "content-type,x-session-binding"
            );
            using HttpResponseMessage response = await host.Client.SendAsync(
                request
            );
            if (origin == "capacitor://localhost")
            {
                Assert.Equal(
                    origin,
                    response
                        .Headers.GetValues("Access-Control-Allow-Origin")
                        .Single()
                );
            }
            else
            {
                Assert.False(
                    response.Headers.Contains("Access-Control-Allow-Origin")
                );
            }
            Assert.False(
                response.Headers.Contains("Access-Control-Allow-Credentials")
            );
        }
    }

    [Fact]
    public async Task BrowserCookiesProtectedWritesExpiredAccessRefreshAndLogoutWorkOverHttp()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        var browser = new Browser(host);
        await browser.BeginAsync();
        string proof = await browser.PrimaryProofAsync();
        using HttpResponseMessage login = await browser.SendAsync(
            "/auth/session/browser/login",
            new
            {
                userId = host.State.Base.Subject.UserId,
                proof,
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        login.EnsureSuccessStatusCode();
        string response = await login.Content.ReadAsStringAsync();
        Assert.DoesNotContain("accessToken", response);
        Assert.DoesNotContain("refreshToken", response);
        Assert.All(login.Headers.GetValues("Set-Cookie"), cookie =>
        {
            Assert.Contains(
                "secure",
                cookie,
                StringComparison.OrdinalIgnoreCase
            );
            Assert.Contains(
                "httponly",
                cookie,
                StringComparison.OrdinalIgnoreCase
            );
            Assert.DoesNotContain(
                "domain=",
                cookie,
                StringComparison.OrdinalIgnoreCase
            );
            Assert.Contains(
                "path=/",
                cookie,
                StringComparison.OrdinalIgnoreCase
            );
        });
        browser.Csrf = JsonDocument
            .Parse(response)
            .RootElement.GetProperty("csrfToken")
            .GetString()!;
        using HttpResponseMessage me = await browser.SendAsync(
            "/auth/session/me"
        );
        me.EnsureSuccessStatusCode();
        using HttpResponseMessage denied = await browser.SendAsync(
            "/protected-write",
            new { },
            csrf: false
        );
        Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
        Assert.Equal(0, host.Writes);
        using HttpResponseMessage allowed = await browser.SendAsync(
            "/protected-write",
            new { }
        );
        allowed.EnsureSuccessStatusCode();
        Assert.Equal(1, host.Writes);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        using HttpResponseMessage expired = await browser.SendAsync(
            "/auth/session/me"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
        using HttpResponseMessage refresh = await browser.SendAsync(
            "/auth/session/browser/refresh",
            new { requestId = InteractiveSessionService.NewRequestId() }
        );
        refresh.EnsureSuccessStatusCode();
        using HttpResponseMessage restored = await browser.SendAsync(
            "/auth/session/me"
        );
        restored.EnsureSuccessStatusCode();
        using HttpResponseMessage logout = await browser.SendAsync(
            "/auth/session/browser/logout",
            new { }
        );
        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        using HttpResponseMessage after = await browser.SendAsync(
            "/auth/session/me"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, after.StatusCode);
    }

    [Theory]
    [InlineData("ios", "https://example.test")]
    [InlineData(
        "android",
        "android:apk-key-hash:ERERERERERERERERERERERERERERERERERERERERERE"
    )]
    public async Task NativePasskeyToBearerRefreshAndRevocationIsComplete(
        string clientId,
        string credentialOrigin
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        string binding = await host.NativeContextAsync(clientId);
        using var device = new PasskeyTests.SoftwareAuthenticator(
            credentialOrigin
        );
        JsonElement registration = await host.JsonAsync(
            "/fixture/native/enroll/options",
            new { },
            binding
        );
        await host.JsonAsync(
            "/fixture/native/enroll/complete",
            new
            {
                challengeId = registration
                    .GetProperty("challengeId")
                    .GetString(),
                credential = device.Register(
                    registration.GetProperty("publicKeyJson").GetString()!
                ),
            },
            binding
        );
        JsonElement options = await host.JsonAsync(
            "/fixture/native/login/options",
            new { },
            binding
        );
        JsonElement proof = await host.JsonAsync(
            "/fixture/native/login/complete",
            new
            {
                challengeId = options.GetProperty("challengeId").GetString(),
                credential = device.Assert(
                    options.GetProperty("publicKeyJson").GetString()!
                ),
            },
            binding
        );
        JsonElement login = await host.JsonAsync(
            "/auth/session/native/login",
            new
            {
                userId = host.State.Base.Subject.UserId,
                proof = proof.GetProperty("token").GetString(),
                requestId = InteractiveSessionService.NewRequestId(),
            },
            binding
        );
        binding = login.GetProperty("binding").GetString()!;
        string access = login.GetProperty("accessToken").GetString()!;
        using HttpResponseMessage me = await host.SendAsync(
            "/auth/session/me",
            binding: binding,
            access: access
        );
        me.EnsureSuccessStatusCode();
        using var meJson = JsonDocument.Parse(
            await me.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            (int)AuthenticationAssurance.PhishingResistant,
            meJson.RootElement.GetProperty("assurance").GetInt32()
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        JsonElement refreshed = await host.JsonAsync(
            "/auth/session/native/refresh",
            new
            {
                refreshToken = login.GetProperty("refreshToken").GetString(),
                requestId = InteractiveSessionService.NewRequestId(),
            },
            binding
        );
        string next = refreshed.GetProperty("accessToken").GetString()!;
        using HttpResponseMessage revoke = await host.SendAsync(
            "/auth/session/native/revoke-all",
            new { },
            binding,
            next
        );
        Assert.Equal(HttpStatusCode.NoContent, revoke.StatusCode);
        using HttpResponseMessage denied = await host.SendAsync(
            "/auth/session/me",
            binding: binding,
            access: next
        );
        Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
    }

    [Fact]
    public async Task NativeCookieMixingWrongAppOriginsAndInsecureHttpFailClosed()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        string binding = await host.NativeContextAsync("ios");
        foreach (
            (string? cookie, string? origin, bool insecure) in new (
                string?,
                string?,
                bool
            )[]
            {
                ("anything=value", null, false),
                (null, "https://evil.test", false),
                (null, null, true),
            }
        )
        {
            using HttpResponseMessage denied = await host.SendAsync(
                "/auth/session/native/login",
                new
                {
                    userId = TestUserIds.Text("user-1"),
                    proof = AuthenticationRules.Token(),
                    requestId = AuthenticationRules.Token(),
                },
                binding,
                cookie: cookie,
                origin: origin,
                insecure: insecure
            );
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        }
        using HttpResponseMessage unknown = await host.SendAsync(
            "/auth/session/native/unapproved/context",
            new { }
        );
        Assert.Equal(HttpStatusCode.Forbidden, unknown.StatusCode);
    }

    [Fact]
    public async Task BrowserCsrfIsBoundToClientAndRotatedOnLogin()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        var first = new Browser(host);
        var second = new Browser(host);
        await first.BeginAsync();
        await second.BeginAsync();
        string good = first.Csrf;
        first.Csrf = second.Csrf;
        using HttpResponseMessage denied = await first.SendAsync(
            "/auth/session/browser/login",
            new { }
        );
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        first.Csrf = good;
        string proof = await first.PrimaryProofAsync();
        using HttpResponseMessage login = await first.SendAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof,
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        login.EnsureSuccessStatusCode();
        using HttpResponseMessage staleCsrf = await first.SendAsync(
            "/protected-write",
            new { }
        );
        Assert.Equal(HttpStatusCode.Unauthorized, staleCsrf.StatusCode);
        Assert.Equal(0, host.Writes);
    }

    [Fact]
    public async Task SessionTicketExpiresWithThePresentedAccessToken()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        string binding = await host.NativeContextAsync("ios");
        JsonElement proof = await host.JsonAsync(
            "/fixture/native/primary",
            new { },
            binding
        );
        JsonElement grant = await host.JsonAsync(
            "/auth/session/native/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = proof.GetProperty("token").GetString(),
                requestId = InteractiveSessionService.NewRequestId(),
            },
            binding
        );
        using HttpResponseMessage response = await host.SendAsync(
            "/fixture/ticket-expiry",
            binding: grant.GetProperty("binding").GetString(),
            access: grant.GetProperty("accessToken").GetString()
        );
        response.EnsureSuccessStatusCode();
        Assert.Equal(
            grant.GetProperty("accessExpiresAt").GetDateTimeOffset(),
            await response.Content.ReadFromJsonAsync<DateTimeOffset>()
        );
    }

    [Fact]
    public async Task AssociationDocumentsContainOnlyConfiguredAppsAndCertificatePins()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        using HttpResponseMessage apple = await host.SendAsync(
            "/.well-known/apple-app-site-association"
        );
        apple.EnsureSuccessStatusCode();
        Assert.Contains(
            "TEAM123456.com.example.ios",
            await apple.Content.ReadAsStringAsync()
        );
        using HttpResponseMessage android = await host.SendAsync(
            "/.well-known/assetlinks.json"
        );
        android.EnsureSuccessStatusCode();
        string json = await android.Content.ReadAsStringAsync();
        Assert.Contains("com.example.android", json);
        Assert.Contains("delegate_permission/common.get_login_creds", json);
        Assert.DoesNotContain("handle_all_urls", json);
    }

    // user-1 is c6c289e4-9e9c-45b2-9458-60387b73bcb1: every Guid form names
    // it, and the session answers the canonical text.
    [Theory]
    [InlineData("c6c289e4-9e9c-45b2-9458-60387b73bcb1", true)]
    [InlineData("C6C289E4-9E9C-45B2-9458-60387B73BCB1", true)]
    [InlineData("{c6c289e4-9e9c-45b2-9458-60387b73bcb1}", true)]
    [InlineData("c6c289e49e9c45b2945860387b73bcb1", true)]
    [InlineData("user-1", false)]
    [InlineData(" c6c289e4-9e9c-45b2-9458-60387b73bcb1", false)]
    [InlineData("00000000-0000-0000-0000-000000000000", false)]
    public async Task TheLoginUserIdIsAnyGuidFormAndTheSessionAnswersTheCanonicalOne(
        string userId,
        bool accepted
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        var browser = new Browser(host);
        await browser.BeginAsync();

        using HttpResponseMessage response = await browser.SendAsync(
            "/auth/session/browser/login",
            new
            {
                userId,
                proof = await browser.PrimaryProofAsync(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );

        string body = await response.Content.ReadAsStringAsync();
        if (!accepted)
        {
            // As any refused login input on this route: 401 with the code.
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Contains(
                "Authentication.InvalidInput",
                body,
                StringComparison.Ordinal
            );
            return;
        }
        response.EnsureSuccessStatusCode();
        using var grant = JsonDocument.Parse(body);
        Assert.Equal(
            TestUserIds.Text("user-1"),
            grant
                .RootElement.GetProperty("session")
                .GetProperty("userId")
                .GetString()
        );
    }

    // A 0.28 session sealed for a user id that is no Guid, or for another
    // spelling of one, is an invalid session: 401, never a server error.
    [Theory]
    [InlineData("user-1")]
    [InlineData("C6C289E4-9E9C-45B2-9458-60387B73BCB1")]
    public async Task ASessionSealedForALegacyUserIdAnswersInvalidSession(
        string legacyUserId
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        var browser = new Browser(host);
        await browser.BeginAsync();
        JsonElement grant = await browser.JsonAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = await browser.PrimaryProofAsync(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        var id = Guid.Parse(
            grant.GetProperty("session").GetProperty("id").GetString()!
        );
        string purpose = "session:" + id.ToString("N");
        IAuthenticationStateProtector protector = host.State
            .Base
            .StateProtector;
        await using (
            StrongAuthenticationTests.AuthenticationContext context =
                host.State.Base.Factory.CreateDbContext()
        )
        {
            InteractiveSessionRecord row = await context
                .Set<InteractiveSessionRecord>()
                .SingleAsync(value => value.Id == id);
            string json = protector.Unprotect(
                purpose,
                row.ProtectedAuthentication
            );
            Assert.Contains(
                TestUserIds.Text("user-1"),
                json,
                StringComparison.Ordinal
            );
            row.ProtectedAuthentication = protector.Protect(
                purpose,
                json.Replace(
                    TestUserIds.Text("user-1"),
                    legacyUserId,
                    StringComparison.Ordinal
                )
            );
            // As 0.28 keyed it: the account and the session under the hash
            // of the stored text.
            string legacyKey = AuthenticationRules.LegacySubjectKey(
                "cloud",
                legacyUserId
            );
            AuthenticationAccountRecord account = await context
                .Set<AuthenticationAccountRecord>()
                .AsNoTracking()
                .SingleAsync(value => value.Key == row.AccountKey);
            account.Key = legacyKey;
            context.Add(account);
            await context.SaveChangesAsync();
            row.AccountKey = legacyKey;
            await context.SaveChangesAsync();
        }

        using HttpResponseMessage response = await browser.SendAsync(
            "/protected-write",
            new { }
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // A host JSON option that writes Guids its own way does not change the
    // user id text of a session reply: it stays lowercase "D".
    [Fact]
    public async Task TheSessionReplyKeepsTheCanonicalUserIdWhateverTheHostJsonOptions()
    {
        await using var host = new HttpFixture();
        await host.StartAsync(services: services =>
            services.ConfigureHttpJsonOptions(options =>
                options.SerializerOptions.Converters.Add(
                    new UppercaseGuidConverter()
                )
            )
        );
        var browser = new Browser(host);
        await browser.BeginAsync();

        JsonElement grant = await browser.JsonAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = await browser.PrimaryProofAsync(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );

        Assert.Equal(
            TestUserIds.Text("user-1"),
            grant.GetProperty("session").GetProperty("userId").GetString()
        );
        // The converter is live: other Guids of the reply use it.
        string id = grant.GetProperty("session").GetProperty("id").GetString()!;
        Assert.Equal(id.ToUpperInvariant(), id);
    }

    private sealed class UppercaseGuidConverter
        : System.Text.Json.Serialization.JsonConverter<Guid>
    {
        public override Guid Read(
            ref Utf8JsonReader reader,
            Type typeToConvert,
            JsonSerializerOptions options
        ) => reader.GetGuid();

        public override void Write(
            Utf8JsonWriter writer,
            Guid value,
            JsonSerializerOptions options
        ) => writer.WriteStringValue(value.ToString("D").ToUpperInvariant());
    }

    private sealed class Browser(HttpFixture host)
    {
        private readonly Dictionary<string, string> _cookies = new(
            StringComparer.Ordinal
        );
        public string Csrf { get; set; } = "";

        public string? CookieValue(string name) =>
            _cookies.GetValueOrDefault(name);

        public async Task BeginAsync()
        {
            using HttpResponseMessage response = await SendAsync(
                "/auth/session/browser/context"
            );
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            Csrf = json.RootElement.GetProperty("csrfToken").GetString()!;
        }

        public async Task<string> PrimaryProofAsync()
        {
            using HttpResponseMessage response = await SendAsync(
                "/fixture/browser/primary",
                new { }
            );
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.GetProperty("token").GetString()!;
        }

        public async Task<JsonElement> JsonAsync(string path, object body)
        {
            using HttpResponseMessage response = await SendAsync(path, body);
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            if (
                json.RootElement.TryGetProperty(
                    "csrfToken",
                    out JsonElement csrf
                )
            )
            {
                Csrf = csrf.GetString()!;
            }
            return json.RootElement.Clone();
        }

        public async Task<HttpResponseMessage> SendAsync(
            string path,
            object? body = null,
            bool csrf = true,
            (string Name, string Value)[]? headers = null,
            HttpMethod? method = null
        )
        {
            HttpResponseMessage response = await host.SendAsync(
                path,
                body,
                cookie: _cookies.Count == 0
                    ? null
                    : string.Join(
                        "; ",
                        _cookies.Select(value => value.Key + "=" + value.Value)
                    ),
                origin: "https://example.test",
                csrf: csrf ? Csrf : null,
                headers: headers,
                method: method
            );
            if (
                response.Headers.TryGetValues(
                    "Set-Cookie",
                    out IEnumerable<string>? values
                )
            )
            {
                foreach (string value in values)
                {
                    string[] pair = value.Split(';')[0].Split('=', 2);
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
            return response;
        }
    }

    private sealed class HttpFixture : IAsyncDisposable
    {
        public SessionFixture State { get; } = new();
        public WebApplication App { get; private set; } = null!;
        public HttpClient Client { get; private set; } = null!;
        public int Writes { get; private set; }

        /// <summary>Runs the fixture primary login through AuthenticationActorScope.RunAsAsync.</summary>
        public bool PrimaryThroughSeam { get; set; }

        public async Task StartAsync(
            Action<SessionHttpOptions>? configure = null,
            Action<IServiceCollection>? services = null,
            Action<WebApplication>? map = null
        )
        {
            await State.InitializeAsync();
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            builder.Services.AddSingleton<TimeProvider>(State.Base.Clock);
            builder.Services.AddSingleton<IStrongAuthenticationStore>(
                State.Base.Store
            );
            builder.Services.AddSingleton<IInteractiveSessionStore>(
                State.Base.Store
            );
            builder.Services.AddSingleton<ISessionPrincipalSource>(
                State.Principals
            );
            builder.Services.AddSingleton<IStrongAuthenticationAuthority>(
                State.Base.Authority
            );
            builder.Services.AddStrongAuthentication(options =>
            {
                options.Authority = "cloud";
                options.Issuer = "Test";
                options.Methods =
                    StrongAuthenticationMethods.Passkey
                    | StrongAuthenticationMethods.Primary;
            });
            builder.Services.AddInteractiveSessions(options =>
            {
                options.Authority = "cloud";
                options.ApplicationId = "test-product";
            });
            builder.Services.AddNativePasskeys(options =>
            {
                options.RelyingPartyId = "example.test";
                options.Origins =
                [
                    "https://example.test",
                    "https://login.example.test",
                ];
            });
            builder.Services.AddAuthentication(
                InteractiveSessionDefaults.Scheme
            );
            builder.Services.AddAuthorization();
            AddRestrictionFixtures(builder.Services);
            builder.Services.AddTasselliSessionHttp(options =>
            {
                options.BrowserOrigins = ["https://example.test"];
                options.NativeClients =
                [
                    new(
                        "ios",
                        NativePlatform.Ios,
                        "TEAM123456.com.example.ios",
                        [],
                        ["capacitor://localhost"]
                    ),
                    new(
                        "android",
                        NativePlatform.Android,
                        "com.example.android",
                        [string.Join(':', Enumerable.Repeat("11", 32))],
                        ["https://localhost"]
                    ),
                ];
                configure?.Invoke(options);
            });
            builder.Services.AddSingleton<IAuthenticationStateProtector>(
                new DataProtectionAuthenticationStateProtector(
                    new EphemeralDataProtectionProvider()
                )
            );
            services?.Invoke(builder.Services);
            App = builder.Build();
            App.UseRouting();
            App.Use(
                async (http, next) =>
                {
                    http.Connection.RemoteIpAddress = IPAddress.Parse(
                        "192.0.2.45"
                    );
                    try
                    {
                        await next(http);
                    }
                    catch (StrongAuthenticationException error)
                    {
                        http.Response.StatusCode = 401;
                        await http.Response.WriteAsJsonAsync(
                            new { code = error.Code }
                        );
                    }
                }
            );
            App.UseCors();
            App.UseAuthentication();
            App.UseAuthorization();
            App.MapTasselliSessions();
            App.MapTasselliAppAssociations();
            App.MapPost("/protected-write", () =>
                {
                    Writes++;
                    return Results.Ok();
                })
                .RequireAuthorization();
            MapRestrictionFixtures(App);
            MapElevationFixtures(App);
            map?.Invoke(App);
            App.MapGet("/fixture/ticket-expiry", async (HttpContext http) =>
                    (
                        await http.AuthenticateAsync(
                            InteractiveSessionDefaults.Scheme
                        )
                    )
                        .Properties
                        ?.ExpiresUtc
                )
                .RequireAuthorization();
            // These fixture endpoints simulate a separately verified primary identity.
            // Production hosts must bind their real directory/OIDC/password authority.
            App.MapPost(
                    "/fixture/{profile}/primary",
                    async (
                        HttpContext http,
                        string profile,
                        SessionHttpTransport transport,
                        StrongAuthenticationService authentication,
                        AuthenticationActorScope scope
                    ) =>
                    {
                        SessionClient client = transport.ReadClient(
                            http,
                            profile == "native"
                                ? SessionProfile.Native
                                : SessionProfile.Browser
                        );
                        if (client.Profile == SessionProfile.Browser)
                        {
                            transport.ValidateBrowserWrite(http, client);
                        }
                        SetActor(client, primary: true);
                        // Through the seam only for hosts on the Tasselli
                        // default authority; the others keep the 0.24 path.
                        return Results.Ok(
                            PrimaryThroughSeam
                                ? await scope.RunAsAsync(
                                    State.Base.Authority.Actor,
                                    () =>
                                        authentication.CompletePrimaryLoginAsync()
                                )
                                : await authentication.CompletePrimaryLoginAsync()
                        );
                    }
                )
                .AllowAnonymous();
            foreach (bool enroll in new[] { true, false })
            {
                string route = enroll ? "enroll" : "login";
                App.MapPost(
                        "/fixture/{profile}/" + route + "/options",
                        async (
                            HttpContext http,
                            string profile,
                            SessionHttpTransport transport,
                            StrongAuthenticationService authentication
                        ) =>
                        {
                            SessionClient client = transport.ReadClient(
                                http,
                                profile == "native"
                                    ? SessionProfile.Native
                                    : SessionProfile.Browser
                            );
                            if (client.Profile == SessionProfile.Browser)
                            {
                                transport.ValidateBrowserWrite(http, client);
                            }
                            SetActor(client, enroll);
                            return Results.Ok(
                                enroll
                                    ? await authentication.BeginPasskeyEnrollmentAsync()
                                    : await authentication.BeginPasskeyLoginAsync()
                            );
                        }
                    )
                    .AllowAnonymous();
                App.MapPost(
                        "/fixture/{profile}/" + route + "/complete",
                        async (
                            HttpContext http,
                            string profile,
                            SessionHttpTransport transport,
                            StrongAuthenticationService authentication
                        ) =>
                        {
                            SessionClient client = transport.ReadClient(
                                http,
                                profile == "native"
                                    ? SessionProfile.Native
                                    : SessionProfile.Browser
                            );
                            if (client.Profile == SessionProfile.Browser)
                            {
                                transport.ValidateBrowserWrite(http, client);
                            }
                            SetActor(client, enroll);
                            JsonElement json =
                                await http.Request.ReadFromJsonAsync<JsonElement>();
                            string id = json.GetProperty("challengeId")
                                .GetString()!;
                            string credential = json.GetProperty("credential")
                                .GetString()!;
                            if (enroll)
                            {
                                await authentication.CompletePasskeyEnrollmentAsync(
                                    id,
                                    credential,
                                    "Native key"
                                );
                                return Results.Ok(new { enrolled = true });
                            }
                            return Results.Ok(
                                await authentication.CompletePasskeyLoginAsync(
                                    id,
                                    credential
                                )
                            );
                        }
                    )
                    .AllowAnonymous();
            }
            await App.StartAsync();
            Client = App.GetTestClient();
            Client.BaseAddress = new Uri("https://example.test");
        }

        public async Task<string> NativeContextAsync(string id)
        {
            JsonElement json = await JsonAsync(
                "/auth/session/native/" + id + "/context",
                new { }
            );
            return json.GetProperty("binding").GetString()!;
        }

        public async Task<JsonElement> JsonAsync(
            string path,
            object body,
            string? binding = null
        )
        {
            using HttpResponseMessage response = await SendAsync(
                path,
                body,
                binding
            );
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.Clone();
        }

        public async Task<HttpResponseMessage> SendAsync(
            string path,
            object? body = null,
            string? binding = null,
            string? access = null,
            string? cookie = null,
            string? origin = null,
            string? csrf = null,
            bool insecure = false,
            (string Name, string Value)[]? headers = null,
            HttpMethod? method = null
        )
        {
            using var request = new HttpRequestMessage(
                method ?? (body is null ? HttpMethod.Get : HttpMethod.Post),
                (insecure ? "http://example.test" : "https://example.test")
                    + path
            );
            if (body is not null)
            {
                request.Content = JsonContent.Create(body);
            }
            if (binding is not null)
            {
                request.Headers.Add(
                    SessionHttpTransport.BindingHeader,
                    binding
                );
            }
            if (access is not null)
            {
                request.Headers.Authorization = new("Bearer", access);
            }
            if (cookie is not null)
            {
                request.Headers.Add("Cookie", cookie);
            }
            if (origin is not null)
            {
                request.Headers.Add("Origin", origin);
            }
            if (csrf is not null && csrf.Length > 0)
            {
                request.Headers.Add(SessionHttpTransport.CsrfHeader, csrf);
            }
            foreach ((string name, string value) in headers ?? [])
            {
                request.Headers.Add(name, value);
            }
            return await Client.SendAsync(request);
        }

        public async ValueTask DisposeAsync()
        {
            Client?.Dispose();
            if (App is not null)
            {
                await App.DisposeAsync();
            }
            await State.DisposeAsync();
        }

        private void SetActor(SessionClient client, bool primary) =>
            State.Base.Authority.Actor = new(
                primary ? State.Base.Subject : null,
                client.Binding,
                primary ? State.Base.Clock.GetUtcNow() : null,
                primary
                    ? AuthenticationAssurance.Primary
                    : AuthenticationAssurance.None,
                primary ? 0 : null
            );
    }
}
