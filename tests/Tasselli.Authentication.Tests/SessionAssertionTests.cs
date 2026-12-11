using System.Collections.Immutable;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// Session assertions for a stateless BFF (9.9).
public sealed partial class SessionHttpTests
{
    private const string ContextCookie = "__Host-tasselli-context";

    // ASP.NET Core writes "+" unescaped; compare with the same escaping.
    private static readonly JsonWriterOptions Relaxed = new()
    {
        Encoder = System
            .Text
            .Encodings
            .Web
            .JavaScriptEncoder
            .UnsafeRelaxedJsonEscaping,
    };

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task LoginAndRefreshIssueAnAssertionThatVerifiesWithTheJwks(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var next = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        AssertionClaims claims = await StartAssertionsAsync(
            host,
            [Key("k1", signing), Key("k2", next)]
        );
        claims.Product = """{"plan":"pro"}""";

        (string login, JsonElement grant) = await AssertionLoginAsync(
            host,
            profile
        );
        JsonElement jwks = await JwksAsync(host);
        Assert.Equal(
            ["k1", "k2"],
            jwks.GetProperty("keys")
                .EnumerateArray()
                .Select(key => key.GetProperty("kid").GetString())
        );
        Assert.All(jwks.GetProperty("keys").EnumerateArray(), key =>
            Assert.False(key.TryGetProperty("d", out _))
        );
        Assert.True(Verifies(login, jwks));
        Assert.Equal("k1", Part(login, 0).GetProperty("kid").GetString());
        Assert.Equal(
            "tasselli-session+jwt",
            Part(login, 0).GetProperty("typ").GetString()
        );
        JsonElement payload = Part(login, 1);
        Assert.Equal("Test", payload.GetProperty("iss").GetString());
        Assert.Equal("test-product", payload.GetProperty("aud").GetString());
        Assert.Equal(
            TestUserIds.Text("user-1"),
            payload.GetProperty("sub").GetString()
        );
        Assert.Equal("cloud", payload.GetProperty("auth").GetString());
        Assert.False(payload.TryGetProperty("ath", out _));
        Assert.Equal(
            grant.GetProperty("session").GetProperty("id").GetGuid(),
            Guid.Parse(payload.GetProperty("sid").GetString()!)
        );
        Assert.Equal("primary", payload.GetProperty("asr").GetString());
        Assert.Equal(
            host.State.Base.Clock.GetUtcNow().AddMinutes(5).ToUnixTimeSeconds(),
            payload.GetProperty("exp").GetInt64()
        );
        Assert.Equal(
            "pro",
            payload.GetProperty("prd").GetProperty("plan").GetString()
        );
        foreach (string absent in new[] { "rst", "ctx", "act" })
        {
            Assert.False(payload.TryGetProperty(absent, out _));
        }
        Assert.Equal(
            grant.GetProperty("session").GetProperty("id").GetGuid(),
            Assert.Single(claims.Requests).SessionId
        );
    }

    [Fact]
    public async Task BrowserAssertionCookieFollowsLoginRefreshAndLogout()
    {
        await using var host = new HttpFixture();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await StartAssertionsAsync(host, [Key("k1", signing)]);
        var browser = new Browser(host);
        await browser.BeginAsync();
        using (
            HttpResponseMessage login = await browser.SendAsync(
                "/auth/session/browser/login",
                new
                {
                    userId = TestUserIds.Text("user-1"),
                    proof = await browser.PrimaryProofAsync(),
                    requestId = InteractiveSessionService.NewRequestId(),
                }
            )
        )
        {
            login.EnsureSuccessStatusCode();
            browser.Csrf = JsonDocument
                .Parse(await login.Content.ReadAsStringAsync())
                .RootElement.GetProperty("csrfToken")
                .GetString()!;
            string cookie = Cookie(login, ContextCookie)!;
            Assert.Contains(
                "expires=",
                cookie,
                StringComparison.OrdinalIgnoreCase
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
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        using (
            HttpResponseMessage refresh = await browser.SendAsync(
                "/auth/session/browser/refresh",
                new { requestId = InteractiveSessionService.NewRequestId() }
            )
        )
        {
            refresh.EnsureSuccessStatusCode();
            browser.Csrf = JsonDocument
                .Parse(await refresh.Content.ReadAsStringAsync())
                .RootElement.GetProperty("csrfToken")
                .GetString()!;
            Assert.NotNull(Value(Cookie(refresh, ContextCookie)!));
        }
        using HttpResponseMessage logout = await browser.SendAsync(
            "/auth/session/browser/logout",
            new { }
        );
        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        Assert.Null(Value(Cookie(logout, ContextCookie)!));
    }

    [Fact]
    public async Task ATransientLoginGetsABrowserSessionAssertionCookie()
    {
        await using var host = new HttpFixture();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await StartAssertionsAsync(host, [Key("k1", signing)]);
        var browser = new Browser(host);
        await browser.BeginAsync();
        using HttpResponseMessage login = await browser.SendAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = await browser.PrimaryProofAsync(),
                requestId = InteractiveSessionService.NewRequestId(),
                persistent = false,
            }
        );
        login.EnsureSuccessStatusCode();
        string cookie = Cookie(login, ContextCookie)!;
        Assert.NotNull(Value(cookie));
        Assert.DoesNotContain(
            "expires=",
            cookie,
            StringComparison.OrdinalIgnoreCase
        );
    }

    [Fact]
    public void AWebCryptoSignatureVerifiesWithTheSameCheck()
    {
        // Produced once with crypto.subtle.sign({name: "ECDSA", hash:
        // "SHA-256"}) in Node 26 over this header and payload; the public
        // key is the JWK WebCrypto exported. A BFF verifies Tasselli
        // assertions with the same call, so both sides use the JWS r||s form.
        const string jws =
            "eyJhbGciOiJFUzI1NiIsInR5cCI6ImZvdW5kYXRpb24tc2Vzc2lvbitqd3QiLCJraWQiOiJ3ZWJjcnlwdG8tMSJ9"
            + ".eyJpc3MiOiJUZXN0IiwiYXVkIjoidGVzdC1wcm9kdWN0Iiwic3ViIjoidXNlci0xIiwiYXV0aCI6ImNsb3VkIiwic2lkIjoiMDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDAxIiwiaWF0IjoxODAwMDAwMDAwLCJleHAiOjE4MDAwMDAzMDAsImFzciI6InByaW1hcnkiLCJhYXQiOjE4MDAwMDAwMDB9"
            + ".yxXTtSnh-hKrC0YFqW1tvenHI6OTJ6IGQbZWAw4lim4VBrPp6c1PdkLwaPbpw5WRKqz8DEzuPmhn6X34pgEfbg";
        using var jwks = JsonDocument.Parse(
            """
            {"keys":[{"kty":"EC","crv":"P-256","kid":"webcrypto-1","alg":"ES256","use":"sig",
              "x":"QE7AWpLqRCV3SuBwFizeS1YlVwt3_LmBPKn0Adqzdmg",
              "y":"L64lfKgp3gP3ujyDi0GdMglqkRwnDal7cKV_wusDXZw"}]}
            """
        );

        Assert.True(Verifies(jws, jwks.RootElement));
        Assert.False(Verifies(jws[..^2] + "AA", jwks.RootElement));
    }

    [Theory]
    [InlineData("pem")]
    [InlineData("p384")]
    [InlineData("public")]
    [InlineData("kid")]
    [InlineData("long")]
    [InlineData("duplicate")]
    [InlineData("count")]
    public async Task InvalidKeysFailStart(string failure)
    {
        await using var host = new HttpFixture();
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        ImmutableArray<SessionAssertionKey> keys = failure switch
        {
            "pem" => [new("k1", "not a key")],
            "p384" => [Key("k1", p384)],
            "public" => [new("k1", p256.ExportSubjectPublicKeyInfoPem())],
            "kid" => [Key("k 1", p256)],
            "long" =>
            [
                new(
                    "k1",
                    p256.ExportPkcs8PrivateKeyPem() + new string('\n', 8192)
                ),
            ],
            "duplicate" => [Key("k1", p256), Key("k1", p256)],
            _ =>
            [
                .. Enumerable
                    .Range(0, 5)
                    .Select(index => Key("k" + index, p256)),
            ],
        };

        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            StartAssertionsAsync(host, keys)
        );
    }

    [Fact]
    public void KeyBoundsAreInclusive()
    {
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string pem = p256.ExportPkcs8PrivateKeyPem();
        string padded = pem + new string('\n', 8192 - pem.Length);

        Assert.Equal(8192, padded.Length);
        Assert.True(KeysAccepted([new("k1", padded)]));
        Assert.False(KeysAccepted([new("k1", padded + "\n")]));
        Assert.True(KeysAccepted([Key("k", p256)]));
        Assert.True(KeysAccepted([Key(new string('k', 64), p256)]));
        Assert.False(KeysAccepted([Key(new string('k', 65), p256)]));
        Assert.False(KeysAccepted([Key("", p256)]));
        Assert.True(
            KeysAccepted([
                .. Enumerable
                    .Range(0, 4)
                    .Select(index => Key("k" + index, p256)),
            ])
        );
    }

    [Fact]
    public async Task AnAssertionOverTheCookieCapIsNotIssuedAndTheLoginStillSucceeds()
    {
        await using var host = new HttpFixture();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        AssertionClaims claims = await StartAssertionsAsync(
            host,
            [Key("k1", signing)]
        );

        // Measure one assertion, then find the largest claim that fits.
        claims.Product = Padding(2000);
        string measured = (
            await AssertionLoginAsync(host, SessionProfile.Browser)
        ).Assertion;
        int Length(int padding)
        {
            string[] parts = measured.Split('.');
            int payload =
                WebEncoders.Base64UrlDecode(parts[1]).Length + padding - 2000;
            return parts[0].Length
                + 1
                + (4 * payload + 2) / 3
                + 1
                + parts[2].Length;
        }
        int fits = 2000;
        while (Length(fits + 1) <= 3800)
        {
            fits++;
        }
        Assert.InRange(Length(fits + 1), 3801, 3802);

        claims.Product = Padding(fits);
        Assert.Equal(
            Length(fits),
            (await AssertionLoginAsync(host, SessionProfile.Browser))
                .Assertion
                .Length
        );
        claims.Product = Padding(fits + 1);
        var browser = new Browser(host);
        await browser.BeginAsync();
        using HttpResponseMessage login = await browser.SendAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = await browser.PrimaryProofAsync(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.Null(Value(Cookie(login, ContextCookie)!));

        (_, JsonElement native) = await AssertionLoginAsync(
            host,
            SessionProfile.Native,
            expectAssertion: false
        );
        Assert.Equal(
            JsonValueKind.Null,
            native.GetProperty("context").ValueKind
        );
    }

    [Fact]
    public async Task AClaimsSourceFailureDeletesTheCookieAndNullClaimsAreOmitted()
    {
        await using var host = new HttpFixture();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        AssertionClaims claims = await StartAssertionsAsync(
            host,
            [Key("k1", signing)]
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Browser);
        Assert.False(Part(Context(caller), 1).TryGetProperty("prd", out _));

        claims.Throw = true;
        using HttpResponseMessage selected = await caller.SendAsync(
            Identity + "/session-context",
            new { contextId = "team-a" }
        );
        Assert.Equal(HttpStatusCode.OK, selected.StatusCode);
        Assert.Null(Value(Cookie(selected, ContextCookie)!));

        // An undefined claim value is a product bug: no assertion, no 500.
        claims.Throw = false;
        claims.Undefined = true;
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        using HttpResponseMessage refresh = await caller.SendRefreshAsync();
        Assert.Equal(HttpStatusCode.OK, refresh.StatusCode);
        Assert.Null(Value(Cookie(refresh, ContextCookie)!));
        JsonElement introspected = await ValueAsync(
            await caller.SendAsync(Identity + "/session")
        );
        Assert.False(introspected.TryGetProperty("prd", out _));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AContextSelectionSurvivesRefreshUntilTheProductWithdrawsIt(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        AssertionClaims claims = await StartAssertionsAsync(
            host,
            [Key("k1", signing)]
        );
        Caller caller = await Caller.LoginAsync(host, profile);

        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/session-context",
                    new { contextId = "team-b" }
                ),
                HttpStatusCode.Forbidden
            )
        );
        using (
            HttpResponseMessage selected = await caller.SendAsync(
                Identity + "/session-context",
                new { contextId = "team-a" }
            )
        )
        {
            string body = await selected.Content.ReadAsStringAsync();
            Assert.Equal(HttpStatusCode.OK, selected.StatusCode);
            JsonElement value = JsonDocument
                .Parse(body)
                .RootElement.GetProperty("value");
            Assert.Equal("team-a", value.GetProperty("contextId").GetString());
            string assertion =
                profile == SessionProfile.Browser
                    ? Value(Cookie(selected, ContextCookie)!)!
                    : value.GetProperty("context").GetString()!;
            Assert.Equal(
                "team-a",
                Part(assertion, 1).GetProperty("ctx").GetString()
            );
        }
        Assert.Equal("team-a", claims.Requests[^1].ContextId);
        Assert.Equal("team-a", claims.Checks[^1]);

        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(
            "team-a",
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .GetProperty("ctx")
                .GetString()
        );
        JsonElement introspected = await ValueAsync(
            await caller.SendAsync(Identity + "/session")
        );
        Assert.Equal("team-a", introspected.GetProperty("ctx").GetString());
        Assert.True(introspected.TryGetProperty("expiresAt", out _));

        claims.Allowed.Clear();
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.False(
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .TryGetProperty("ctx", out _)
        );
        Assert.False(
            (
                await ValueAsync(await caller.SendAsync(Identity + "/session"))
            ).TryGetProperty("ctx", out _)
        );
    }

    [Fact]
    public async Task AnImpersonationAssertionCarriesTheActor()
    {
        await using var host = new HttpFixture();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await StartImpersonationAsync(host, new Authorizer(), more: services =>
        {
            services.AddSingleton<ISessionClaimsSource>(new AssertionClaims());
            services.AddTasselliSessionAssertions(options =>
                options.Keys = [Key("k1", signing)]
            );
        });
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);

        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        JsonElement payload = Part(
            caller.Login.GetProperty("context").GetString()!,
            1
        );
        Assert.Equal(
            TestUserIds.Text("user-2"),
            payload.GetProperty("sub").GetString()
        );
        Assert.Equal(
            TestUserIds.Text("user-1"),
            payload.GetProperty("act").GetProperty("sub").GetString()
        );
    }

    [Fact]
    public async Task MapTasselliSessionContextNamesItsMissingDependency()
    {
        Assert.Contains(
            "AddTasselliIdentity before MapTasselliSessionContext",
            await SessionContextMapErrorAsync(_ => { })
        );
        Assert.Contains(
            "AddTasselliSessionAssertions before MapTasselliSessionContext",
            await SessionContextMapErrorAsync(services =>
                services.AddTasselliIdentity(_ => { }, passwords: false)
            )
        );
    }

    // A host that registers its own IOptions instance skips the options
    // validators; the signer still refuses the keys.
    [Fact]
    public async Task TheSignerRefusesKeysThatBypassedTheOptionsValidators()
    {
        await using var host = new HttpFixture();
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ImmutableArray<SessionAssertionKey> keys =
        [
            .. Enumerable.Range(0, 5).Select(index => Key("k" + index, p256)),
        ];

        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                StartAssertionsAsync(host, [Key("k1", p256)], more: services =>
                    services.AddSingleton(
                        Options.Create(
                            new SessionAssertionOptions { Keys = keys }
                        )
                    )
                )
            );
        Assert.Equal("Invalid session assertion keys.", error.Message);
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AFailingContextCheckSkipsTheAssertionAndKeepsTheSelection(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        AssertionClaims claims = await StartAssertionsAsync(
            host,
            [Key("k1", signing)]
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        using (
            HttpResponseMessage selected = await caller.SendAsync(
                Identity + "/session-context",
                new { contextId = "team-a" }
            )
        )
        {
            Assert.Equal(HttpStatusCode.OK, selected.StatusCode);
        }

        claims.CheckThrows = true;
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Null(Context(caller, await caller.RefreshAsync()));

        claims.CheckThrows = false;
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(
            "team-a",
            Part(Context(caller, await caller.RefreshAsync()), 1)
                .GetProperty("ctx")
                .GetString()
        );
    }

    [Fact]
    public async Task WithoutKeysNoAssertionIsIssuedAndNoClaimsAreRead()
    {
        await using var host = new HttpFixture();
        AssertionClaims claims = await StartAssertionsAsync(host, []);

        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            JsonValueKind.Null,
            caller.Login.GetProperty("context").ValueKind
        );
        Assert.Empty(claims.Requests);
    }

    [Fact]
    public async Task WithoutAClaimsSourceTheAssertionCarriesNoProductClaims()
    {
        await using var host = new HttpFixture();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services =>
                services.AddTasselliSessionAssertions(options =>
                    options.Keys = [Key("k1", signing)]
                ),
            map: app => app.MapTasselliSessionContext()
        );

        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        JsonElement payload = Part(Context(caller), 1);
        Assert.Equal("primary", payload.GetProperty("asr").GetString());
        Assert.False(payload.TryGetProperty("prd", out _));
    }

    [Fact]
    public async Task ARestrictedSessionAssertionCarriesTheRestriction()
    {
        await using var host = new HttpFixture();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        IdentityFactsSource facts = Admitted(host);
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = EnrollmentOnly,
        };
        await StartAssertionsAsync(host, [Key("k1", signing)], facts: facts);

        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        Assert.Equal(
            "enrollmentOnly",
            Part(Context(caller), 1).GetProperty("rst").GetString()
        );
        Assert.Equal(
            "enrollmentOnly",
            (await ValueAsync(await caller.SendAsync(Identity + "/session")))
                .GetProperty("rst")
                .GetString()
        );
    }

    // A store that does not report the token expiry: the introspection
    // expiry is now plus AccessLifetime, never past the absolute expiry.
    [Fact]
    public async Task AnUnknownTokenExpiryIsCappedAtTheAbsoluteExpiry()
    {
        await using var host = new HttpFixture();
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await StartAssertionsAsync(host, [Key("k1", signing)], more: services =>
        {
            services.AddSingleton<IInteractiveSessionStore>(
                new TokenlessStore(host.State.Base.Store)
            );
            services.Configure<InteractiveSessionOptions>(options =>
            {
                options.RefreshLifetime = TimeSpan.FromMinutes(6);
                options.AbsoluteLifetime = TimeSpan.FromMinutes(6);
            });
        });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        DateTimeOffset absolute = caller
            .Login.GetProperty("session")
            .GetProperty("absoluteExpiresAt")
            .GetDateTimeOffset();

        Assert.Equal(
            host.State.Base.Clock.GetUtcNow().AddMinutes(5),
            (await ValueAsync(await caller.SendAsync(Identity + "/session")))
                .GetProperty("expiresAt")
                .GetDateTimeOffset()
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(
            absolute,
            (await ValueAsync(await caller.SendAsync(Identity + "/session")))
                .GetProperty("expiresAt")
                .GetDateTimeOffset()
        );
    }

    // 9.8: without the registration the session routes answer the 0.25
    // bytes. Bodies are compared as their exact JSON text, and Set-Cookie
    // headers as written, with only the random tokens, ids and instants
    // replaced by "*".
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task WithoutAssertionsTheSessionRoutesKeepTheirZeroTwentyFiveOutput(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        bool browser = profile == SessionProfile.Browser;
        const string session =
            "{\"id\":\"*\",\"userId\":\"c6c289e4-9e9c-45b2-9458-60387b73bcb1\",\"authority\":\"cloud\","
            + "\"assurance\":1,\"authenticatedAt\":\"*\",\"absoluteExpiresAt\":\"*\","
            + "\"loginInformation\":null,\"restriction\":null,"
            + "\"elevatedUntil\":null,\"elevatedAssurance\":null}";
        string grant = browser
            ? "{\"session\":" + session + ",\"csrfToken\":\"*\"}"
            : "{\"session\":"
                + session
                + ",\"accessToken\":\"*\","
                + "\"refreshToken\":\"*\",\"binding\":\"*\","
                + "\"accessExpiresAt\":\"*\",\"refreshExpiresAt\":\"*\"}";
        string[] written = browser
            ?
            [
                "__Host-tasselli-access=*; expires=*; path=/; secure; samesite=lax; httponly",
                "__Host-tasselli-refresh=*; expires=*; path=/; secure; samesite=lax; httponly",
                "__Host-tasselli-client=*; expires=*; path=/; secure; samesite=lax; httponly",
            ]
            : [];
        string? binding = null;
        Browser? jar = null;
        HttpResponseMessage login;
        if (browser)
        {
            jar = new Browser(host);
            await jar.BeginAsync();
            login = await jar.SendAsync(
                "/auth/session/browser/login",
                new
                {
                    userId = TestUserIds.Text("user-1"),
                    proof = await jar.PrimaryProofAsync(),
                    requestId = InteractiveSessionService.NewRequestId(),
                }
            );
        }
        else
        {
            binding = await host.NativeContextAsync("ios");
            JsonElement proof = await host.JsonAsync(
                "/fixture/native/primary",
                new { },
                binding
            );
            login = await host.SendAsync(
                "/auth/session/native/login",
                new
                {
                    userId = TestUserIds.Text("user-1"),
                    proof = proof.GetProperty("token").GetString(),
                    requestId = InteractiveSessionService.NewRequestId(),
                },
                binding
            );
        }
        JsonElement value;
        using (login)
        {
            string body = await login.Content.ReadAsStringAsync();
            Assert.Equal(grant, Normalized(body));
            Assert.Equal(written, Cookies(login));
            value = JsonDocument.Parse(body).RootElement.Clone();
        }

        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        HttpResponseMessage refresh;
        if (jar is not null)
        {
            jar.Csrf = value.GetProperty("csrfToken").GetString()!;
            refresh = await jar.SendAsync(
                "/auth/session/browser/refresh",
                new { requestId = InteractiveSessionService.NewRequestId() }
            );
        }
        else
        {
            refresh = await host.SendAsync(
                "/auth/session/native/refresh",
                new
                {
                    refreshToken = value
                        .GetProperty("refreshToken")
                        .GetString(),
                    requestId = InteractiveSessionService.NewRequestId(),
                },
                value.GetProperty("binding").GetString()
            );
        }
        using (refresh)
        {
            string body = await refresh.Content.ReadAsStringAsync();
            Assert.Equal(grant, Normalized(body));
            Assert.Equal(written, Cookies(refresh));
            value = JsonDocument.Parse(body).RootElement.Clone();
        }

        HttpResponseMessage me = jar is not null
            ? await jar.SendAsync("/auth/session/me")
            : await host.SendAsync(
                "/auth/session/me",
                binding: value.GetProperty("binding").GetString(),
                access: value.GetProperty("accessToken").GetString()
            );
        using (me)
        {
            Assert.Equal(
                session,
                Normalized(await me.Content.ReadAsStringAsync())
            );
            Assert.Equal([], Cookies(me));
        }

        jar?.Csrf = value.GetProperty("csrfToken").GetString()!;
        using HttpResponseMessage logout = jar is not null
            ? await jar.SendAsync("/auth/session/browser/logout", new { })
            : await host.SendAsync(
                "/auth/session/native/logout",
                new
                {
                    refreshToken = value
                        .GetProperty("refreshToken")
                        .GetString(),
                },
                value.GetProperty("binding").GetString()
            );
        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        Assert.Equal("", await logout.Content.ReadAsStringAsync());
        Assert.Equal(
            browser
                ?
                [
                    "__Host-tasselli-access=; expires=*; path=/; secure; samesite=lax; httponly",
                    "__Host-tasselli-refresh=; expires=*; path=/; secure; samesite=lax; httponly",
                    "__Host-tasselli-client=; expires=*; path=/; secure; samesite=lax; httponly",
                ]
                : [],
            Cookies(logout)
        );
    }

    // The exact JSON text with every string value except the subject's
    // replaced by "*" (tokens, ids and instants are random or clock-bound).
    private static string Normalized(string body)
    {
        using var document = JsonDocument.Parse(body);
        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer, Relaxed))
        {
            Write(json, document.RootElement, null);
        }
        // The body is compact JSON as written, so the comparison is a byte
        // comparison up to the masked values.
        using (var raw = new MemoryStream())
        {
            using (var json = new Utf8JsonWriter(raw, Relaxed))
            {
                document.RootElement.WriteTo(json);
            }
            Assert.Equal(body, Encoding.UTF8.GetString(raw.ToArray()));
        }
        return Encoding.UTF8.GetString(buffer.ToArray());

        static void Write(Utf8JsonWriter json, JsonElement value, string? name)
        {
            switch (value.ValueKind)
            {
                case JsonValueKind.Object:
                    json.WriteStartObject();
                    foreach (JsonProperty member in value.EnumerateObject())
                    {
                        json.WritePropertyName(member.Name);
                        Write(json, member.Value, member.Name);
                    }
                    json.WriteEndObject();
                    break;
                case JsonValueKind.String
                    when name is not ("userId" or "authority"):
                    json.WriteStringValue("*");
                    break;
                default:
                    value.WriteTo(json);
                    break;
            }
        }
    }

    private static SessionAssertionKey Key(string id, ECDsa key) =>
        new(id, key.ExportPkcs8PrivateKeyPem());

    // Only the key rules decide: the transport is registered, never built.
    private static bool KeysAccepted(ImmutableArray<SessionAssertionKey> keys)
    {
        using ServiceProvider services = new ServiceCollection()
            .AddSingleton<SessionHttpTransport>(_ =>
                throw new InvalidOperationException("Not built.")
            )
            .AddTasselliSessionAssertions(options => options.Keys = keys)
            .BuildServiceProvider();
        try
        {
            _ = services
                .GetRequiredService<IOptions<SessionAssertionOptions>>()
                .Value;
            return true;
        }
        catch (OptionsValidationException)
        {
            return false;
        }
    }

    private static async Task<AssertionClaims> StartAssertionsAsync(
        HttpFixture host,
        ImmutableArray<SessionAssertionKey> keys,
        IdentityFactsSource? facts = null,
        Action<IServiceCollection>? more = null
    )
    {
        var claims = new AssertionClaims();
        await StartIdentityAsync(
            host,
            facts ?? Admitted(host),
            more: services =>
            {
                services.AddSingleton<ISessionClaimsSource>(claims);
                services.AddTasselliSessionAssertions(options =>
                    options.Keys = keys
                );
                more?.Invoke(services);
            },
            map: app => app.MapTasselliSessionContext()
        );
        return claims;
    }

    private static async Task<string> SessionContextMapErrorAsync(
        Action<IServiceCollection> services
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        services(builder.Services);
        await using WebApplication app = builder.Build();
        return Assert
            .Throws<InvalidOperationException>(() =>
                app.MapTasselliSessionContext()
            )
            .Message;
    }

    // A login through /auth/session/{profile}/login and the assertion it
    // carried (the cookie or the native "context" member).
    private static async Task<(
        string Assertion,
        JsonElement Grant
    )> AssertionLoginAsync(
        HttpFixture host,
        SessionProfile profile,
        bool expectAssertion = true
    )
    {
        Caller caller = await Caller.LoginAsync(host, profile);
        if (!expectAssertion)
        {
            return ("", caller.Login);
        }
        return (Context(caller), caller.Login);
    }

    private static string Context(Caller caller, JsonElement? grant = null) =>
        caller.Path == "native"
            ? (grant ?? caller.Login).GetProperty("context").GetString()!
            : caller.BrowserCookie(ContextCookie)!;

    private static async Task<JsonElement> JwksAsync(HttpFixture host)
    {
        using HttpResponseMessage response = await host.SendAsync(
            Identity + "/jwks"
        );
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(
            "public, max-age=300",
            response.Headers.CacheControl?.ToString()
        );
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return json.RootElement.Clone();
    }

    // What a BFF does: pick the key by kid, verify the r||s signature.
    private static bool Verifies(string jws, JsonElement jwks)
    {
        string[] parts = jws.Split('.');
        string kid = Part(jws, 0).GetProperty("kid").GetString()!;
        JsonElement key = jwks.GetProperty("keys")
            .EnumerateArray()
            .Single(item => item.GetProperty("kid").GetString() == kid);
        using var verifier = ECDsa.Create(
            new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint
                {
                    X = WebEncoders.Base64UrlDecode(
                        key.GetProperty("x").GetString()!
                    ),
                    Y = WebEncoders.Base64UrlDecode(
                        key.GetProperty("y").GetString()!
                    ),
                },
            }
        );
        return verifier.VerifyData(
            Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]),
            WebEncoders.Base64UrlDecode(parts[2]),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation
        );
    }

    private static JsonElement Part(string jws, int index)
    {
        using var json = JsonDocument.Parse(
            WebEncoders.Base64UrlDecode(jws.Split('.')[index])
        );
        return json.RootElement.Clone();
    }

    private static string Padding(int length) =>
        "{\"p\":\"" + new string('x', length) + "\"}";

    private static string? Cookie(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(
            "Set-Cookie",
            out IEnumerable<string>? values
        )
            ? values.SingleOrDefault(value =>
                value.StartsWith(name + "=", StringComparison.Ordinal)
            )
            : null;

    // The cookie value, or null for a deletion.
    private static string? Value(string cookie) =>
        cookie.Split(';')[0].Split('=', 2)[1] is { Length: > 0 } value
            ? value
            : null;

    // Set-Cookie headers with values and dates replaced by *.
    private static string[] Cookies(HttpResponseMessage response) =>
        response.Headers.TryGetValues(
            "Set-Cookie",
            out IEnumerable<string>? values
        )
            ?
            [
                .. values.Select(value =>
                    string.Join(
                        "; ",
                        value
                            .Split("; ")
                            .Select(
                                (part, index) =>
                                    index == 0
                                        ? part.Split('=')[0]
                                            + "="
                                            + (part.EndsWith('=') ? "" : "*")
                                    : part.StartsWith(
                                        "expires=",
                                        StringComparison.OrdinalIgnoreCase
                                    )
                                        ? "expires=*"
                                    : part
                            )
                    )
                ),
            ]
            : [];

    private sealed class AssertionClaims : ISessionClaimsSource
    {
        public string? Product { get; set; }

        public bool Throw { get; set; }

        public bool Undefined { get; set; }

        public bool CheckThrows { get; set; }

        public HashSet<string> Allowed { get; } = ["team-a"];

        public List<SessionClaimsRequest> Requests { get; } = [];

        public List<string> Checks { get; } = [];

        public Task<SessionClaims?> GetAsync(
            SessionClaimsRequest request,
            CancellationToken cancellationToken
        )
        {
            if (Throw)
            {
                throw new InvalidOperationException("Claims unavailable.");
            }
            Requests.Add(request);
            return Task.FromResult(
                Undefined ? new SessionClaims(default(JsonElement))
                : Product is null ? null
                : new SessionClaims(
                    JsonDocument.Parse(Product).RootElement.Clone()
                )
            );
        }

        public Task<bool> CanSelectContextAsync(
            AuthenticationSubject subject,
            string applicationId,
            string contextId,
            AuthenticationSubject? actor,
            CancellationToken cancellationToken
        )
        {
            if (CheckThrows)
            {
                throw new InvalidOperationException(
                    "Context check unavailable."
                );
            }
            Checks.Add(contextId);
            return Task.FromResult(Allowed.Contains(contextId));
        }
    }

    // Reads the session without the token expiry, as a store that does not
    // know it may.
    private sealed class TokenlessStore(IInteractiveSessionStore inner)
        : IInteractiveSessionStore
    {
        public Task InvalidateSubjectAsync(
            AuthenticationSubject subject,
            Guid eventId,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            inner.InvalidateSubjectAsync(
                subject,
                eventId,
                now,
                cancellationToken
            );

        public Task<SessionGrant> StartSessionAsync(
            SessionStart request,
            CancellationToken cancellationToken
        ) => inner.StartSessionAsync(request, cancellationToken);

        public Task<SessionGrant?> RefreshSessionAsync(
            SessionRefresh request,
            CancellationToken cancellationToken
        ) => inner.RefreshSessionAsync(request, cancellationToken);

        public async Task<SessionState?> ReadSessionAsync(
            string tokenHash,
            bool refresh,
            string applicationId,
            SessionClient client,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            SessionState? session = await inner.ReadSessionAsync(
                tokenHash,
                refresh,
                applicationId,
                client,
                now,
                cancellationToken
            );
            return refresh || session is null
                ? session
                : session with
                {
                    TokenExpiresAt = null,
                };
        }

        public Task RevokeSessionAsync(
            SessionState initiator,
            Guid targetSessionId,
            DateTimeOffset now,
            bool all,
            CancellationToken cancellationToken
        ) =>
            inner.RevokeSessionAsync(
                initiator,
                targetSessionId,
                now,
                all,
                cancellationToken
            );

        public Task<int> PruneSessionsAsync(
            DateTimeOffset now,
            int batchSize,
            CancellationToken cancellationToken
        ) => inner.PruneSessionsAsync(now, batchSize, cancellationToken);
    }
}
