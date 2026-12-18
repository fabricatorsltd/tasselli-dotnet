using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, The remembered factor inside a zone, over HTTP: the cookie of the
// browser profile, the answer member and the header of the native one, the
// inputs, the two DELETE routes and the /state members.
public sealed class RememberedFactorHttpTests
{
    internal const string Inside = "198.51.100.7";
    internal const string Outside = "203.0.113.50";
    internal const string Identity = "/auth/identity";
    internal const string Header = "X-Tasselli-Remembered-Factor";
    internal const string Cookie = "__Host-tasselli-rf";

    private const string Recovery = "0123456789ABCDEF0123456789ABCDEF";

    private static readonly string[] UnmetAges =
    [
        "Authentication.StepUpRequired",
        "Authentication.ReauthenticationRequired",
    ];

    [Fact]
    public async Task ARememberedSessionNeedsAnAccountChangeProofInFreshFactorMode()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer, identity: options =>
            options.AccountChange.Mode = AccountChangeMode.FreshFactor
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient issuing = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, string body) =
            await LoginRememberingAsync(host, issuing, totp);
        first.Dispose();
        using var json = JsonDocument.Parse(body);
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        client.Headers[Header] = json
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor")
            .GetProperty("token")
            .GetString()!;
        client.Remember(await LoginHost.ValueAsync(await client.LoginAsync()));
        client.Headers.Remove(Header);

        // A session a remembered factor admitted never stands in for one.
        Assert.Equal(
            "Authentication.AccountChangeProofRequired",
            (
                await LoginHost.ErrorAsync(
                    await client.PostAsync(
                        Identity + "/factors/recovery-codes",
                        new { }
                    ),
                    HttpStatusCode.Unauthorized
                )
            )
                .GetProperty("code")
                .GetString()
        );
    }

    [Fact]
    public async Task TheBrowserProfileGetsAStrictHttpOnlyCookieAndNoSecretInTheBody()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        (JsonElement prompt, HttpResponseMessage signed, string body) =
            await LoginRememberingAsync(host, client, totp);
        using (signed)
        {
            Assert.True(
                prompt.GetProperty("rememberFactorOffered").GetBoolean()
            );
            string cookie = Assert.Single(
                signed.Headers.GetValues("Set-Cookie"),
                value =>
                    value.StartsWith(Cookie + "=", StringComparison.Ordinal)
            );
            string[] attributes =
            [
                .. cookie
                    .Split(';')
                    .Select(part => part.Trim().ToUpperInvariant()),
            ];
            Assert.Contains("HTTPONLY", attributes);
            Assert.Contains("SECURE", attributes);
            Assert.Contains("SAMESITE=STRICT", attributes);
            Assert.Contains("PATH=/", attributes);
            // The remaining lifetime, from the second of the factor.
            Assert.Contains("MAX-AGE=604800", attributes);
            // Host-only: no domain, behind the __Host- prefix.
            Assert.DoesNotContain(attributes, value =>
                value.StartsWith("DOMAIN", StringComparison.Ordinal)
            );
            string secret = cookie.Split(';')[0][(Cookie.Length + 1)..];
            Assert.Equal(43, secret.Length);
            // Never in a body: no script reads it.
            Assert.DoesNotContain(secret, body, StringComparison.Ordinal);
            Assert.DoesNotContain(
                "rememberedFactor",
                body,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task TheCookieOutlivesALogoutAndSkipsTheSecondFactorInTheZone()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        (_, HttpResponseMessage first, _) = await LoginRememberingAsync(
            host,
            client,
            totp
        );
        first.Dispose();
        using (
            HttpResponseMessage logout = await client.PostAsync(
                "/auth/session/browser/logout",
                new { }
            )
        )
        {
            Assert.True(logout.IsSuccessStatusCode);
        }
        Assert.True(client.Cookies.ContainsKey(Cookie));
        await client.BeginAsync();

        JsonElement value = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        client.Remember(value);

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        // A MultiFactor session, with no second factor asked this time.
        Assert.Equal(
            "MULTIFACTOR",
            (await StateAsync(client))
                .GetProperty("session")
                .GetProperty("assurance")
                .GetString()!
                .ToUpperInvariant()
        );
    }

    [Fact]
    public async Task ANativeClientGetsTheSecretInTheAnswerAndPresentsItByHeader()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        (_, HttpResponseMessage signed, string body) =
            await LoginRememberingAsync(host, client, totp);
        using (signed)
        {
            Assert.DoesNotContain(signed.Headers, header =>
                header.Key == "Set-Cookie"
            );
            using var json = JsonDocument.Parse(body);
            JsonElement remembered = json
                .RootElement.GetProperty("value")
                .GetProperty("rememberedFactor");
            string token = remembered.GetProperty("token").GetString()!;
            Assert.Equal(43, token.Length);
            Assert.True(remembered.TryGetProperty("expiresAt", out _));

            // Without the header the second factor is asked.
            JsonElement asked = await LoginHost.ValueAsync(
                await client.LoginAsync()
            );
            Assert.Equal(
                "secondFactorRequired",
                asked.GetProperty("status").GetString()
            );
            client.Headers[Header] = token;
            JsonElement signedIn = await LoginHost.ValueAsync(
                await client.LoginAsync()
            );
            Assert.Equal(
                "signedIn",
                signedIn.GetProperty("status").GetString()
            );
            Assert.False(signedIn.TryGetProperty("rememberedFactor", out _));
        }
    }

    [Fact]
    public async Task TheHeaderWorksOnTheBrowserProfileAsTheBffSendsIt()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient issuing = await host.ClientAsync(SessionProfile.Browser);
        (_, HttpResponseMessage first, _) = await LoginRememberingAsync(
            host,
            issuing,
            totp
        );
        first.Dispose();
        string secret = issuing.Cookies[Cookie];
        // Another browser client has no cookie and sends the header.
        LoginClient bff = await host.ClientAsync(SessionProfile.Browser);
        bff.Headers[Header] = secret;

        JsonElement value = await LoginHost.ValueAsync(await bff.LoginAsync());

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
    }

    [Fact]
    public async Task ACookieAndAHeaderThatDifferPresentNothing()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        (_, HttpResponseMessage first, _) = await LoginRememberingAsync(
            host,
            client,
            totp
        );
        first.Dispose();
        string secret = client.Cookies[Cookie];

        // The header holds another valid grant of the same user.
        LoginClient second = await host.ClientAsync(SessionProfile.Browser);
        (_, HttpResponseMessage other, _) = await LoginRememberingAsync(
            host,
            second,
            totp
        );
        other.Dispose();
        client.Headers[Header] = second.Cookies[Cookie];
        JsonElement differing = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        client.Headers[Header] = secret;
        JsonElement same = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        Assert.Equal(
            "secondFactorRequired",
            differing.GetProperty("status").GetString()
        );
        Assert.Equal("signedIn", same.GetProperty("status").GetString());
    }

    [Theory]
    [InlineData("short")]
    [InlineData("not a secret not a secret not a secret!!")]
    [InlineData("")]
    public async Task ASecretThatIsNotOneIsNoGrantAndNeverAnError(string sent)
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        client.Headers[Header] = sent;

        JsonElement value = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        Assert.Equal(
            "secondFactorRequired",
            value.GetProperty("status").GetString()
        );
    }

    [Fact]
    public async Task UseRememberedFactorFalseAsksTheSecondFactorAgain()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, string body) =
            await LoginRememberingAsync(host, client, totp);
        first.Dispose();
        using var json = JsonDocument.Parse(body);
        client.Headers[Header] = json
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor")
            .GetProperty("token")
            .GetString()!;

        JsonElement declined = await LoginHost.ValueAsync(
            await client.PostAsync(
                client.Path("/password"),
                new
                {
                    login = LoginHostDefaults.Login,
                    password = PasswordFixture.Password,
                    requestId = InteractiveSessionService.NewRequestId(),
                    useRememberedFactor = false,
                }
            )
        );

        Assert.Equal(
            "secondFactorRequired",
            declined.GetProperty("status").GetString()
        );
        Assert.True(declined.GetProperty("rememberFactorOffered").GetBoolean());
    }

    [Fact]
    public async Task ARecoveryCodeNeverIssuesAndTheRouteIgnoresTheRequest()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        using HttpResponseMessage response = await client.PostAsync(
            client.Path("/second-factor/recovery"),
            new
            {
                continuation = prompt.GetProperty("continuation").GetString(),
                code = Recovery,
                requestId = InteractiveSessionService.NewRequestId(),
                rememberFactor = true,
            }
        );

        string body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain(
            "rememberedFactor",
            body,
            StringComparison.Ordinal
        );
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        Assert.Equal(
            0,
            await context.Set<RememberedFactorRecord>().CountAsync()
        );
    }

    [Fact]
    public async Task TheOfferIsAbsentOutsideTheZoneAndNothingIsIssued()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        (JsonElement prompt, HttpResponseMessage signed, string body) =
            await LoginRememberingAsync(host, client, totp);
        using (signed)
        {
            Assert.False(prompt.TryGetProperty("rememberFactorOffered", out _));
            Assert.DoesNotContain(
                "rememberedFactor",
                body,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task AHostWithoutTheOptionAnswersAsBefore()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer, remembered: false);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        (JsonElement prompt, HttpResponseMessage signed, string body) =
            await LoginRememberingAsync(host, client, totp);
        using (signed)
        {
            Assert.False(prompt.TryGetProperty("rememberFactorOffered", out _));
            Assert.DoesNotContain(
                signed.Headers.TryGetValues(
                    "Set-Cookie",
                    out IEnumerable<string>? all
                )
                    ? all
                    : [],
                value => value.StartsWith(Cookie, StringComparison.Ordinal)
            );
            Assert.DoesNotContain(
                "rememberedFactor",
                body,
                StringComparison.Ordinal
            );
        }
        // /state: the access member is as it was, with no relaxation members.
        JsonElement state = await StateAsync(client);
        JsonElement access = state.GetProperty("access");
        Assert.False(access.TryGetProperty("rememberedFactor", out _));
        Assert.False(access.TryGetProperty("relaxations", out _));
    }

    [Fact]
    public async Task TheStateReportsTheRememberedFactorAndTheRelaxationsWithoutAnyNetwork()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, string body) =
            await LoginRememberingAsync(host, client, totp);
        first.Dispose();
        using var json = JsonDocument.Parse(body);
        string token = json
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor")
            .GetProperty("token")
            .GetString()!;
        client.Remember(json.RootElement.GetProperty("value"));

        // This session was MFA, no grant presented: not active, but the
        // address would allow one.
        JsonElement before = (await StateAsync(client)).GetProperty("access");
        Assert.False(
            before
                .GetProperty("rememberedFactor")
                .GetProperty("active")
                .GetBoolean()
        );
        Assert.Equal(
            ["rememberedFactor"],
            before
                .GetProperty("relaxations")
                .EnumerateArray()
                .Select(v => v.GetString()!)
        );
        // Presenting the grant makes it active, with its expiry.
        client.Headers[Header] = token;
        (JsonElement presented, string text) = await StateWithTextAsync(client);
        JsonElement remembered = presented
            .GetProperty("access")
            .GetProperty("rememberedFactor");
        Assert.True(remembered.GetProperty("active").GetBoolean());
        Assert.Equal(
            JsonValueKind.String,
            remembered.GetProperty("expiresAt").ValueKind
        );
        Assert.DoesNotContain("198.51.100", text, StringComparison.Ordinal);
        Assert.DoesNotContain(token, text, StringComparison.Ordinal);
        // Outside the zone no relaxation would apply.
        peer.Address = Outside;
        JsonElement outside = (await StateAsync(client)).GetProperty("access");
        Assert.Empty(outside.GetProperty("relaxations").EnumerateArray());
    }

    [Fact]
    public async Task TheStateShowsNoRememberedFactorOnceTheGrantOfTheSessionIsRevoked()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient issuing = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, string body) =
            await LoginRememberingAsync(host, issuing, totp);
        first.Dispose();
        using var json = JsonDocument.Parse(body);
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        client.Headers[Header] = json
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor")
            .GetProperty("token")
            .GetString()!;
        client.Remember(await LoginHost.ValueAsync(await client.LoginAsync()));
        client.Headers.Remove(Header);
        Assert.True(await ActiveAsync(client));

        await host
            .App.Services.GetRequiredService<IRememberedFactorStore>()
            .RevokeAllAsync(host.F.Subject, host.F.Clock.GetUtcNow());

        JsonElement remembered = (await StateAsync(client))
            .GetProperty("access")
            .GetProperty("rememberedFactor");
        Assert.False(remembered.GetProperty("active").GetBoolean());
        Assert.False(remembered.TryGetProperty("scope", out _));
    }

    [Fact]
    public async Task TheStateAdvertisesNoRelaxationWithTheHostsOwnEvaluator()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer, more: services =>
            services.AddScoped<IAccessPolicyEvaluator, AllowEverything>()
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        // A login never offers a grant there, so the state never says one
        // would apply.
        Assert.False(prompt.TryGetProperty("rememberFactorOffered", out _));
        client.Remember(
            await LoginHost.ValueAsync(
                await client.SecondFactorAsync(
                    "totp",
                    prompt.GetProperty("continuation").GetString()!,
                    host.Code(totp),
                    InteractiveSessionService.NewRequestId()
                )
            )
        );

        Assert.Empty(
            (await StateAsync(client))
                .GetProperty("access")
                .GetProperty("relaxations")
                .EnumerateArray()
        );
    }

    [Fact]
    public async Task ARememberedSessionKeepsItsMarkerThroughARefresh()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient issuing = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, string body) =
            await LoginRememberingAsync(host, issuing, totp);
        first.Dispose();
        using var json = JsonDocument.Parse(body);
        string token = json
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor")
            .GetProperty("token")
            .GetString()!;
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        client.Headers[Header] = token;
        JsonElement signedIn = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        client.Remember(signedIn);
        // No header from here: only the marker of the session says active.
        client.Headers.Remove(Header);
        Assert.True(await ActiveAsync(client));

        host.F.Clock.Advance(TimeSpan.FromMinutes(1));
        await client.RefreshedAsync();

        Assert.True(await ActiveAsync(client));
    }

    [Fact]
    public async Task AHostWithTheOptionAllowsTheHeaderInTheCorsPreflight()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);

        using var request = new HttpRequestMessage(
            HttpMethod.Options,
            LoginHost.Origin + Identity + "/remembered-factors"
        );
        request.Headers.Add("Origin", LoginHost.Origin);
        request.Headers.Add("Access-Control-Request-Method", "DELETE");
        request.Headers.Add("Access-Control-Request-Headers", Header);
        using HttpResponseMessage response = await host.Client.SendAsync(
            request
        );

        string headers = string.Join(
            ',',
            response.Headers.GetValues("Access-Control-Allow-Headers")
        );
        Assert.Contains(Header, headers, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(Inside, "zone")]
    [InlineData(Outside, "anyNetwork")]
    public async Task TheScopeOfTheOfferAndOfTheStateNamesWhatAGrantCovers(
        string address,
        string scope
    )
    {
        AccessPeer peer = new() { Address = address };
        await using LoginHost host = await StartAsync(peer, access: options =>
        {
            options.RememberedFactor!.AnyNetwork = true;
            options.RememberedFactor.AcknowledgeAnyNetworkLogin = true;
        });
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        (JsonElement prompt, HttpResponseMessage signed, string body) =
            await LoginRememberingAsync(host, client, totp);
        signed.Dispose();
        using var json = JsonDocument.Parse(body);
        string token = json
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor")
            .GetProperty("token")
            .GetString()!;
        client.Remember(json.RootElement.GetProperty("value"));
        client.Headers[Header] = token;

        Assert.Equal(
            scope,
            prompt.GetProperty("rememberFactorScope").GetString()
        );
        JsonElement remembered = (await StateAsync(client))
            .GetProperty("access")
            .GetProperty("rememberedFactor");
        Assert.Equal(scope, remembered.GetProperty("scope").GetString());
        // From any other address a network-free grant still signs in, and a
        // zone-bound one asks the second factor.
        peer.Address = "192.0.2.77";
        LoginClient other = await host.ClientAsync(SessionProfile.Native);
        other.Headers[Header] = token;
        JsonElement login = await LoginHost.ValueAsync(
            await other.LoginAsync()
        );
        Assert.Equal(
            scope == "anyNetwork" ? "signedIn" : "secondFactorRequired",
            login.GetProperty("status").GetString()
        );
    }

    // A decoy's password never verifies, so a decoy never reaches the
    // second-factor answer that carries the offer: with ExcludedRoles set or
    // not, it answers as a wrong password of a real account.
    [Fact]
    public async Task ADecoyNeverReachesTheOfferAndAnswersAsAWrongPassword()
    {
        AccessPeer peer = new() { Address = Inside };
        var catalog = new FakeDecoyCatalog();
        await using LoginHost host = await StartAsync(
            peer,
            access: options =>
                options.RememberedFactor!.ExcludedRoles = ["vip"],
            more: services => services.AddSingleton<IDecoyCatalog>(catalog)
        );
        await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        using HttpResponseMessage wrong = await client.LoginAsync(
            password: "not the password at all"
        );
        string wrongCode = (
            await LoginHost.ErrorAsync(wrong, HttpStatusCode.BadRequest)
        )
            .GetProperty("code")
            .GetString()!;
        catalog.AddAccount(host.F.Subject, LoginHostDefaults.Login);

        using HttpResponseMessage decoy = await client.LoginAsync();

        string body = await decoy.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.BadRequest, decoy.StatusCode);
        Assert.Contains(wrongCode, body, StringComparison.Ordinal);
        Assert.DoesNotContain("rememberFactor", body, StringComparison.Ordinal);
    }

    // ---- DELETE /remembered-factors ---------------------------------------

    [Fact]
    public async Task ForgettingThisDeviceRevokesOnlyTheGrantItPresentsAndExpiresTheCookie()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient laptop = await host.ClientAsync(SessionProfile.Browser);
        LoginClient phone = await host.ClientAsync(SessionProfile.Browser);
        (_, HttpResponseMessage one, string oneBody) =
            await LoginRememberingAsync(host, laptop, totp, keep: true);
        one.Dispose();
        host.F.Clock.Advance(TimeSpan.FromSeconds(31));
        (_, HttpResponseMessage two, _) = await LoginRememberingAsync(
            host,
            phone,
            totp,
            keep: true
        );
        two.Dispose();
        string phoneSecret = phone.Cookies[Cookie];

        using HttpResponseMessage forget = await laptop.DeleteAsync(
            Identity + "/remembered-factors"
        );

        JsonElement value = await LoginHost.ValueAsync(forget);
        Assert.Equal(1, value.GetProperty("revoked").GetInt32());
        string cleared = Assert.Single(
            forget.Headers.GetValues("Set-Cookie"),
            header => header.StartsWith(Cookie + "=", StringComparison.Ordinal)
        );
        Assert.Contains(
            "expires=",
            cleared,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.False(laptop.Cookies.ContainsKey(Cookie));
        // The laptop asks for its factor again, the phone does not.
        JsonElement laptopLogin = await LoginHost.ValueAsync(
            await laptop.LoginAsync()
        );
        Assert.Equal(
            "secondFactorRequired",
            laptopLogin.GetProperty("status").GetString()
        );
        Assert.Equal(phoneSecret, phone.Cookies[Cookie]);
        JsonElement phoneLogin = await LoginHost.ValueAsync(
            await phone.LoginAsync()
        );
        Assert.Equal("signedIn", phoneLogin.GetProperty("status").GetString());
        Assert.NotNull(oneBody);
    }

    [Fact]
    public async Task ForgettingEveryDeviceRevokesAllTheGrantsOfTheUser()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient laptop = await host.ClientAsync(SessionProfile.Browser);
        LoginClient phone = await host.ClientAsync(SessionProfile.Browser);
        (_, HttpResponseMessage one, _) = await LoginRememberingAsync(
            host,
            laptop,
            totp,
            keep: true
        );
        one.Dispose();
        host.F.Clock.Advance(TimeSpan.FromSeconds(31));
        (_, HttpResponseMessage two, _) = await LoginRememberingAsync(
            host,
            phone,
            totp,
            keep: true
        );
        two.Dispose();

        using HttpResponseMessage forget = await laptop.DeleteAsync(
            Identity + "/remembered-factors/all"
        );

        Assert.Equal(
            2,
            (await LoginHost.ValueAsync(forget))
                .GetProperty("revoked")
                .GetInt32()
        );
        JsonElement phoneLogin = await LoginHost.ValueAsync(
            await phone.LoginAsync()
        );
        Assert.Equal(
            "secondFactorRequired",
            phoneLogin.GetProperty("status").GetString()
        );
    }

    // ---- Revoking every session ---------------------------------------------

    [Fact]
    public async Task RevokingEverySessionRevokesEveryRememberedFactorOfTheUser()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        (LoginClient laptop, LoginClient phone) = await TwoRememberedAsync(
            host,
            totp
        );

        using (
            HttpResponseMessage all = await laptop.PostAsync(
                "/auth/session/browser/revoke-all",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, all.StatusCode);
        }

        await AssertForgottenAsync(host, phone);
    }

    [Fact]
    public async Task InvalidatingTheSubjectRevokesEveryRememberedFactorOfTheUser()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        (_, LoginClient phone) = await TwoRememberedAsync(host, totp);

        await using (
            AsyncServiceScope scope = host.App.Services.CreateAsyncScope()
        )
        {
            await scope
                .ServiceProvider.GetRequiredService<InteractiveSessionService>()
                .InvalidateSubjectAsync(host.F.Subject, Guid.NewGuid());
        }

        await AssertForgottenAsync(host, phone);
    }

    // ---- Revoking the other sessions ---------------------------------------

    [Fact]
    public async Task RevokingTheOtherSessionsKeepsOnlyTheGrantOfTheAskingDevice()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        (LoginClient laptop, LoginClient phone) = await TwoRememberedAsync(
            host,
            totp
        );

        using (
            HttpResponseMessage others = await laptop.PostAsync(
                "/auth/session/browser/revoke-others",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, others.StatusCode);
        }

        // The phone asks for its factor again; the laptop's grant stays.
        Assert.True(phone.Cookies.ContainsKey(Cookie));
        await phone.BeginAsync();
        Assert.Equal(
            "secondFactorRequired",
            (await LoginHost.ValueAsync(await phone.LoginAsync()))
                .GetProperty("status")
                .GetString()
        );
        await using (PasswordContext context = host.F.Factory.CreateDbContext())
        {
            Assert.Equal(
                1,
                await context
                    .Set<RememberedFactorRecord>()
                    .CountAsync(row => row.RevokedUtcTicks == null)
            );
            string change = await context
                .Set<AuthenticationAuditAccessRecord>()
                .Where(row => row.Kind == "remembered-revoked")
                .Select(row => row.Change!)
                .SingleAsync();
            Assert.Contains(
                "\"count\":\"1\"",
                change,
                StringComparison.Ordinal
            );
        }
        await laptop.BeginAsync();
        Assert.Equal(
            "signedIn",
            (await LoginHost.ValueAsync(await laptop.LoginAsync()))
                .GetProperty("status")
                .GetString()
        );
    }

    [Fact]
    public async Task RevokingTheOtherSessionsFromADeviceWithNoGrantRevokesThemAll()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        (_, LoginClient phone) = await TwoRememberedAsync(host, totp);
        LoginClient desk = await host.ClientAsync(SessionProfile.Native);
        host.F.Clock.Advance(TimeSpan.FromSeconds(31));
        JsonElement prompt = await LoginHost.ValueAsync(
            await desk.LoginAsync()
        );
        desk.Remember(
            await LoginHost.ValueAsync(
                await desk.SecondFactorAsync(
                    "totp",
                    prompt.GetProperty("continuation").GetString()!,
                    host.Code(totp),
                    InteractiveSessionService.NewRequestId()
                )
            )
        );

        using (
            HttpResponseMessage others = await desk.PostAsync(
                "/auth/session/native/revoke-others",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, others.StatusCode);
        }

        await AssertForgottenAsync(host, phone);
    }

    // ---- A remembered proof at the session /login ---------------------------

    [Fact]
    public async Task ARememberedProofRedeemedAtTheSessionLoginKeepsTheMarkerAndEndsWithItsGrant()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(
            peer,
            access: options =>
                options.RememberedFactor!.Lifetime = TimeSpan.FromHours(1),
            map: app => app.MapPost("/fixture/remembered", MintRememberedAsync)
        );
        string totp = await host.SeedFactorsAsync();
        LoginClient issuing = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, string body) =
            await LoginRememberingAsync(host, issuing, totp);
        first.Dispose();
        using var issued = JsonDocument.Parse(body);
        JsonElement grant = issued
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor");
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        string proof;
        using (
            HttpResponseMessage minted = await client.PostAsync(
                "/fixture/remembered?token="
                    + grant.GetProperty("token").GetString(),
                new { }
            )
        )
        {
            using var json = JsonDocument.Parse(
                await minted.Content.ReadAsStringAsync()
            );
            proof = json.RootElement.GetProperty("token").GetString()!;
        }

        using HttpResponseMessage login = await client.PostAsync(
            "/auth/session/native/login",
            new
            {
                userId = host.F.Subject.UserId.ToString(),
                proof,
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        string text = await login.Content.ReadAsStringAsync();
        Assert.True(login.IsSuccessStatusCode, text);
        using var signed = JsonDocument.Parse(text);
        client.Remember(signed.RootElement.Clone());

        // The session lives no longer than the grant, and the state knows
        // it for one the grant admitted (the client presents no grant).
        Assert.Equal(
            grant.GetProperty("expiresAt").GetDateTimeOffset(),
            signed
                .RootElement.GetProperty("session")
                .GetProperty("absoluteExpiresAt")
                .GetDateTimeOffset()
        );
        Assert.True(await ActiveAsync(client));
    }

    [Fact]
    public async Task ADeviceWithNoGrantRevokesNothingAndAnswersTheSameShape()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient laptop = await host.ClientAsync(SessionProfile.Browser);
        LoginClient stranger = await host.ClientAsync(SessionProfile.Browser);
        (_, HttpResponseMessage one, _) = await LoginRememberingAsync(
            host,
            laptop,
            totp,
            keep: true
        );
        one.Dispose();
        host.F.Clock.Advance(TimeSpan.FromSeconds(31));
        // A fresh MFA session of the same user on a device with no cookie.
        JsonElement prompt = await LoginHost.ValueAsync(
            await stranger.LoginAsync()
        );
        JsonElement signed = await LoginHost.ValueAsync(
            await stranger.SecondFactorAsync(
                "totp",
                prompt.GetProperty("continuation").GetString()!,
                host.Code(totp),
                InteractiveSessionService.NewRequestId()
            )
        );
        stranger.Remember(signed);

        using HttpResponseMessage forget = await stranger.DeleteAsync(
            Identity + "/remembered-factors"
        );

        Assert.Equal(
            0,
            (await LoginHost.ValueAsync(forget))
                .GetProperty("revoked")
                .GetInt32()
        );
        JsonElement laptopLogin = await LoginHost.ValueAsync(
            await laptop.LoginAsync()
        );
        Assert.Equal("signedIn", laptopLogin.GetProperty("status").GetString());
    }

    [Theory]
    [InlineData("/remembered-factors/all", false)]
    [InlineData("/remembered-factors", true)]
    public async Task ARememberedSessionMustProveALiveFactorBeforeItForgetsEveryDevice(
        string route,
        bool forgets
    )
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer);
        string totp = await host.SeedFactorsAsync();
        LoginClient issuing = await host.ClientAsync(SessionProfile.Native);
        (_, HttpResponseMessage first, string body) =
            await LoginRememberingAsync(host, issuing, totp);
        first.Dispose();
        using var json = JsonDocument.Parse(body);
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        client.Headers[Header] = json
            .RootElement.GetProperty("value")
            .GetProperty("rememberedFactor")
            .GetProperty("token")
            .GetString()!;
        // The factor of the grant is older than the five minutes the route
        // allows, whatever the age of the session itself.
        host.F.Clock.Advance(TimeSpan.FromHours(1));
        host.App.Services.GetRequiredService<AccessPolicySnapshot>()
            .ReplaceRuntimeBlocks([], host.F.Clock.GetUtcNow());
        client.Remember(await LoginHost.ValueAsync(await client.LoginAsync()));

        using HttpResponseMessage response = await client.DeleteAsync(
            Identity + route
        );

        // Forgetting the device it presents only removes a privilege, so it
        // asks for no fresh factor.
        if (forgets)
        {
            Assert.Equal(
                1,
                (await LoginHost.ValueAsync(response))
                    .GetProperty("revoked")
                    .GetInt32()
            );
            return;
        }
        JsonElement error = await LoginHost.ErrorAsync(
            response,
            HttpStatusCode.Unauthorized
        );
        Assert.Contains(error.GetProperty("code").GetString(), UnmetAges);
    }

    [Fact]
    public async Task TheRoutesAreMappedWithTheIdentityRoutesWithoutAccessAdministration()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(
            peer,
            access: options => options.AuthorizeHostAdmin = null,
            administer: false
        );
        string totp = await host.SeedFactorsAsync();
        (LoginClient laptop, LoginClient phone) = await TwoRememberedAsync(
            host,
            totp
        );

        using HttpResponseMessage one = await laptop.DeleteAsync(
            Identity + "/remembered-factors"
        );
        using HttpResponseMessage all = await phone.DeleteAsync(
            Identity + "/remembered-factors/all"
        );

        Assert.Equal(
            1,
            (await LoginHost.ValueAsync(one)).GetProperty("revoked").GetInt32()
        );
        Assert.Equal(
            1,
            (await LoginHost.ValueAsync(all)).GetProperty("revoked").GetInt32()
        );
    }

    [Fact]
    public async Task TheRoutesAreNotMappedWithoutTheOption()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer, remembered: false);
        string totp = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        client.Remember(
            await LoginHost.ValueAsync(
                await client.SecondFactorAsync(
                    "totp",
                    prompt.GetProperty("continuation").GetString()!,
                    host.Code(totp),
                    InteractiveSessionService.NewRequestId()
                )
            )
        );

        using HttpResponseMessage response = await client.DeleteAsync(
            Identity + "/remembered-factors"
        );

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    // ---- Support ----------------------------------------------------------

    internal static Task<LoginHost> StartAsync(
        AccessPeer peer,
        bool remembered = true,
        Action<TasselliAccessOptions>? access = null,
        Action<IServiceCollection>? more = null,
        Action<WebApplication>? map = null,
        bool administer = true,
        Action<TasselliIdentityOptions>? identity = null
    ) =>
        LoginHost.StartAsync(
            identity: identity,
            services: collection =>
            {
                collection.AddSingleton<IStartupFilter>(
                    new AccessPeerFilter(peer)
                );
                collection.AddScoped<IAccessPolicyStore, NoAccessStore>();
                collection.AddSingleton<IRememberedFactorStore>(
                    provider => new EfRememberedFactorStore<PasswordContext>(
                        provider.GetRequiredService<
                            IDbContextFactory<PasswordContext>
                        >(),
                        provider.GetRequiredService<IAuthenticationStateProtector>(),
                        time: provider.GetRequiredService<TimeProvider>()
                    )
                );
                more?.Invoke(collection);
                collection.AddTasselliAccess(options =>
                {
                    options.AddressSource = ClientAddressSource.SocketPeer;
                    options.HostZones =
                    [
                        new NetworkZone(
                            "office",
                            "Office",
                            ["198.51.100.0/24"]
                        ),
                    ];
                    options.AuthorizeHostAdmin = (_, _) =>
                        ValueTask.FromResult(false);
                    if (remembered)
                    {
                        options.RememberedFactor = new()
                        {
                            AcknowledgeWeakerLogin = true,
                            Zones = ["office"],
                        };
                    }
                    access?.Invoke(options);
                });
            },
            map: app =>
            {
                if (administer)
                {
                    app.MapTasselliAccess();
                }
                map?.Invoke(app);
            }
        );

    // The password, then the TOTP with the choice to remember. keep: the
    // client's session stays the one it signed in with.
    internal static async Task<(
        JsonElement Prompt,
        HttpResponseMessage Signed,
        string Body
    )> LoginRememberingAsync(
        LoginHost host,
        LoginClient client,
        string totp,
        bool keep = false
    )
    {
        host.F.Clock.Advance(TimeSpan.FromSeconds(31));
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        HttpResponseMessage signed = await client.PostAsync(
            client.Path("/second-factor/totp"),
            new
            {
                continuation = prompt.GetProperty("continuation").GetString(),
                code = host.Code(totp),
                requestId = InteractiveSessionService.NewRequestId(),
                rememberFactor = true,
            }
        );
        string body = await signed.Content.ReadAsStringAsync();
        Assert.True(signed.IsSuccessStatusCode, body);
        using var json = JsonDocument.Parse(body);
        if (keep || client.Profile == "browser")
        {
            client.Remember(json.RootElement.GetProperty("value"));
        }
        return (prompt, signed, body);
    }

    internal static async Task<JsonElement> StateAsync(LoginClient client) =>
        (await StateWithTextAsync(client)).State;

    // A remembered proof as the login flow mints it, for the client that
    // asks: the session /login is the only route it could reach.
    private static async Task<IResult> MintRememberedAsync(
        HttpContext http,
        SessionHttpTransport transport,
        StrongAuthenticationService proofs,
        AuthenticationActorScope scope,
        IRememberedFactorStore store,
        IStrongAuthenticationStore accounts,
        TimeProvider clock
    )
    {
        SessionClient client = transport.ReadClient(
            http,
            SessionProfile.Native
        );
        RememberedFactorGrant grant = (
            await store.FindAsync(
                RememberedFactorAccess.Hash(http.Request.Query["token"]!)
            )
        )!;
        AuthenticationAccount account = (
            await accounts.ReadAsync(grant.Subject, http.RequestAborted)
        )!;
        AuthenticationTicket proof = await scope.RunAsAsync(
            new AuthenticationActor(
                grant.Subject,
                client.Binding,
                clock.GetUtcNow(),
                AuthenticationAssurance.Primary,
                account.SecurityVersion
            ),
            () =>
                proofs.CompleteRememberedLoginAsync(
                    new LoginEpoch(
                        account.SecurityVersion,
                        account.SessionVersion,
                        account.CredentialVersion
                    ),
                    grant,
                    grant.FactorVerifiedAt,
                    http.RequestAborted
                )
        );
        return Results.Ok(new { token = proof.Token });
    }

    // Two browsers of the user, each with its own grant.
    private static async Task<(
        LoginClient Laptop,
        LoginClient Phone
    )> TwoRememberedAsync(LoginHost host, string totp)
    {
        LoginClient laptop = await host.ClientAsync(SessionProfile.Browser);
        LoginClient phone = await host.ClientAsync(SessionProfile.Browser);
        (_, HttpResponseMessage one, _) = await LoginRememberingAsync(
            host,
            laptop,
            totp,
            keep: true
        );
        one.Dispose();
        (_, HttpResponseMessage two, _) = await LoginRememberingAsync(
            host,
            phone,
            totp,
            keep: true
        );
        two.Dispose();
        return (laptop, phone);
    }

    // The grants went with the sessions, in one audited revocation: the
    // phone, which still holds its cookie, asks for its factor again.
    private static async Task AssertForgottenAsync(
        LoginHost host,
        LoginClient phone
    )
    {
        Assert.True(phone.Cookies.ContainsKey(Cookie));
        await phone.BeginAsync();
        JsonElement login = await LoginHost.ValueAsync(
            await phone.LoginAsync()
        );
        Assert.Equal(
            "secondFactorRequired",
            login.GetProperty("status").GetString()
        );
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        Assert.Equal(
            0,
            await context
                .Set<RememberedFactorRecord>()
                .CountAsync(row => row.RevokedUtcTicks == null)
        );
        string change = await context
            .Set<AuthenticationAuditAccessRecord>()
            .Where(row => row.Kind == "remembered-revoked")
            .Select(row => row.Change!)
            .SingleAsync();
        Assert.Contains("\"count\":\"2\"", change, StringComparison.Ordinal);
    }

    private static async Task<(
        JsonElement State,
        string Text
    )> StateWithTextAsync(LoginClient client)
    {
        using HttpResponseMessage response = await client.SendAsync(
            Identity + "/state"
        );
        string text = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, text);
        using var json = JsonDocument.Parse(text);
        return (json.RootElement.GetProperty("value").Clone(), text);
    }

    private static async Task<bool> ActiveAsync(LoginClient client) =>
        (await StateAsync(client))
            .GetProperty("access")
            .GetProperty("rememberedFactor")
            .GetProperty("active")
            .GetBoolean();

    // A host's own evaluator that lets everything through.
    private sealed class AllowEverything : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult(
                new AccessDecision(
                    AccessOutcome.Allow,
                    null,
                    null,
                    AccessReason.None,
                    null
                )
            );
    }
}
