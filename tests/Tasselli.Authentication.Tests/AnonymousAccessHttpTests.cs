using System.Collections.Immutable;
using System.Diagnostics;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Gate position and Manual source blocking: every route without a
// session asks the gate before it reads its body, an account or an attempt
// window, and answers a block in the shape of a wrong credential. The routes
// run over the real stores behind a host whose socket peer the test chooses.
public sealed class AnonymousAccessHttpTests
{
    private const string Blocked = "203.0.113.9";
    private const string Visitor = "198.51.100.7";
    private const string Wrong = "wrong password value";

    private static readonly string[] Names =
    [
        "password",
        "totp",
        "recovery",
        "second-passkey",
        "second-passkey-complete",
        "email-link",
        "email-link-complete",
        "oidc",
        "reset",
        "reset-complete",
        "passkey-begin",
        "passkey-complete",
        "session-login",
        "refresh",
    ];

    // Every route family without a session, on the profiles that map it.
    public static TheoryData<string, SessionProfile> Routes()
    {
        TheoryData<string, SessionProfile> data = [];
        foreach (string route in Names)
        {
            foreach (
                SessionProfile profile in new[]
                {
                    SessionProfile.Browser,
                    SessionProfile.Native,
                }
            )
            {
                // The OIDC finish route is mapped for the browser only.
                if (route == "oidc" && profile == SessionProfile.Native)
                {
                    continue;
                }
                data.Add(route, profile);
            }
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(Routes))]
    public async Task ABlockedSourceGetsTheShapeOfAWrongCredentialBeforeTheBody(
        string route,
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Blocked };
        await using LoginHost host = await StartAsync(peer);
        LoginClient client = await host.ClientAsync(profile);

        using HttpResponseMessage response = await SendAsync(client, route);

        // The body is empty and invalid: an unblocked request answers 400
        // InvalidInput, so a block answered after the body would show it.
        (HttpStatusCode status, string? code) = Expected(route);
        Assert.Equal(status, response.StatusCode);
        Assert.Equal(code, await CodeAsync(response));
    }

    [Theory]
    [InlineData("email-link")]
    [InlineData("reset")]
    public async Task ABlockedSourceWaitsOutThePaddingOfItsRoute(string route)
    {
        AccessPeer peer = new() { Address = Blocked };
        await using LoginHost host = await StartAsync(
            peer,
            padding: TimeSpan.FromMilliseconds(400)
        );
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        var watch = Stopwatch.StartNew();

        using HttpResponseMessage response = await SendAsync(client, route);

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.True(
            watch.Elapsed >= TimeSpan.FromMilliseconds(350),
            watch.Elapsed.ToString()
        );
    }

    [Fact]
    public async Task APasskeyLoginBeginReadsItsBody()
    {
        await using LoginHost host = await StartAsync(
            new AccessPeer { Address = Visitor }
        );
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        // A JSON string is not the empty object the route reads.
        using HttpResponseMessage response = await client.PostAsync(
            "/auth/identity/passkey-login/native/begin",
            "not an object"
        );

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("Authentication.InvalidInput", await CodeAsync(response));
    }

    [Theory]
    [MemberData(nameof(Routes))]
    public async Task AnUnavailablePolicyAnswers503OnEveryRoute(
        string route,
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Visitor, OriginalFor = true };
        await using LoginHost host = await StartAsync(peer);
        LoginClient client = await host.ClientAsync(profile);

        using HttpResponseMessage response = await SendAsync(client, route);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await CodeAsync(response)
        );
    }

    [Theory]
    [MemberData(nameof(Routes))]
    public async Task AnAllowedSourceAndAHostWithoutAccessAnswerTheSame(
        string route,
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Visitor };
        await using LoginHost registered = await StartAsync(peer);
        await using LoginHost plain = await StartAsync(null);
        LoginClient first = await registered.ClientAsync(profile);
        LoginClient second = await plain.ClientAsync(profile);

        if (route == "passkey-begin")
        {
            // No passkey verifier in this host: past the gate the route runs
            // into the service, with or without access.
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                SendAsync(first, route)
            );
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                SendAsync(second, route)
            );
            return;
        }
        using HttpResponseMessage allowed = await SendAsync(first, route);
        using HttpResponseMessage unchanged = await SendAsync(second, route);

        Assert.Equal(unchanged.StatusCode, allowed.StatusCode);
        Assert.Equal(await CodeAsync(unchanged), await CodeAsync(allowed));
        // The route ran past the gate: its answer is not the block shape.
        (HttpStatusCode status, string? code) = Expected(route);
        Assert.False(
            status == allowed.StatusCode && code == await CodeAsync(allowed),
            route
        );
    }

    [Fact]
    public async Task ABlockedPasswordLoginVerifiesNothingAndSpendsNoWindow()
    {
        AccessPeer peer = new() { Address = Blocked };
        await using LoginHost host = await StartAsync(peer);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        // More attempts than the name window admits.
        for (int attempt = 0; attempt < 20; attempt++)
        {
            using HttpResponseMessage blocked = await client.LoginAsync(
                password: Wrong
            );
            Assert.Equal(HttpStatusCode.BadRequest, blocked.StatusCode);
            Assert.Equal(
                "Authentication.InvalidCredentials",
                await CodeAsync(blocked)
            );
        }
        using HttpResponseMessage correct = await client.LoginAsync();
        Assert.Equal(
            "Authentication.InvalidCredentials",
            await CodeAsync(correct)
        );
        Assert.Equal(0, host.F.Hasher.Verifies);

        peer.Address = Visitor;
        using HttpResponseMessage allowed = await client.LoginAsync();
        JsonElement value = await LoginHost.ValueAsync(allowed);
        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        Assert.Equal(1, host.F.Hasher.Verifies);
    }

    [Fact]
    public async Task ABlockedResetRequestIs202AndSendsNothing()
    {
        AccessPeer peer = new() { Address = Blocked };
        await using LoginHost host = await StartAsync(peer);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        using HttpResponseMessage blocked = await client.PostAsync(
            client.ResetPath("/request"),
            new { login = LoginHostDefaults.Login }
        );

        Assert.Equal(HttpStatusCode.Accepted, blocked.StatusCode);
        Assert.Empty(host.R.Mailer.Links);
        peer.Address = Visitor;
        await host.LinkAsync(client);
        Assert.Single(host.R.Mailer.Links);
    }

    [Fact]
    public async Task ABlockedEmailLinkRequestIs202AndSendsNothing()
    {
        AccessPeer peer = new() { Address = Blocked };
        var mailer = new EmailLinkLoginTests.LinkMailer();
        await using LoginHost host = await StartAsync(peer, email: mailer);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        using HttpResponseMessage blocked = await client.PostAsync(
            client.Path("/email-link"),
            new { login = LoginHostDefaults.Login }
        );

        Assert.Equal(HttpStatusCode.Accepted, blocked.StatusCode);
        Assert.Empty(mailer.Links);
        peer.Address = Visitor;
        using HttpResponseMessage allowed = await client.PostAsync(
            client.Path("/email-link"),
            new { login = LoginHostDefaults.Login }
        );
        Assert.Equal(HttpStatusCode.Accepted, allowed.StatusCode);
        Assert.Single(mailer.Links);
    }

    [Fact]
    public async Task ABlockedPasskeyLoginSpendsNoNetworkWindow()
    {
        AccessPeer peer = new() { Address = Blocked };
        await using LoginHost host = await StartAsync(peer);
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        int max = host
            .App.Services.GetRequiredService<
                IOptions<TasselliIdentityOptions>
            >()
            .Value.PasskeyLoginNetworkLimit.Max;

        for (int attempt = 0; attempt <= max; attempt++)
        {
            using HttpResponseMessage blocked = await client.PostAsync(
                "/auth/identity/passkey-login/browser/complete",
                new { }
            );
            Assert.Equal(HttpStatusCode.BadRequest, blocked.StatusCode);
        }

        // The window is whole: the allowed request reaches its body check.
        peer.Address = Visitor;
        using HttpResponseMessage allowed = await client.PostAsync(
            "/auth/identity/passkey-login/browser/complete",
            new { }
        );
        Assert.Equal(HttpStatusCode.BadRequest, allowed.StatusCode);
        Assert.Equal("Authentication.InvalidInput", await CodeAsync(allowed));
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ABlockedRefreshRotatesAndRevokesNothing(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Visitor };
        await using LoginHost host = await StartAsync(peer);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        using (HttpResponseMessage login = await client.LoginAsync())
        {
            client.Remember(await LoginHost.ValueAsync(login));
        }

        peer.Address = Blocked;
        using (HttpResponseMessage blocked = await client.RefreshAsync())
        {
            Assert.Equal(HttpStatusCode.Unauthorized, blocked.StatusCode);
            Assert.Equal(
                "Authentication.InvalidSession",
                await CodeAsync(blocked)
            );
        }

        // The same token still refreshes: nothing rotated, nothing revoked.
        peer.Address = Visitor;
        await client.RefreshedAsync();
    }

    private static (HttpStatusCode Status, string? Code) Expected(
        string route
    ) =>
        route switch
        {
            "password" => (
                HttpStatusCode.BadRequest,
                "Authentication.InvalidCredentials"
            ),
            "email-link" or "reset" => (HttpStatusCode.Accepted, null),
            "passkey-begin" => (
                HttpStatusCode.Forbidden,
                "Authentication.AccessDenied"
            ),
            "session-login" => (
                HttpStatusCode.Unauthorized,
                "Authentication.InvalidProof"
            ),
            "refresh" => (
                HttpStatusCode.Unauthorized,
                "Authentication.InvalidSession"
            ),
            _ => (HttpStatusCode.BadRequest, "Authentication.InvalidProof"),
        };

    // An empty JSON body: invalid for every route that reads one.
    private static Task<HttpResponseMessage> SendAsync(
        LoginClient client,
        string route
    ) =>
        client.PostAsync(
            route switch
            {
                "password" => client.Path("/password"),
                "totp" => client.Path("/second-factor/totp"),
                "recovery" => client.Path("/second-factor/recovery"),
                "second-passkey" => client.Path("/second-factor/passkey"),
                "second-passkey-complete" => client.Path(
                    "/second-factor/passkey/complete"
                ),
                "email-link" => client.Path("/email-link"),
                "email-link-complete" => client.Path("/email-link/complete"),
                "oidc" => "/auth/identity/login/browser/oidc/complete",
                "reset" => client.ResetPath("/request"),
                "reset-complete" => client.ResetPath("/complete"),
                "passkey-begin" => "/auth/identity/passkey-login/"
                    + client.Profile
                    + "/begin",
                "passkey-complete" => "/auth/identity/passkey-login/"
                    + client.Profile
                    + "/complete",
                "session-login" => "/auth/session/" + client.Profile + "/login",
                "refresh" => "/auth/session/" + client.Profile + "/refresh",
                _ => throw new ArgumentOutOfRangeException(nameof(route)),
            },
            new { }
        );

    // The code of an identity envelope or of a session answer.
    private static async Task<string?> CodeAsync(HttpResponseMessage response)
    {
        string text = await response.Content.ReadAsStringAsync();
        using var json = JsonDocument.Parse(text);
        JsonElement root = json.RootElement;
        if (
            root.TryGetProperty("error", out JsonElement error)
            && error.ValueKind == JsonValueKind.Object
        )
        {
            return error.GetProperty("code").GetString();
        }
        return root.TryGetProperty("code", out JsonElement code)
            ? code.GetString()
            : null;
    }

    // The access policy registered on top of the login host when a peer is
    // given; null leaves AddTasselliAccess out.
    private static Task<LoginHost> StartAsync(
        AccessPeer? peer,
        EmailLinkLoginTests.LinkMailer? email = null,
        TimeSpan? padding = null
    ) =>
        LoginHost.StartAsync(
            identity: options =>
            {
                options.LoginMethods |=
                    LoginMethods.Passkey | LoginMethods.ExternalProvider;
                options.LoginMethods |= LoginMethods.EmailLink;
                options.EmailLink.MinimumDuration = padding ?? TimeSpan.Zero;
                options.Password.ResetMinimumDuration = padding
                    ?? TimeSpan.Zero;
            },
            services: collection =>
            {
                collection.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |= StrongAuthenticationMethods.Passkey
                );
                collection.AddSingleton<IEmailLinkLoginMailer>(
                    email ?? new EmailLinkLoginTests.LinkMailer()
                );
                collection.AddSingleton<ILoginProviderLinks, NoLinks>();
                collection.AddTasselliIdentityOidcLogin();
                if (peer is null)
                {
                    return;
                }
                collection.AddSingleton<IStartupFilter>(
                    new AccessPeerFilter(peer)
                );
                collection.AddScoped<IAccessPolicyStore, NoAccessStore>();
                collection.AddTasselliAccess(options =>
                {
                    options.AddressSource = ClientAddressSource.SocketPeer;
                    options.StandingBlocks =
                    [
                        new StandingBlock(
                            "anonymous-routes",
                            "test",
                            ["203.0.113.0/24"]
                        ),
                    ];
                });
            },
            reset: true
        );

    private sealed class NoLinks : ILoginProviderLinks
    {
        public Task<ImmutableArray<string>> ListLinkedProvidersAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult(ImmutableArray<string>.Empty);

        public Task<AccountResolution?> ResolveAsync(
            OidcExternalIdentity identity,
            CancellationToken cancellationToken
        ) => Task.FromResult<AccountResolution?>(null);
    }
}
