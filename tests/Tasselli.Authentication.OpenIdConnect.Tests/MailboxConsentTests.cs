using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.OpenIdConnect;
using Xunit.Abstractions;

namespace Tasselli.Integrations.Tests;

// What a person who does everything right gets: the request for consent, the
// consent the host saves, and a mailbox that connects again.
public sealed class MailboxConsentTests(ITestOutputHelper output)
{
    private const string Google = MailboxConsentFixture.Google;
    private const string Microsoft = MailboxConsentFixture.Microsoft;
    private const string Id = MailboxConsentFixture.Connection;
    private const string Large =
        "openid profile offline_access User.Read Mail.Send Mail.ReadWrite";
    private const string Small =
        "openid profile offline_access User.Read Mail.Send";
    private const string Gmail =
        "openid email https://www.googleapis.com/auth/gmail.send";

    [Theory]
    [InlineData(Microsoft)]
    [InlineData(Google)]
    public async Task APersonConnectsAMailbox(string provider)
    {
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync(provider);
        f.Request = f.Request with { DatabaseIndex = 2 };
        using var metrics = new FlowMetrics();
        ConsentBrowser browser = f.Browser();
        DateTimeOffset started = f.Clock.Now;
        Uri authorization = await browser.BeginAsync();
        f.Clock.Now += TimeSpan.FromMinutes(1);
        Assert.Equal(
            "finish",
            await browser.ReturnAsync(f.Agree(authorization))
        );
        // The callback used nothing.
        Assert.Empty(f.Provider.Seen);
        Assert.Equal("connected", await browser.FinishAsync());

        bool google = provider == Google;
        MailboxConsent consent = Assert.Single(f.Completion.Consents);
        Assert.Equal(Id, consent.ConnectionId);
        Assert.Equal((short)2, consent.DatabaseIndex);
        Assert.Equal(7, consent.ConnectionRevision);
        Assert.Equal(f.Authority.Actor!.Subject, consent.Subject);
        Assert.Equal(
            new ProviderAccountKey(
                provider,
                google
                    ? MailboxConsentFixture.GoogleIssuer
                    : MailboxConsentFixture.MicrosoftIssuer,
                f.Account
            ),
            consent.Account
        );
        Assert.Equal(
            google ? MailProvider.Gmail : MailProvider.MicrosoftGraph,
            consent.Provider
        );
        Assert.Equal(MailboxConsentFixture.Address, consent.Address);
        Assert.Equal(
            google ? MailboxConsentFixture.Address : f.Account,
            consent.MailboxId
        );
        Assert.Equal(MailCapability.Send, consent.Capabilities);
        Assert.Equal(started, consent.StartedAt);
        MailboxGrant grant = f.Grants.Get(Id, 2)!;
        Assert.Equal(consent.Grant, grant);
        Assert.Equal(f.Clock.Now.UtcTicks, grant.Version);
        Assert.Equal(
            InboxRealtimeGroups.SubjectKey(consent.Subject),
            grant.SubjectKey
        );
        Assert.True(grant.LargeMessages);
        Assert.Equal(f.Clock.Now, grant.RenewedAt);
        Assert.Null(grant.EndedAt);
        MailboxGrantSecret secret = f.Open(grant);
        Assert.Equal("refresh-canary", secret.RevealRefreshToken());
        Assert.Equal(consent.Account, secret.Account);
        Assert.Equal(google ? Gmail : Large, string.Join(' ', secret.Scopes));
        Assert.Equal(
            google
                ? "google-mail-client"
                : "6f1a7c1e-93f5-4a0b-8b0f-7a1c2d3e4f50",
            secret.ClientId
        );

        Assert.Equal(1, f.TokenCalls);
        Assert.Equal(
            google
                ? ["https://oauth2.googleapis.com/token"]
                :
                [
                    "https://login.microsoftonline.com/organizations/oauth2/v2.0/token",
                    "https://graph.microsoft.com/v1.0/me?$select=id,mail",
                ],
            f.Provider.Seen.Select(seen => seen.Uri.AbsoluteUri)
        );
        Assert.Equal(
            google ? null : "Bearer access-canary",
            f.Provider.Seen.Last().Authorization
        );
        Assert.Equal(
            started.AddMinutes(15),
            Assert.Single(f.Intents.Rows).ExpiresAt
        );
        Assert.True(metrics.Has(provider, "begun"));
        Assert.True(metrics.Has(provider, "connected"));
    }

    [Theory]
    [InlineData(Microsoft, true, Large)]
    [InlineData(Microsoft, false, Small)]
    [InlineData(Google, true, Gmail)]
    [InlineData(Google, false, Gmail)]
    public async Task TheProviderIsAskedForWhatTheMailboxNeeds(
        string provider,
        bool large,
        string scopes
    )
    {
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync(provider);
        f.Request = f.Request with { LoginHint = "hint@mail.example.test" };
        if (!large)
        {
            // True is the default of the request.
            f.Request = f.Request with { LargeMessages = false };
        }
        ConsentBrowser browser = f.Browser();
        Uri authorization = await browser.BeginAsync();
        Dictionary<string, string> asked = MailboxConsentFixture.Query(
            authorization
        );
        Assert.Equal(scopes, asked["scope"]);
        Assert.Equal(
            "https://app.example.test/auth/oidc/callback/" + provider,
            asked["redirect_uri"]
        );
        Assert.Equal("code", asked["response_type"]);
        Assert.Equal("S256", asked["code_challenge_method"]);
        Assert.Equal("hint@mail.example.test", asked["login_hint"]);
        Assert.Equal(64, asked["nonce"].Length);
        if (provider == Google)
        {
            Assert.Equal("select_account consent", asked["prompt"]);
            Assert.Equal("offline", asked["access_type"]);
        }
        else
        {
            Assert.Equal("select_account", asked["prompt"]);
            Assert.DoesNotContain("access_type", asked.Keys);
        }
        Assert.DoesNotContain("include_granted_scopes", asked.Keys);
        Assert.DoesNotContain("max_age", asked.Keys);
        // The cookie of the state, and none for the nonce.
        Assert.Single(browser.Cookies);

        await browser.ReturnAsync(f.Agree(authorization));
        Assert.Equal("connected", await browser.FinishAsync());
        MailboxGrant grant = f.Grants.Get(Id)!;
        Assert.Equal(large, grant.LargeMessages);
        Assert.Equal(scopes, string.Join(' ', f.Open(grant).Scopes));
    }

    [Theory]
    [InlineData(Microsoft)]
    [InlineData(Google)]
    public async Task TheSameAccountConnectsAgain(string provider)
    {
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync(provider);
        Assert.Equal("connected", await f.ConnectAsync());
        MailboxGrant first = f.Grants.Get(Id)!;
        // The clock of this node is behind the one that wrote the grant.
        f.Grants.Save(
            first with
            {
                Version = f.Clock.Now.AddMinutes(1).UtcTicks,
                EndedAt = f.Clock.Now,
            }
        );
        f.Request = f.Request with { ConnectionRevision = 8 };

        Assert.Equal("connected", await f.ConnectAsync());
        MailboxGrant second = f.Grants.Get(Id)!;
        Assert.Equal(f.Clock.Now.AddMinutes(1).UtcTicks + 1, second.Version);
        Assert.Null(second.EndedAt);
    }

    [Fact]
    public async Task SmallBecomesLargeAndBackAndARefusalHalfwayKeepsTheConsent()
    {
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync();
        f.Request = f.Request with { LargeMessages = false };
        Assert.Equal("connected", await f.ConnectAsync());
        MailboxGrant small = f.Grants.Get(Id)!;
        Assert.False(small.LargeMessages);

        // The organization refuses the larger permission, at the provider or
        // by leaving it out.
        f.Request = f.Request with
        {
            ConnectionRevision = 8,
            LargeMessages = true,
        };
        ConsentBrowser browser = f.Browser();
        Dictionary<string, string> asked = MailboxConsentFixture.Query(
            await browser.BeginAsync()
        );
        Assert.Equal(
            "denied",
            await browser.ReturnAsync(
                new()
                {
                    ["error"] = "access_denied",
                    ["error_description"] = "canary",
                    ["state"] = asked["state"],
                }
            )
        );
        f.Tokens = answer =>
            answer["scope"] = "openid profile User.Read Mail.Send";
        Assert.Equal("missing-permission", await f.ConnectAsync());
        Assert.Equal(small, f.Grants.Get(Id));

        // A small mailbox connects again with what it had: the same answer
        // is enough.
        f.Request = f.Request with { LargeMessages = false };
        Assert.Equal("connected", await f.ConnectAsync());
        Assert.False(f.Grants.Get(Id)!.LargeMessages);

        f.Tokens = null;
        f.Request = f.Request with
        {
            ConnectionRevision = 9,
            LargeMessages = true,
        };
        Assert.Equal("connected", await f.ConnectAsync());
        Assert.True(f.Grants.Get(Id)!.LargeMessages);
        Assert.Contains("Mail.ReadWrite", f.Open(f.Grants.Get(Id)!).Scopes);

        f.Request = f.Request with
        {
            ConnectionRevision = 10,
            LargeMessages = false,
        };
        Assert.Equal("connected", await f.ConnectAsync());
        Assert.False(f.Grants.Get(Id)!.LargeMessages);
        Assert.DoesNotContain(
            "Mail.ReadWrite",
            f.Open(f.Grants.Get(Id)!).Scopes
        );
    }

    [Theory]
    // Microsoft writes the scopes in any case and with or without the address.
    [InlineData(
        Microsoft,
        "mail.send HTTPS://graph.microsoft.com/user.read https://graph.microsoft.com/Mail.ReadWrite",
        true
    )]
    // One that was not asked for is no error.
    [InlineData(Microsoft, Large + " Calendars.Read", true)]
    // No scope: all those asked for were given.
    [InlineData(Microsoft, null, true)]
    [InlineData(Google, null, true)]
    [InlineData(Microsoft, "", false)]
    [InlineData(Microsoft, "openid User.Read Mail.Send", false)]
    [InlineData(Microsoft, "openid User.Read Mail.ReadWrite", false)]
    [InlineData(Microsoft, "openid Mail.Send Mail.ReadWrite", false)]
    [InlineData(Microsoft, Small + " Mail.ReadWrite.Shared", false)]
    [InlineData(Google, "openid email", false)]
    [InlineData(
        Google,
        "openid https://www.googleapis.com/auth/GMAIL.send",
        false
    )]
    public async Task EveryPermissionOfTheMailboxHasToBeGiven(
        string provider,
        string? scopes,
        bool connects
    )
    {
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync(provider);
        f.Tokens = answer =>
        {
            answer.Remove("scope");
            if (scopes is not null)
            {
                answer["scope"] = scopes;
            }
        };
        Assert.Equal(
            connects ? "connected" : "missing-permission",
            await f.ConnectAsync()
        );
        Assert.Equal(connects, f.Grants.Get(Id) is not null);
        Assert.Equal(1, f.TokenCalls);
    }

    [Theory]
    [InlineData(1_800, 1)]
    [InlineData(4_096, 3)]
    public async Task ALongCodeOfMicrosoftFitsInTheCookies(int code, int most)
    {
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync();
        f.CodeLength = code;
        ConsentBrowser browser = f.Browser();
        await browser.ReturnAsync(f.Agree(await browser.BeginAsync()));
        int[] sizes =
        [
            .. browser.Cookies.Select(cookie =>
                cookie.Key.Length + 1 + cookie.Value.Length
            ),
        ];
        output.WriteLine(
            "code {0}: {1} cookies, {2} bytes: {3}",
            code,
            sizes.Length,
            sizes.Sum(),
            string.Join(", ", sizes)
        );
        // A browser drops a cookie over 4,096 bytes.
        Assert.All(sizes, size => Assert.InRange(size, 1, 4_096));
        // The first one only counts the others when there are several.
        Assert.InRange(sizes.Length, 1, most + 1);
        Assert.Equal("connected", await browser.FinishAsync());
    }

    [Fact]
    public async Task TheLongestFlowFitsInTheHeadersOfAServer()
    {
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync();
        f.CodeLength = 4_096;
        // A character that takes six in the JSON.
        f.Request = f.Request with
        {
            ConnectionId = new string('\u00e8', 200),
        };
        ConsentBrowser browser = f.Browser();
        await browser.ReturnAsync(f.Agree(await browser.BeginAsync()));
        int size = browser.Cookies.Sum(cookie =>
            cookie.Key.Length + 3 + cookie.Value.Length
        );
        output.WriteLine("longest: {0} bytes", size);
        // Kestrel takes 32 KiB for all headers.
        Assert.InRange(size, 1, 16 * 1024);
        Assert.Equal("connected", await browser.FinishAsync());
    }

    [Fact]
    public async Task TheBrowserThatGoesAwayDoesNotLoseTheConsent()
    {
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync(configure: services =>
                services.AddSingleton<IStartupFilter, Leaving>()
            );
        using var gone = new CancellationTokenSource();
        Leaving.Token.Value = gone.Token;
        f.WhileRedeeming = gone.Cancel;
        Assert.Equal("connected", await f.ConnectAsync());
        Assert.True(gone.IsCancellationRequested);
    }

    [Fact]
    public async Task ARenewalAfterTheSaveIsNoFailure()
    {
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync();
        f.Completion.Afterwards = grant =>
            grant with
            {
                Version = grant.Version + 1,
                ProtectedPayload = "another payload",
            };
        Assert.Equal("connected", await f.ConnectAsync());
    }

    [Fact]
    public async Task NoTokenCodeOrAddressIsLogged()
    {
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync(Google);
        f.Request = f.Request with { LoginHint = "hint@mail.example.test" };
        ConsentBrowser browser = f.Browser();
        Dictionary<string, string?> answer = f.Agree(
            await browser.BeginAsync()
        );
        await browser.ReturnAsync(answer);
        Assert.Equal("connected", await browser.FinishAsync());
        // Every kind of failure too.
        f.Completion.Failure = new InvalidOperationException(
            MailboxConsentFixture.Address + " canary"
        );
        Assert.Equal("failed", await f.ConnectAsync());
        f.Tokens = tokens => tokens["id_token"] = "canary";
        Assert.Equal("failed", await f.ConnectAsync());
        browser = f.Browser();
        Dictionary<string, string> asked = MailboxConsentFixture.Query(
            await browser.BeginAsync()
        );
        Assert.Equal(
            "failed",
            await browser.ReturnAsync(
                new()
                {
                    ["error"] = "server_error",
                    ["error_description"] = "canary of the provider",
                    ["state"] = asked["state"],
                    ["iss"] = MailboxConsentFixture.GoogleIssuer,
                }
            )
        );
        Assert.Contains(f.Logs, log =>
            log.Line.EndsWith(
                "callback, server_error.",
                StringComparison.Ordinal
            )
        );
        foreach ((string category, string line) in f.Logs)
        {
            Assert.DoesNotContain("refresh-canary", line);
            Assert.DoesNotContain("access-canary", line);
            // The host logs the address of each request, as for a sign-in.
            if (
                !category.StartsWith(
                    "Microsoft.AspNetCore.Hosting",
                    StringComparison.Ordinal
                )
            )
            {
                Assert.DoesNotContain(answer["code"]!, line);
                Assert.DoesNotContain("canary", line);
                Assert.DoesNotContain("@mail.example.test", line);
            }
        }
    }

    [Fact]
    public async Task ItWorksNextToSignInAndAddsNoDefaultScheme()
    {
        await using MailboxConsentFixture f =
            await MailboxConsentFixture.StartAsync(configure: services =>
                services.AddTasselliOidc(
                    new OidcProvider(
                        "google",
                        OidcProviderProfile.Google,
                        "sign-in-client",
                        MailboxConsentFixture.Origin
                    )
                )
            );
        Assert.Equal("connected", await f.ConnectAsync());

        await using ServiceProvider one = new ServiceCollection()
            .AddLogging()
            .AddTasselliMailboxProviders(
                new OidcProvider(
                    Google,
                    OidcProviderProfile.Google,
                    "client",
                    MailboxConsentFixture.Origin
                )
            )
            .AddTasselliMailboxConsent<ScopedCompletion>()
            .BuildServiceProvider();
        IAuthenticationSchemeProvider schemes =
            one.GetRequiredService<IAuthenticationSchemeProvider>();
        Assert.Null(await schemes.GetDefaultAuthenticateSchemeAsync());
        Assert.Null(await schemes.GetDefaultChallengeSchemeAsync());
        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                one.GetRequiredService<IStartupValidator>().Validate()
            );
        Assert.Contains(
            "needs an IStrongAuthenticationAuthority",
            error.Message
        );
    }

    [Fact]
    public void TheProvidersComeFirstAndTheFlowOnce()
    {
        Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection().AddTasselliMailboxConsent<ScopedCompletion>()
        );
        IServiceCollection services = new ServiceCollection()
            .AddTasselliMailboxProviders(
                new OidcProvider(
                    Google,
                    OidcProviderProfile.Google,
                    "client",
                    MailboxConsentFixture.Origin
                )
            )
            .AddTasselliMailboxConsent<ScopedCompletion>();
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliMailboxConsent<ScopedCompletion>()
        );
    }

    [Fact]
    public async Task WithoutTheRegistrationThereIsNoSchemeAndNoCallback()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthentication();
        // A worker registers the providers alone.
        builder.Services.AddTasselliMailboxProviders(
            new OidcProvider(
                Google,
                OidcProviderProfile.Google,
                "client",
                MailboxConsentFixture.Origin
            )
        );
        await using WebApplication app = builder.Build();
        app.UseAuthentication();
        await app.StartAsync();
        Assert.Empty(
            await app
                .Services.GetRequiredService<IAuthenticationSchemeProvider>()
                .GetAllSchemesAsync()
        );
        await using AsyncServiceScope scope = app.Services.CreateAsyncScope();
        Assert.Null(scope.ServiceProvider.GetService<MailboxConsentFlow>());
        using HttpClient client = app.GetTestClient();
        client.BaseAddress = MailboxConsentFixture.Origin;
        using HttpResponseMessage response = await client.GetAsync(
            "/auth/oidc/callback/" + Google
        );
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    private sealed class Leaving : IStartupFilter
    {
        public static AsyncLocal<CancellationToken> Token { get; } = new();

        public Action<IApplicationBuilder> Configure(
            Action<IApplicationBuilder> next
        ) =>
            app =>
            {
                app.Use(
                    (http, run) =>
                    {
                        if (
                            http.Request.Path == "/finish"
                            && Token.Value.CanBeCanceled
                        )
                        {
                            http.RequestAborted = Token.Value;
                        }
                        return run(http);
                    }
                );
                next(app);
            };
    }
}
