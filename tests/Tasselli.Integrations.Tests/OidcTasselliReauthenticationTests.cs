using System.Collections.Immutable;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// Built-in provider reauthentication: a provider-only user proves the first
// factor again at the provider and gets a Primary step-up proof, so a factor
// enrollment raises the session to MultiFactor.
public sealed class OidcTasselliReauthenticationTests
{
    private const string Identity = "/auth/identity";
    private const string StepUpHeader = "X-Tasselli-Step-Up";
    private const string HandoffCookie = "__Host-tasselli-reauthentication";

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

        public static async Task<Harness> StartAsync(
            bool reauthentication = true,
            bool productAuthority = false,
            TimeSpan? stepUpMaximumAge = null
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
                });
                harness.Links = new(harness.Host.F.Subject);
                await harness.StartOidcAsync(
                    reauthentication,
                    productAuthority
                );
                return harness;
            }
            catch
            {
                await harness.DisposeAsync();
                throw;
            }
        }

        // A session through Tasselli OIDC login, with no password.
        public async Task<Browser> SignedInAsync()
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
            Assert.Equal(
                "signedIn",
                signedIn.GetProperty("status").GetString()
            );
            browser.Record(signedIn);
            return browser;
        }

        public Task<HttpResponseMessage> BeginResponseAsync(Browser browser) =>
            browser.PostAsync(
                Identity + "/reauthentication/external/test-provider/begin",
                new { returnPath = "/settings" },
                record: false
            );

        public async Task<OidcBrowserStart> BeginAsync(Browser browser)
        {
            using HttpResponseMessage begin = await BeginResponseAsync(browser);
            JsonElement value = await LoginHost.ValueAsync(begin);
            return ProviderStart(
                begin,
                new Uri(value.GetProperty("authorizationUrl").GetString()!)
            );
        }

        // Begin, the provider and the callback with only the provider's
        // cookies; the handoff cookie the callback sets goes to the browser.
        public async Task<HttpResponseMessage> ReauthenticateAsync(
            Browser browser
        )
        {
            OidcBrowserStart start = await BeginAsync(browser);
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

        private static OidcBrowserStart ProviderStart(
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
            bool productAuthority
        )
        {
            LoginHost host = Host;
            Links links = Links;
            Oidc = await OidcFixture.StartAsync(
                reauthentication: reauthentication,
                registerAuthority: productAuthority,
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
                    services.AddSingleton<ILoginProviderLinks>(links);
                    services.AddTasselliIdentityOidcLogin();
                    services.AddTasselliIdentityOidcReauthentication(
                        (http, providerId, context) =>
                            http
                                .RequestServices.GetRequiredService<OidcLoginBridge>()
                                .BeginAsync(
                                    http,
                                    providerId == fixture.Provider.Id
                                        ? fixture.Provider
                                        : throw new InvalidOperationException(),
                                    context
                                )
                    );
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
            Task.FromResult<LoginProviderLink?>(
                Linked && linked == subject && providerId == "test-provider"
                    ? new(Issuer(), ExternalSubject)
                    : null
            );
    }

    // A browser on the provider's public origin: its session cookies and CSRF
    // token. Provider cookies stay with the callback.
    private sealed class Browser(HttpClient http, string origin)
    {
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
                request.Headers.Add("Origin", origin);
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
}
