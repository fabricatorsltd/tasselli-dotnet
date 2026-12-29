using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The real stores and the Tasselli defaults behind a TestServer. Account,
// session, password, limiter and continuation tables share one database.
internal sealed class LoginHost : IAsyncDisposable
{
    public const string Origin = "https://example.test";

    private readonly Action<TasselliIdentityOptions>? _identity;
    private readonly Action<IServiceCollection>? _services;
    private readonly bool _reset;
    private readonly Action<WebApplication>? _map;
    private readonly bool _identityRoutes;

    public ResetFixture R { get; } = new();
    public PasswordFixture F => R.F;
    public LoginResolver Resolver { get; } = new();
    public IdentityFactsSource Facts { get; } = new();
    public WebApplication App { get; private set; } = null!;
    public HttpClient Client { get; private set; } = null!;

    // The socket peer of every request.
    public string Peer { get; set; } = "192.0.2.45";

    private LoginHost(
        Action<TasselliIdentityOptions>? identity,
        Action<IServiceCollection>? services,
        bool reset,
        Action<WebApplication>? map = null,
        bool identityRoutes = true
    )
    {
        _identity = identity;
        _services = services;
        _reset = reset;
        _map = map;
        _identityRoutes = identityRoutes;
    }

    // identityRoutes false leaves MapTasselliIdentity out: the login and
    // session routes alone.
    public static Task<LoginHost> StartAsync(
        Action<TasselliIdentityOptions>? identity = null,
        Action<IServiceCollection>? services = null,
        bool reset = false,
        Action<WebApplication>? map = null,
        bool identityRoutes = true
    ) => StartCoreAsync(new(identity, services, reset, map, identityRoutes));

    // The stores and services without an app, for a host built elsewhere
    // (the OIDC fixture's product app); AddServices registers them.
    public static async Task<LoginHost> PrepareAsync(
        Action<TasselliIdentityOptions>? identity = null,
        Action<IServiceCollection>? services = null
    )
    {
        var host = new LoginHost(identity, services, false);
        await host.R.InitializeAsync();
        return host;
    }

    public void AddServices(IServiceCollection services)
    {
        AuthenticationSubject[] subjects =
        [
            F.Subject,
            new("cloud", TestUserIds.Of("user-2")),
            new("cloud", TestUserIds.Of("user-3")),
            new("cloud", TestUserIds.Of("user-4")),
            new("cloud", TestUserIds.Of("user-5")),
        ];
        foreach (AuthenticationSubject subject in subjects)
        {
            Facts.Principals[subject] = new(subject, []);
        }
        Resolver.Add(LoginHostDefaults.Login, F.Subject);
        services.AddSingleton<TimeProvider>(F.Clock);
        services.AddSingleton<IDbContextFactory<PasswordContext>>(F.Factory);
        services.AddSingleton(F.StateProtector);
        services.AddSingleton<IPasswordHasher>(F.Hasher);
        services.AddSingleton<IAuthenticationAccountResolver>(Resolver);
        services.AddSingleton<IAuthenticationFactsSource>(Facts);
        services.AddStrongAuthentication(options =>
        {
            options.Authority = "cloud";
            options.Issuer = "Test";
            options.Methods =
                StrongAuthenticationMethods.Primary
                | StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery;
        });
        services.AddStrongAuthenticationStore<PasswordContext>();
        services.AddTasselliActionLimiter<PasswordContext>(options =>
            options.PartitionKey = [
                .. Enumerable.Range(1, 32).Select(i => (byte)i),
            ]
        );
        services.AddTasselliPasswordStore<PasswordContext>();
        ResetFixture.AddResetServices(services, R.Intents, R.Mailer);
        services.AddAuthentication(InteractiveSessionDefaults.Scheme);
        services.AddAuthorization();
        services.AddTasselliSessionHttp(options =>
        {
            options.BrowserOrigins = [Origin];
            options.NativeClients =
            [
                new(
                    "ios",
                    NativePlatform.Ios,
                    "TEAM123456.com.example.ios",
                    [],
                    ["capacitor://localhost"]
                ),
            ];
        });
        _services?.Invoke(services);
        services.AddTasselliIdentity(options =>
        {
            options.Password.DummyHash = PasswordFixture.DummyHash;
            options.Password.ResetEnabled = _reset;
            options.Password.ResetMinimumDuration = TimeSpan.Zero;
            _identity?.Invoke(options);
        });
    }

    public Task SeedAsync(AuthenticationSubject? subject = null) =>
        F.SeedAsync(subject);

    // A password, a TOTP and a recovery code for the subject; returns the secret.
    public async Task<string> SeedFactorsAsync(
        AuthenticationSubject? subject = null
    )
    {
        subject ??= F.Subject;
        await F.SeedAsync(subject);
        AuthenticationAccount account = await F.AccountAsync(subject);
        string secret = Totp.CreateSecret();
        Assert.True(
            await F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = new(
                            "totp",
                            "Authenticator",
                            secret,
                            0,
                            F.Clock.GetUtcNow()
                        ),
                        RecoveryHashes =
                        [
                            AuthenticationRules.Hash(
                                "0123456789ABCDEF0123456789ABCDEF"
                            ),
                        ],
                    },
                    account.Version,
                    null,
                    F.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        return secret;
    }

    // Requests a reset link for the default login and returns its token.
    public async Task<string> LinkAsync(LoginClient client)
    {
        int before = R.Mailer.Links.Count;
        using HttpResponseMessage response = await client.PostAsync(
            client.ResetPath("/request"),
            new { login = LoginHostDefaults.Login }
        );
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal(before + 1, R.Mailer.Links.Count);
        return R.Mailer.Links.Last().Token;
    }

    public string Code(string secret, int stepOffset = 0) =>
        Totp.Compute(
            secret,
            F.Clock.GetUtcNow().ToUnixTimeSeconds() / 30 + stepOffset
        );

    public async Task<LoginClient> ClientAsync(
        SessionProfile profile,
        string clientId = "ios"
    )
    {
        var client = new LoginClient(this, profile, clientId);
        await client.BeginAsync();
        return client;
    }

    public async Task<HttpResponseMessage> SendAsync(
        string path,
        object? body,
        string? binding,
        string? access,
        string? cookie,
        bool origin,
        string? csrf,
        HttpMethod? method = null,
        IReadOnlyDictionary<string, string>? headers = null
    )
    {
        using var request = new HttpRequestMessage(
            method ?? (body is null ? HttpMethod.Get : HttpMethod.Post),
            Origin + path
        );
        if (body is not null)
        {
            request.Content = JsonContent.Create(body);
        }
        if (binding is not null)
        {
            request.Headers.Add(SessionHttpTransport.BindingHeader, binding);
        }
        if (access is not null)
        {
            request.Headers.Authorization = new("Bearer", access);
        }
        if (cookie is not null)
        {
            request.Headers.Add("Cookie", cookie);
        }
        if (origin)
        {
            request.Headers.Add("Origin", Origin);
        }
        if (!string.IsNullOrEmpty(csrf))
        {
            request.Headers.Add(SessionHttpTransport.CsrfHeader, csrf);
        }
        foreach (
            (string name, string value) in headers
                ?? new Dictionary<string, string>()
        )
        {
            request.Headers.Add(name, value);
        }
        return await Client.SendAsync(request);
    }

    public static async Task<JsonElement> ValueAsync(
        HttpResponseMessage response
    )
    {
        string body = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, body);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var json = JsonDocument.Parse(body);
        Assert.True(json.RootElement.GetProperty("isSuccess").GetBoolean());
        return json.RootElement.GetProperty("value").Clone();
    }

    public static async Task<JsonElement> ErrorAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    )
    {
        string body = await response.Content.ReadAsStringAsync();
        Assert.True(status == response.StatusCode, body);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var json = JsonDocument.Parse(body);
        Assert.False(json.RootElement.GetProperty("isSuccess").GetBoolean());
        return json.RootElement.GetProperty("error").Clone();
    }

    public async ValueTask DisposeAsync()
    {
        Client?.Dispose();
        if (App is not null)
        {
            await App.DisposeAsync();
        }
        await R.DisposeAsync();
    }

    private static async Task<LoginHost> StartCoreAsync(LoginHost host)
    {
        await host.R.InitializeAsync();
        await host.BuildAsync();
        return host;
    }

    private async Task BuildAsync()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        AddServices(builder.Services);
        App = builder.Build();
        App.UseRouting();
        App.Use(
            async (http, next) =>
            {
                http.Connection.RemoteIpAddress = System.Net.IPAddress.Parse(
                    Peer
                );
                await next(http);
            }
        );
        App.UseCors();
        App.UseAuthentication();
        App.UseAuthorization();
        App.MapTasselliSessions();
        if (_identityRoutes)
        {
            App.MapTasselliIdentity();
        }
        App.MapTasselliLogin();
        App.MapTasselliPasswordRoutes();
        _map?.Invoke(App);
        await App.StartAsync();
        Client = App.GetTestClient();
        Client.BaseAddress = new Uri(Origin);
    }
}

internal static class LoginHostDefaults
{
    public const string Login = "alice@example.com";
}

// ResolveLoginAsync and ResolveSubjectAsync with blocked accounts.
internal sealed class LoginResolver : IAuthenticationAccountResolver
{
    private readonly ConcurrentDictionary<
        string,
        (AuthenticationSubject Subject, string? Blocked, string? Address)
    > _logins = new(StringComparer.OrdinalIgnoreCase);

    // Runs once, after the next ResolveLoginAsync took its answer.
    public Action? Resolved { get; set; }

    public void Add(
        string login,
        AuthenticationSubject subject,
        string? blockedReason = null,
        string? address = null
    ) => _logins[login] = (subject, blockedReason, address);

    public void Remove(string login) => _logins.TryRemove(login, out _);

    public Task<AuthenticationSubject?> FindByLoginAsync(
        string login,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            _logins.TryGetValue(
                login,
                out (
                    AuthenticationSubject Subject,
                    string? Blocked,
                    string? Address
                ) entry
            ) && entry.Blocked is null
                ? entry.Subject
                : null
        );

    public Task<AccountResolution?> ResolveLoginAsync(
        string login,
        CancellationToken cancellationToken
    )
    {
        AccountResolution? answer = _logins.TryGetValue(
            login,
            out (
                AuthenticationSubject Subject,
                string? Blocked,
                string? Address
            ) entry
        )
            ? new AccountResolution(
                entry.Subject,
                entry.Blocked is null
                    ? AccountResolutionStatus.Active
                    : AccountResolutionStatus.Blocked
            )
            {
                Reason = entry.Blocked,
                Address = entry.Address,
            }
            : null;
        Action? resolved = Resolved;
        Resolved = null;
        resolved?.Invoke();
        return Task.FromResult(answer);
    }

    public Task<AccountResolution?> ResolveSubjectAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        string? blocked = _logins
            .Values.Where(entry => entry.Subject == subject)
            .Select(entry => entry.Blocked)
            .FirstOrDefault(reason => reason is not null);
        return Task.FromResult<AccountResolution?>(
            new AccountResolution(
                subject,
                blocked is null
                    ? AccountResolutionStatus.Active
                    : AccountResolutionStatus.Blocked
            )
            {
                Reason = blocked,
            }
        );
    }
}

// One browser or native caller of the routes: the context, the cookies, the
// session credentials after a sign-in.
internal sealed class LoginClient(
    LoginHost host,
    SessionProfile profile,
    string clientId = "ios"
)
{
    private readonly Dictionary<string, string> _cookies = new(
        StringComparer.Ordinal
    );
    private string? _access;
    private string? _refresh;

    public string Csrf { get; private set; } = "";

    // Headers added to every request, such as X-Tasselli-Remembered-Factor.
    public Dictionary<string, string> Headers { get; } = [];

    // The cookies the server set, by name.
    public IReadOnlyDictionary<string, string> Cookies => _cookies;

    // The native client context; null for a browser.
    public string? Binding { get; private set; }

    public string Profile =>
        profile == SessionProfile.Browser ? "browser" : "native";

    public string ResetPath(string route) =>
        "/auth/identity/password-reset/" + Profile + route;

    public string Path(string route) =>
        "/auth/identity/login/" + Profile + route;

    public async Task BeginAsync()
    {
        if (profile == SessionProfile.Browser)
        {
            using HttpResponseMessage response = await SendAsync(
                "/auth/session/browser/context"
            );
            Csrf = (await ReadAsync(response))
                .GetProperty("csrfToken")
                .GetString()!;
            return;
        }
        using HttpResponseMessage native = await host.SendAsync(
            "/auth/session/native/" + clientId + "/context",
            new { },
            null,
            null,
            null,
            false,
            null
        );
        Binding = (await ReadAsync(native)).GetProperty("binding").GetString();
    }

    // The credentials before a response the caller then pretends to lose.
    public (Dictionary<string, string> Cookies, string Csrf) Save() =>
        (new(_cookies), Csrf);

    public void Restore((Dictionary<string, string> Cookies, string Csrf) saved)
    {
        _cookies.Clear();
        foreach ((string name, string value) in saved.Cookies)
        {
            _cookies[name] = value;
        }
        Csrf = saved.Csrf;
    }

    public void Remember(JsonElement value)
    {
        if (profile == SessionProfile.Browser)
        {
            Csrf = value.GetProperty("csrfToken").GetString()!;
            return;
        }
        // A refresh answer keeps the binding it was given.
        if (value.TryGetProperty("binding", out JsonElement binding))
        {
            Binding = binding.GetString();
        }
        _access = value.GetProperty("accessToken").GetString();
        _refresh = value.GetProperty("refreshToken").GetString();
    }

    // Refreshes and keeps the new credentials; the session routes answer
    // the grant without the result envelope.
    public async Task RefreshedAsync()
    {
        using HttpResponseMessage response = await RefreshAsync();
        response.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        Remember(json.RootElement.Clone());
    }

    public Task<HttpResponseMessage> RefreshAsync() =>
        PostAsync(
            "/auth/session/" + Profile + "/refresh",
            profile == SessionProfile.Browser
                ? new { requestId = InteractiveSessionService.NewRequestId() }
                : new
                {
                    refreshToken = _refresh,
                    requestId = InteractiveSessionService.NewRequestId(),
                }
        );

    public Task<HttpResponseMessage> LoginAsync(
        string login = LoginHostDefaults.Login,
        string password = PasswordFixture.Password,
        string? requestId = null,
        LoginHttpTests.ClientFault client = LoginHttpTests.ClientFault.None,
        string? deviceKey = null
    ) =>
        PostAsync(
            Path("/password"),
            new
            {
                login,
                password,
                requestId = requestId
                    ?? InteractiveSessionService.NewRequestId(),
                deviceKey,
            },
            fault: client
        );

    public Task<HttpResponseMessage> SecondFactorAsync(
        string method,
        string continuation,
        string code,
        string requestId
    ) =>
        PostAsync(
            Path("/second-factor/" + method),
            new
            {
                continuation,
                code,
                requestId,
            }
        );

    public Task<HttpResponseMessage> SendAsync(string path) =>
        SendCoreAsync(path, null);

    public Task<HttpResponseMessage> DeleteAsync(string path) =>
        SendCoreAsync(path, null, method: HttpMethod.Delete);

    public Task<HttpResponseMessage> PostAsync(
        string path,
        object body,
        LoginHttpTests.ClientFault fault = LoginHttpTests.ClientFault.None
    ) => SendCoreAsync(path, body, fault);

    private async Task<HttpResponseMessage> SendCoreAsync(
        string path,
        object? body,
        LoginHttpTests.ClientFault fault = LoginHttpTests.ClientFault.None,
        HttpMethod? method = null
    )
    {
        bool rejected = fault == LoginHttpTests.ClientFault.Rejected;
        HttpResponseMessage response = await host.SendAsync(
            path,
            body,
            profile == SessionProfile.Browser ? null
                : rejected ? "not-a-binding"
                : Binding,
            _access,
            _cookies.Count == 0
                ? null
                : string.Join(
                    "; ",
                    _cookies.Select(value => value.Key + "=" + value.Value)
                ),
            profile == SessionProfile.Browser,
            profile == SessionProfile.Browser && !rejected ? Csrf : null,
            method,
            Headers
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

    private static async Task<JsonElement> ReadAsync(
        HttpResponseMessage response
    )
    {
        response.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return json.RootElement.Clone();
    }
}
