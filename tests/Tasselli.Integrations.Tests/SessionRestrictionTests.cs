using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    private static readonly SessionRestrictionPolicy EnrollmentOnly = new(
        SessionRestrictionKind.EnrollmentOnly,
        TimeSpan.FromMinutes(10)
    );

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task RestrictedSessionIsDeniedEverywhereExceptOptedInEndpoints(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        host.State.Principals.Restriction = EnrollmentOnly;
        Caller caller = await Caller.LoginAsync(host, profile);
        Assert.Equal(
            JsonValueKind.Object,
            caller
                .Login.GetProperty("session")
                .GetProperty("restriction")
                .ValueKind
        );
        foreach (
            (string path, object? body) in new (string, object?)[]
            {
                ("/protected-write", new { }),
                ("/fixture/ticket-expiry", null),
                ("/restricted/permission", null),
                ("/restricted/setup", null),
                ("/restricted/strict", null),
                ("/auth/session/" + caller.Path + "/revoke-all", new { }),
                ("/auth/session/" + caller.Path + "/sessions", null),
            }
        )
        {
            using HttpResponseMessage denied = await caller.SendAsync(
                path,
                body
            );
            Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
            using var error = JsonDocument.Parse(
                await denied.Content.ReadAsStringAsync()
            );
            Assert.Equal(
                "Authentication.SessionRestricted",
                error.RootElement.GetProperty("code").GetString()
            );
            Assert.False(
                string.IsNullOrEmpty(
                    error.RootElement.GetProperty("traceId").GetString()
                )
            );
        }
        Assert.Equal(0, host.Writes);
        using HttpResponseMessage enroll = await caller.SendAsync(
            "/restricted/enroll"
        );
        enroll.EnsureSuccessStatusCode();
        Assert.Equal(
            nameof(SessionRestrictionKind.EnrollmentOnly),
            await enroll.Content.ReadAsStringAsync()
        );
        using HttpResponseMessage me = await caller.SendAsync(
            "/auth/session/me"
        );
        me.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(
            await me.Content.ReadAsStringAsync()
        );
        Assert.Equal(
            (int)SessionRestrictionKind.EnrollmentOnly,
            json.RootElement.GetProperty("restriction")
                .GetProperty("kind")
                .GetInt32()
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task RefreshKeepsTheRestrictionEvenWhenThePrincipalDropsIt(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        host.State.Principals.Restriction = EnrollmentOnly;
        Caller caller = await Caller.LoginAsync(host, profile);
        DateTimeOffset started = host.State.Base.Clock.GetUtcNow();
        host.State.Principals.Restriction = null;
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        JsonElement refreshed = await caller.RefreshAsync();
        JsonElement session = refreshed.GetProperty("session");
        Assert.Equal(
            (int)SessionRestrictionKind.EnrollmentOnly,
            session.GetProperty("restriction").GetProperty("kind").GetInt32()
        );
        Assert.True(
            session.GetProperty("absoluteExpiresAt").GetDateTimeOffset()
                <= started + EnrollmentOnly.MaximumLifetime
        );
        using HttpResponseMessage denied = await caller.SendAsync(
            "/protected-write",
            new { }
        );
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        Assert.Equal(0, host.Writes);
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task RestrictedSessionCannotOutliveItsMaximumLifetime(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        host.State.Principals.Restriction = EnrollmentOnly with
        {
            MaximumLifetime = TimeSpan.FromMinutes(2),
        };
        Caller caller = await Caller.LoginAsync(host, profile);
        JsonElement session = caller.Login.GetProperty("session");
        Assert.Equal(
            session.GetProperty("absoluteExpiresAt").GetDateTimeOffset(),
            session
                .GetProperty("restriction")
                .GetProperty("expiresAt")
                .GetDateTimeOffset()
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        await caller.RefreshAsync();
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        using HttpResponseMessage expired = await caller.SendAsync(
            "/restricted/enroll"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
        // The client binding expires with the capped session as well.
        using HttpResponseMessage refresh = await caller.SendRefreshAsync();
        Assert.Equal(HttpStatusCode.Forbidden, refresh.StatusCode);
        Assert.Contains(
            "Authentication.ClientRejected",
            await refresh.Content.ReadAsStringAsync()
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task OnlyAnExplicitServerSideLiftAdmitsOrdinaryEndpoints(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        host.State.Principals.Restriction = EnrollmentOnly;
        Caller caller = await Caller.LoginAsync(host, profile);
        using HttpResponseMessage early = await caller.SendAsync(
            "/restricted/lift",
            new { }
        );
        Assert.Equal(HttpStatusCode.Forbidden, early.StatusCode);
        host.State.Principals.Restriction = null;
        using HttpResponseMessage lifted = await caller.SendAsync(
            "/restricted/lift",
            new { }
        );
        lifted.EnsureSuccessStatusCode();
        Assert.Equal("true", await lifted.Content.ReadAsStringAsync());
        using HttpResponseMessage write = await caller.SendAsync(
            "/protected-write",
            new { }
        );
        write.EnsureSuccessStatusCode();
        Assert.Equal(1, host.Writes);
        using HttpResponseMessage strict = await caller.SendAsync(
            "/restricted/strict"
        );
        strict.EnsureSuccessStatusCode();
        using HttpResponseMessage again = await caller.SendAsync(
            "/restricted/lift",
            new { }
        );
        Assert.Equal("false", await again.Content.ReadAsStringAsync());
        JsonElement refreshed = await caller.RefreshAsync();
        Assert.Equal(
            JsonValueKind.Null,
            refreshed
                .GetProperty("session")
                .GetProperty("restriction")
                .ValueKind
        );
        Assert.Equal(
            caller
                .Login.GetProperty("session")
                .GetProperty("absoluteExpiresAt")
                .GetDateTimeOffset(),
            refreshed
                .GetProperty("session")
                .GetProperty("absoluteExpiresAt")
                .GetDateTimeOffset()
        );
    }

    [Fact]
    public async Task PrincipalCanRestrictAnExistingSessionLive()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        host.State.Principals.Restriction = EnrollmentOnly;
        using HttpResponseMessage denied = await caller.SendAsync(
            "/protected-write",
            new { }
        );
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        host.State.Principals.Restriction = null;
        using HttpResponseMessage allowed = await caller.SendAsync(
            "/protected-write",
            new { }
        );
        allowed.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task LoginReplayAndDirectServiceCallsCarryTheRestriction()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        f.Principals.Restriction = EnrollmentOnly;
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        string requestId = InteractiveSessionService.NewRequestId();
        SessionGrant first = await f.Sessions.LoginAsync(
            f.Base.Subject,
            proof.Token,
            requestId,
            client
        );
        f.Principals.Restriction = null;
        SessionGrant replay = await f.Sessions.LoginAsync(
            f.Base.Subject,
            proof.Token,
            requestId,
            client
        );
        Assert.Equal(first.Session.Id, replay.Session.Id);
        Assert.Equal(first.Session.Restriction, replay.Session.Restriction);
        Assert.NotNull(replay.Session.Restriction);
        SessionIdentity identity = await f.Sessions.AuthenticateAsync(
            replay.AccessToken,
            f.Client(replay)
        );
        StrongAuthenticationException error =
            Assert.Throws<StrongAuthenticationException>(
                identity.RequireUnrestricted
            );
        Assert.Equal("Authentication.SessionRestricted", error.Code);

        f.Principals.Restriction = EnrollmentOnly with
        {
            MaximumLifetime = TimeSpan.FromSeconds(30),
        };
        SessionClient other = f.NewClient();
        AuthenticationTicket invalid = await f.ProofAsync(other);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.LoginAsync(
                f.Base.Subject,
                invalid.Token,
                InteractiveSessionService.NewRequestId(),
                other
            )
        );
    }

    [Fact]
    public async Task CustomStoresWithoutActorKeyedInvalidationFailExplicitly()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        IInteractiveSessionStore store = new RestrictionDroppingStore(
            f.Base.Store
        );
        await Assert.ThrowsAsync<NotSupportedException>(() =>
            store.InvalidateSubjectAsync(
                f.Base.Subject,
                Guid.NewGuid(),
                f.Base.Clock.GetUtcNow(),
                "operator:9",
                default
            )
        );
    }

    [Fact]
    public async Task AStoreThatDropsTheRestrictionCannotIssueAFullSession()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        f.Principals.Restriction = EnrollmentOnly;
        var sessions = new InteractiveSessionService(
            new RestrictionDroppingStore(f.Base.Store),
            f.Principals,
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock
        );
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            sessions.LoginAsync(
                f.Base.Subject,
                proof.Token,
                InteractiveSessionService.NewRequestId(),
                client
            )
        );
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        Assert.All(
            context
                .Set<Tasselli.Authentication.EntityFrameworkCore.InteractiveSessionRecord>()
                .ToArray(),
            row => Assert.NotNull(row.RevokedUtcTicks)
        );
    }

    [Fact]
    public async Task DirectServiceRevocationRejectsRestrictedSessions()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant other = await f.LoginAsync();
        f.Principals.Restriction = EnrollmentOnly;
        SessionGrant restricted = await f.LoginAsync();
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RevokeAsync(
                restricted.AccessToken,
                f.Client(restricted),
                all: true
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RevokeOtherSessionsAsync(
                restricted.AccessToken,
                f.Client(restricted)
            )
        );
        f.Principals.Restriction = null;
        await f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other));
    }

    private static void AddRestrictionFixtures(IServiceCollection services)
    {
        services.AddTasselliAuthorization(
            new PermissionDefinition(
                "test.secret.read",
                "test",
                "Read a secret in the restriction fixture."
            ),
            new PermissionDefinition(
                "test.secret.denied",
                "test",
                "A permission no fixture user holds."
            )
        );
        services.AddScoped<IPermissionRequestBinder, AnyUserBinder>();
        services.AddScoped<IPermissionAuthorizer, GrantAll>();
    }

    private static void MapRestrictionFixtures(WebApplication app)
    {
        app.MapGet("/restricted/enroll", (ClaimsPrincipal user) =>
                user.FindFirstValue(InteractiveSessionDefaults.RestrictionClaim)
            )
            .RequireAuthorization()
            .AllowRestrictedSession(SessionRestrictionKind.EnrollmentOnly);
        app.MapGet("/restricted/setup", () => "setup")
            .RequireAuthorization()
            .AllowRestrictedSession(SessionRestrictionKind.SetupRequired);
        app.MapGet("/restricted/strict", () => "strict")
            .AllowRestrictedSession()
            .RequireUnrestrictedSession();
        app.MapGet("/restricted/permission", () => "secret")
            .RequireTasselliPermission("test.secret.read");
        app.MapPost(
                "/restricted/lift",
                async (
                    HttpContext http,
                    InteractiveSessionService sessions,
                    SessionHttpTransport transport
                ) =>
                {
                    SessionClient client = transport.ReadCurrent(http);
                    try
                    {
                        return Results.Ok(
                            await sessions.LiftRestrictionAsync(
                                transport.AccessToken(http, client),
                                client
                            )
                        );
                    }
                    catch (StrongAuthenticationException error)
                    {
                        return Results.Json(
                            new { code = error.Code },
                            statusCode: 403
                        );
                    }
                }
            )
            .RequireAuthorization()
            .AllowRestrictedSession();
    }

    private sealed class AnyUserBinder : IPermissionRequestBinder
    {
        public Task<PermissionBinding?> BindAsync(
            ClaimsPrincipal principal,
            object? resource,
            CancellationToken cancellationToken = default
        ) =>
            Task.FromResult<PermissionBinding?>(
                new(
                    new(
                        "cloud",
                        principal.FindFirstValue(
                            Tasselli.Kernel.Security.TasselliClaimTypes.UserId
                        ) ?? "none",
                        PermissionActorKind.Human
                    )
                )
            );
    }

    private sealed class GrantAll : IPermissionAuthorizer
    {
        public Task<bool> IsGrantedAsync(
            PermissionRequest request,
            CancellationToken cancellationToken = default
        ) => Task.FromResult(request.Permission.Id != "test.secret.denied");
    }

    private sealed class Caller
    {
        private Browser? _browser;
        private HttpFixture _host = null!;
        private string? _binding;
        private string? _access;
        private string? _refresh;

        public JsonElement Login { get; private set; }
        public string Path => _browser is null ? "native" : "browser";

        public static async Task<Caller> LoginAsync(
            HttpFixture host,
            SessionProfile profile
        )
        {
            var caller = new Caller { _host = host };
            if (profile == SessionProfile.Browser)
            {
                caller._browser = new Browser(host);
                await caller._browser.BeginAsync();
                caller.Login = await caller._browser.JsonAsync(
                    "/auth/session/browser/login",
                    new
                    {
                        userId = TestUserIds.Text("user-1"),
                        proof = await caller._browser.PrimaryProofAsync(),
                        requestId = InteractiveSessionService.NewRequestId(),
                    }
                );
                return caller;
            }
            string binding = await host.NativeContextAsync("ios");
            JsonElement proof = await host.JsonAsync(
                "/fixture/native/primary",
                new { },
                binding
            );
            caller.Login = await host.JsonAsync(
                "/auth/session/native/login",
                new
                {
                    userId = TestUserIds.Text("user-1"),
                    proof = proof.GetProperty("token").GetString(),
                    requestId = InteractiveSessionService.NewRequestId(),
                },
                binding
            );
            caller.Remember(caller.Login);
            return caller;
        }

        // A discoverable passkey login of the device's subject.
        public static async Task<Caller> PasskeyLoginAsync(
            HttpFixture host,
            SessionProfile profile,
            PasskeyTests.SoftwareAuthenticator device
        )
        {
            var caller = new Caller { _host = host };
            if (profile == SessionProfile.Browser)
            {
                caller._browser = new Browser(host);
                await caller._browser.BeginAsync();
                JsonElement options = await ValueAsync(
                    await caller._browser.SendAsync(
                        Identity + "/passkey-login/browser/begin",
                        new { }
                    )
                );
                caller.Adopt(
                    await ValueAsync(
                        await caller._browser.SendAsync(
                            Identity + "/passkey-login/browser/complete",
                            PasskeyLogin(options, device)
                        )
                    )
                );
                return caller;
            }
            string binding = await host.NativeContextAsync("ios");
            JsonElement begin = await ValueAsync(
                await host.SendAsync(
                    Identity + "/passkey-login/native/begin",
                    new { },
                    binding
                )
            );
            caller.Adopt(
                await ValueAsync(
                    await host.SendAsync(
                        Identity + "/passkey-login/native/complete",
                        PasskeyLogin(begin, device),
                        binding
                    )
                )
            );
            return caller;
        }

        public string? BrowserCookie(string name) =>
            _browser?.CookieValue(name);

        // Takes over the credentials of a grant this caller received.
        public void Adopt(JsonElement grant)
        {
            Login = grant;
            if (_browser is not null)
            {
                _browser.Csrf = grant.GetProperty("csrfToken").GetString()!;
            }
            else
            {
                Remember(grant);
            }
        }

        // Takes over the grant of an enrollment that raised the session;
        // a response without one leaves the credentials as they were.
        public void AdoptRaised(JsonElement value)
        {
            if (value.TryGetProperty("session", out _))
            {
                Adopt(value);
            }
        }

        public Task<HttpResponseMessage> SendAsync(
            string path,
            object? body = null,
            params (string Name, string Value)[] headers
        ) =>
            _browser is not null
                ? _browser.SendAsync(path, body, headers: headers)
                : _host.SendAsync(
                    path,
                    body,
                    _binding,
                    _access,
                    headers: headers
                );

        public Task<HttpResponseMessage> DeleteAsync(
            string path,
            params (string Name, string Value)[] headers
        ) =>
            _browser is not null
                ? _browser.SendAsync(
                    path,
                    headers: headers,
                    method: HttpMethod.Delete
                )
                : _host.SendAsync(
                    path,
                    binding: _binding,
                    access: _access,
                    headers: headers,
                    method: HttpMethod.Delete
                );

        public Task<HttpResponseMessage> SendRefreshAsync() =>
            _browser is not null
                ? _browser.SendAsync(
                    "/auth/session/browser/refresh",
                    new { requestId = InteractiveSessionService.NewRequestId() }
                )
                : _host.SendAsync(
                    "/auth/session/native/refresh",
                    new
                    {
                        refreshToken = _refresh,
                        requestId = InteractiveSessionService.NewRequestId(),
                    },
                    _binding
                );

        public Task<HttpResponseMessage> LogoutAsync() =>
            _browser is not null
                ? _browser.SendAsync("/auth/session/browser/logout", new { })
                : _host.SendAsync(
                    "/auth/session/native/logout",
                    new { refreshToken = _refresh },
                    _binding
                );

        public async Task<JsonElement> RefreshAsync()
        {
            using HttpResponseMessage response = await SendRefreshAsync();
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            JsonElement value = json.RootElement.Clone();
            if (_browser is not null)
            {
                _browser.Csrf = value.GetProperty("csrfToken").GetString()!;
            }
            else
            {
                Remember(value);
            }
            return value;
        }

        private void Remember(JsonElement grant)
        {
            _binding = grant.GetProperty("binding").GetString();
            _access = grant.GetProperty("accessToken").GetString();
            _refresh = grant.GetProperty("refreshToken").GetString();
        }
    }

    private sealed class RestrictionDroppingStore(
        IInteractiveSessionStore inner
    ) : IInteractiveSessionStore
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
        ) =>
            inner.StartSessionAsync(
                request with
                {
                    Restriction = null,
                },
                cancellationToken
            );

        public Task<SessionGrant?> RefreshSessionAsync(
            SessionRefresh request,
            CancellationToken cancellationToken
        ) => inner.RefreshSessionAsync(request, cancellationToken);

        public Task<SessionState?> ReadSessionAsync(
            string tokenHash,
            bool refresh,
            string applicationId,
            SessionClient client,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            inner.ReadSessionAsync(
                tokenHash,
                refresh,
                applicationId,
                client,
                now,
                cancellationToken
            );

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
