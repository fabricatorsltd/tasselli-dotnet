using System.Text.Json;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
    [Fact]
    public async Task TransientLoginWritesBrowserSessionCookiesOnLoginAndRefresh()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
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
        string body = await login.Content.ReadAsStringAsync();
        browser.Csrf = JsonDocument
            .Parse(body)
            .RootElement.GetProperty("csrfToken")
            .GetString()!;
        AssertSessionCookies(login, persistent: false);
        Assert.DoesNotContain("persistent", body, StringComparison.Ordinal);
        DateTimeOffset expires = JsonDocument
            .Parse(body)
            .RootElement.GetProperty("session")
            .GetProperty("absoluteExpiresAt")
            .GetDateTimeOffset();
        Assert.Equal(
            host.State.Base.Clock.GetUtcNow() + TimeSpan.FromHours(12),
            expires
        );

        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        using HttpResponseMessage refresh = await browser.SendAsync(
            "/auth/session/browser/refresh",
            new { requestId = InteractiveSessionService.NewRequestId() }
        );
        refresh.EnsureSuccessStatusCode();
        AssertSessionCookies(refresh, persistent: false);
        using HttpResponseMessage me = await browser.SendAsync(
            "/auth/session/me"
        );
        me.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task OmittedPersistentKeepsThe025CookiesAndBody()
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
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
        login.EnsureSuccessStatusCode();
        AssertSessionCookies(login, persistent: true);
        JsonElement session = JsonDocument
            .Parse(await login.Content.ReadAsStringAsync())
            .RootElement.GetProperty("session");
        Assert.False(session.TryGetProperty("persistent", out _));
        Assert.Equal(
            host.State.Base.Clock.GetUtcNow() + TimeSpan.FromDays(30),
            session.GetProperty("absoluteExpiresAt").GetDateTimeOffset()
        );
    }

    private static void AssertSessionCookies(
        HttpResponseMessage response,
        bool persistent
    )
    {
        string[] cookies =
        [
            .. response
                .Headers.GetValues("Set-Cookie")
                .Where(cookie =>
                    cookie.StartsWith(
                        "__Host-tasselli-",
                        StringComparison.Ordinal
                    )
                ),
        ];
        Assert.Equal(
            ["access", "refresh", "client"],
            cookies.Select(cookie =>
                cookie.Split('=')[0]["__Host-tasselli-".Length..]
            )
        );
        Assert.All(cookies, cookie =>
            Assert.Equal(
                persistent,
                cookie.Contains("expires=", StringComparison.OrdinalIgnoreCase)
            )
        );
    }
}

public sealed class SessionPersistenceTests
{
    [Fact]
    public async Task TransientCapIsClampedToAShortAbsoluteLifetime()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var sessions = new InteractiveSessionService(
            f.Base.Store,
            f.Principals,
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                    AccessLifetime = TimeSpan.FromMinutes(1),
                    RefreshLifetime = TimeSpan.FromMinutes(2),
                    AbsoluteLifetime = TimeSpan.FromMinutes(3),
                }
            ),
            f.Base.Clock
        );
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);

        SessionGrant grant = await sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client,
            null,
            new SessionLoginOptions { Persistent = false }
        );

        Assert.False(grant.Session.Persistent);
        Assert.Equal(
            TimeSpan.FromMinutes(3),
            grant.Session.AbsoluteExpiresAt - grant.Session.CreatedAt
        );
        f.Base.Clock.Advance(TimeSpan.FromSeconds(30));
        SessionGrant refreshed = await sessions.RefreshAsync(
            grant.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(grant)
        );
        Assert.False(refreshed.Session.Persistent);
    }

    [Fact]
    public async Task ARetryThatAsksForATransientSessionReplaysTheFirstOne()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        string requestId = InteractiveSessionService.NewRequestId();
        SessionGrant first = await f.Sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            requestId,
            client,
            null
        );

        SessionGrant replay = await f.Sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            requestId,
            client,
            null,
            new SessionLoginOptions { Persistent = false }
        );

        Assert.True(replay.Replayed);
        Assert.Equal(first.Session.Id, replay.Session.Id);
        Assert.True(replay.Session.Persistent);
        Assert.NotNull(
            await f.Sessions.AuthenticateAsync(
                first.AccessToken,
                f.Client(first)
            )
        );
    }

    [Fact]
    public void TransientLifetimeBelowOneMinuteIsInvalid()
    {
        Assert.False(
            new InteractiveSessionOptions
            {
                Authority = "cloud",
                ApplicationId = "test-product",
                TransientAbsoluteLifetime = TimeSpan.FromSeconds(59),
            }.IsValid()
        );
        Assert.True(
            new InteractiveSessionOptions
            {
                Authority = "cloud",
                ApplicationId = "test-product",
                TransientAbsoluteLifetime = TimeSpan.FromDays(90),
            }.IsValid()
        );
    }

    [Fact]
    public async Task CapHoldsWithAStoreThatIgnoresPersistent()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var spy = new IgnoringStore(f.Base.Store);
        InteractiveSessionService sessions = Sessions(f, spy);
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);

        SessionGrant grant = await sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client,
            null,
            new SessionLoginOptions { Persistent = false }
        );

        Assert.False(grant.Session.Persistent);
        Assert.Equal(
            TimeSpan.FromHours(12),
            grant.Session.AbsoluteExpiresAt - grant.Session.CreatedAt
        );

        spy.Extend = true;
        SessionClient other = f.NewClient();
        AuthenticationTicket second = await f.ProofAsync(other);
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                sessions.LoginWithInformationAsync(
                    f.Base.Subject,
                    second.Token,
                    InteractiveSessionService.NewRequestId(),
                    other,
                    null,
                    new SessionLoginOptions { Persistent = false }
                )
            );
        Assert.Equal("Authentication.InvalidSession", error.Code);
        Assert.Equal(1, spy.Revocations);
    }

    private static InteractiveSessionService Sessions(
        SessionFixture f,
        IInteractiveSessionStore store
    ) =>
        new(
            store,
            f.Principals,
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock
        );

    // A third-party store that drops Persistent and, with Extend, also the
    // lifetime it was given.
    private sealed class IgnoringStore(IInteractiveSessionStore inner)
        : IInteractiveSessionStore
    {
        public bool Extend { get; set; }

        public int Revocations { get; private set; }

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

        public async Task<SessionGrant> StartSessionAsync(
            SessionStart request,
            CancellationToken cancellationToken
        )
        {
            SessionGrant grant = await inner.StartSessionAsync(
                request with
                {
                    Persistent = true,
                },
                cancellationToken
            );
            return Extend
                ? grant with
                {
                    Session = grant.Session with
                    {
                        AbsoluteExpiresAt = grant.Session.CreatedAt.AddDays(30),
                    },
                }
                : grant;
        }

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
        )
        {
            Revocations++;
            return inner.RevokeSessionAsync(
                initiator,
                targetSessionId,
                now,
                all,
                cancellationToken
            );
        }

        public Task<int> PruneSessionsAsync(
            DateTimeOffset now,
            int batchSize,
            CancellationToken cancellationToken
        ) => inner.PruneSessionsAsync(now, batchSize, cancellationToken);
    }
}
