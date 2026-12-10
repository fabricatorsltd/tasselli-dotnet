using System.Net;
using System.Text.Json;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

public sealed partial class SessionHttpTests
{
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

    // The transient cap, not the longer restriction, bounds the session; a
    // session ending before its restriction would is not a store fault.
    [Fact]
    public async Task ARestrictionLongerThanATransientSessionLeavesTheTransientCap()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        f.Principals.Restriction = EnrollmentOnly with
        {
            MaximumLifetime = TimeSpan.FromDays(1),
        };
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);

        SessionGrant grant = await f.Sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client,
            null,
            new SessionLoginOptions { Persistent = false }
        );

        Assert.NotNull(grant.Session.Restriction);
        Assert.Equal(
            TimeSpan.FromHours(12),
            grant.Session.AbsoluteExpiresAt - grant.Session.CreatedAt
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
