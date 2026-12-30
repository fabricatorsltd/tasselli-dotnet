using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class SessionListTests
{
    internal static readonly AuthenticationSubject Other = new(
        "cloud",
        TestUserIds.Of("user-2")
    );

    [Fact]
    public Task OnlyTheCallersLiveSessionsAreListedOnSqlite() =>
        LiveSessionsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task OnlyTheCallersLiveSessionsAreListedOnPostgres() =>
        LiveSessionsAsync(true);

    [Fact]
    public Task ExpiredAndOutdatedSessionsAreNotListedOnSqlite() =>
        ExpiryAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ExpiredAndOutdatedSessionsAreNotListedOnPostgres() =>
        ExpiryAsync(true);

    [Fact]
    public Task ImpersonationsOfTheAccountAreFlaggedOnSqlite() =>
        ImpersonationAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ImpersonationsOfTheAccountAreFlaggedOnPostgres() =>
        ImpersonationAsync(true);

    [Fact]
    public Task OnlyLiveSessionsOfTheSubjectAreFoundOnSqlite() =>
        FindAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task OnlyLiveSessionsOfTheSubjectAreFoundOnPostgres() =>
        FindAsync(true);

    [Fact]
    public async Task ARestrictedSessionCannotListSessions()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        f.Principals.Restriction = new(
            SessionRestrictionKind.EnrollmentOnly,
            TimeSpan.FromMinutes(10)
        );
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.ListSessionsAsync(
                    caller.AccessToken,
                    f.Client(caller)
                )
            );
        Assert.Equal("Authentication.SessionRestricted", error.Code);
    }

    [Fact]
    public async Task AnUnreadableLoginSnapshotIsListedWithoutIt()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync(SessionProfile.Native);
        await using (
            StrongAuthenticationTests.AuthenticationContext context =
                f.Base.Factory.CreateDbContext()
        )
        {
            await context
                .Set<InteractiveSessionRecord>()
                .Where(row => row.Id == other.Session.Id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.ProtectedLoginInformation,
                        "not a protected payload"
                    )
                );
        }
        IReadOnlyList<SessionListEntry> listed =
            await f.Sessions.ListSessionsAsync(
                caller.AccessToken,
                f.Client(caller)
            );
        Assert.Equal(2, listed.Count);
        Assert.Null(listed[1].LoginInformation);
    }

    [Fact]
    public async Task TheStoreBoundsTheLimit()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        foreach (int limit in new[] { 0, 101 })
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                f.Base.Store.ListSessionsAsync(
                    caller.Session,
                    f.Base.Clock.GetUtcNow(),
                    limit,
                    CancellationToken.None
                )
            );
        }
        SessionGrant other = await f.LoginAsync();
        // The caller stays first whatever the limit.
        Assert.Equal(
            [caller.Session.Id],
            (
                await f.Base.Store.ListSessionsAsync(
                    caller.Session,
                    f.Base.Clock.GetUtcNow(),
                    1,
                    CancellationToken.None
                )
            ).Select(entry => entry.Id)
        );
        Assert.NotEqual(caller.Session.Id, other.Session.Id);
    }

    // Staff (a store session of staffSubject) impersonating the fixture subject.
    internal static async Task<SessionGrant> ImpersonateAsync(
        SessionFixture f,
        AuthenticationSubject staffSubject
    )
    {
        SessionGrant staff = await LoginAsync(f, staffSubject);
        SessionClient client = f.NewClient();
        return await f.Base.Store.StartImpersonationAsync(
            new(
                staff.Session with
                {
                    Authentication = staff.Session.Authentication with
                    {
                        Assurance = AuthenticationAssurance.MultiFactor,
                    },
                },
                f.Base.Subject,
                "test-product",
                client,
                AuthenticationRules.Hash(
                    InteractiveSessionService.NewRequestId()
                ),
                new(
                    AuthenticationRules.Token(),
                    AuthenticationRules.Token(),
                    client.Binding
                ),
                f.Principals.Policy,
                f.Base.Clock.GetUtcNow(),
                TimeSpan.FromMinutes(5),
                TimeSpan.FromHours(1),
                TimeSpan.FromSeconds(30)
            )
            {
                ReasonCode = "support",
            },
            CancellationToken.None
        );
    }

    // A session for another subject through the store, as in ImpersonationTests.
    internal static async Task<SessionGrant> LoginAsync(
        SessionFixture f,
        AuthenticationSubject subject
    )
    {
        SessionClient client = f.NewClient();
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            Subject = subject,
            AuthenticatedAt = f.Base.Clock.GetUtcNow(),
        };
        AuthenticationTicket proof =
            await f.Primary.CompletePrimaryLoginAsync();
        SessionGrant grant = await f.Base.Store.StartSessionAsync(
            new(
                subject,
                "test-product",
                client,
                AuthenticationRules.Hash(proof.Token),
                AuthenticationRules.Hash(
                    InteractiveSessionService.NewRequestId()
                ),
                new(
                    AuthenticationRules.Token(),
                    AuthenticationRules.Token(),
                    client.Binding
                ),
                f.Principals.Policy,
                f.Base.Clock.GetUtcNow(),
                TimeSpan.FromMinutes(5),
                TimeSpan.FromDays(14),
                TimeSpan.FromDays(30),
                TimeSpan.FromSeconds(30),
                10
            ),
            CancellationToken.None
        );
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            Subject = f.Base.Subject,
        };
        return grant;
    }

    private static async Task LiveSessionsAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        SessionGrant older = await f.LoginAsync(SessionProfile.Native);
        f.Base.Clock.Advance(TimeSpan.FromSeconds(1));
        SessionGrant newer = await f.LoginAsync();
        f.Base.Clock.Advance(TimeSpan.FromSeconds(1));
        SessionGrant revoked = await f.LoginAsync();
        f.Base.Clock.Advance(TimeSpan.FromSeconds(1));
        SessionGrant elsewhere = await f.LoginAsync();
        await SetAsync(f, elsewhere.Session.Id, row =>
            row.SetProperty(value => value.ApplicationId, "other-app")
        );
        SessionGrant stranger = await LoginAsync(f, Other);
        f.Base.Clock.Advance(TimeSpan.FromSeconds(1));
        SessionGrant caller = await f.LoginAsync();
        await f.Sessions.RevokeAsync(
            caller.AccessToken,
            f.Client(caller),
            revoked.Session.Id
        );
        f.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        SessionGrant refreshed = await f.Sessions.RefreshAsync(
            older.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(older)
        );

        IReadOnlyList<SessionListEntry> listed =
            await f.Sessions.ListSessionsAsync(
                caller.AccessToken,
                f.Client(caller)
            );

        Assert.Equal(
            [caller.Session.Id, newer.Session.Id, older.Session.Id],
            listed.Select(entry => entry.Id)
        );
        Assert.Equal(
            [true, false, false],
            listed.Select(entry => entry.Current)
        );
        Assert.Equal(caller.Session.CreatedAt, listed[0].LastRefreshedAt);
        Assert.Equal(newer.Session.CreatedAt, listed[1].LastRefreshedAt);
        Assert.Equal(older.Session.CreatedAt, listed[2].CreatedAt);
        Assert.Equal(f.Base.Clock.GetUtcNow(), listed[2].LastRefreshedAt);
        Assert.Equal(
            refreshed.Session.RefreshExpiresAt,
            listed[2].RefreshExpiresAt
        );
        Assert.Equal(SessionProfile.Native, listed[2].Profile);
        Assert.Equal("ios", listed[2].ClientId);
        Assert.All(listed, entry => Assert.False(entry.Impersonation));
        Assert.Equal("[session list entry]", listed[0].ToString());

        // The other subject sees only its own session.
        Assert.Equal(
            [stranger.Session.Id],
            (
                await f.Base.Store.ListSessionsAsync(
                    stranger.Session,
                    f.Base.Clock.GetUtcNow(),
                    InteractiveSessionService.MaximumListedSessions,
                    CancellationToken.None
                )
            ).Select(entry => entry.Id)
        );
    }

    private static async Task FindAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        SessionGrant idle = await f.LoginAsync(SessionProfile.Native);
        SessionGrant capped = await f.LoginAsync(SessionProfile.Native);
        SessionGrant live = await f.LoginAsync(SessionProfile.Native);
        SessionGrant revoked = await f.LoginAsync(SessionProfile.Native);
        SessionGrant stranger = await LoginAsync(f, Other);
        SessionGrant impersonation = await ImpersonateAsync(f, Other);
        f.Principals.Restriction = new(
            SessionRestrictionKind.EnrollmentOnly,
            TimeSpan.FromMinutes(10)
        );
        SessionGrant restricted = await f.LoginAsync(SessionProfile.Native);
        f.Principals.Restriction = null;
        await f.Sessions.RevokeAsync(
            live.AccessToken,
            f.Client(live),
            revoked.Session.Id
        );
        Guid[] asked =
        [
            .. new[]
            {
                idle,
                capped,
                live,
                revoked,
                stranger,
                impersonation,
                restricted,
            }.Select(grant => grant.Session.Id),
            Guid.NewGuid(),
        ];
        Assert.Equal(
            new[] { idle, capped, live }
                .Select(grant => grant.Session.Id)
                .Order(),
            await FoundAsync()
        );

        await SetAsync(f, capped.Session.Id, row =>
            row.SetProperty(
                value => value.AbsoluteExpiresUtcTicks,
                f.Base.Clock.GetUtcNow().UtcTicks
            )
        );
        await SetAsync(f, idle.Session.Id, row =>
            row.SetProperty(
                value => value.RefreshExpiresUtcTicks,
                f.Base.Clock.GetUtcNow().UtcTicks
            )
        );
        Assert.Equal([live.Session.Id], await FoundAsync());

        // An epoch move ends a session without touching its row.
        await f.Sessions.InvalidateSubjectAsync(f.Base.Subject, Guid.NewGuid());
        await SetAsync(f, live.Session.Id, row =>
            row.SetProperty(value => value.RevokedUtcTicks, (long?)null)
        );
        Assert.Empty(await FoundAsync());

        foreach (Guid[] ids in new[] { [], new Guid[101] })
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                f.Base.Store.FindLiveSessionsAsync(
                    f.Base.Subject,
                    ids,
                    f.Base.Clock.GetUtcNow(),
                    default
                )
            );
        }

        async Task<IEnumerable<Guid>> FoundAsync() =>
            (
                await f.Base.Store.FindLiveSessionsAsync(
                    f.Base.Subject,
                    asked,
                    f.Base.Clock.GetUtcNow(),
                    default
                )
            ).Order();
    }

    private static async Task ExpiryAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        SessionGrant idle = await f.LoginAsync(SessionProfile.Native);
        SessionGrant capped = await f.LoginAsync(SessionProfile.Native);
        await SetAsync(f, capped.Session.Id, row =>
            row.SetProperty(
                value => value.AbsoluteExpiresUtcTicks,
                (f.Base.Clock.GetUtcNow() + TimeSpan.FromDays(10)).UtcTicks
            )
        );
        SessionGrant caller = await f.LoginAsync();
        // 13 days on, the caller refreshes; the other two never do.
        f.Base.Clock.Advance(TimeSpan.FromDays(13));
        caller = await f.Sessions.RefreshAsync(
            caller.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(caller)
        );
        Assert.Equal(
            [caller.Session.Id, idle.Session.Id],
            await IdsAsync(f, caller)
        );
        // Past the idle lifetime of the session that was never refreshed.
        f.Base.Clock.Advance(TimeSpan.FromDays(2));
        caller = await f.Sessions.RefreshAsync(
            caller.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(caller)
        );
        Assert.Equal([caller.Session.Id], await IdsAsync(f, caller));

        // A security epoch move ends a session without touching its row.
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            AuthenticatedAt = f.Base.Clock.GetUtcNow(),
        };
        SessionGrant outdated = await f.LoginAsync(SessionProfile.Native);
        await f.Sessions.InvalidateSubjectAsync(f.Base.Subject, Guid.NewGuid());
        await SetAsync(f, outdated.Session.Id, row =>
            row.SetProperty(value => value.RevokedUtcTicks, (long?)null)
        );
        SessionGrant current = await f.LoginAsync();
        Assert.Equal([current.Session.Id], await IdsAsync(f, current));
    }

    private static async Task ImpersonationAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        SessionGrant own = await f.LoginAsync();
        f.Base.Clock.Advance(TimeSpan.FromSeconds(1));
        SessionGrant older = await f.LoginAsync(SessionProfile.Native);
        f.Base.Clock.Advance(TimeSpan.FromSeconds(1));
        SessionGrant started = await ImpersonateAsync(f, Other);

        IReadOnlyList<SessionListEntry> listed =
            await f.Base.Store.ListSessionsAsync(
                own.Session,
                f.Base.Clock.GetUtcNow(),
                InteractiveSessionService.MaximumListedSessions,
                CancellationToken.None
            );
        Assert.Equal(
            [own.Session.Id, started.Session.Id, older.Session.Id],
            listed.Select(entry => entry.Id)
        );
        Assert.True(listed[1].Impersonation);
        Assert.False(listed[1].Persistent);

        // The staff account moves its session epoch: no longer listed.
        await f.Base.Store.InvalidateSubjectAsync(
            Other,
            Guid.NewGuid(),
            f.Base.Clock.GetUtcNow(),
            CancellationToken.None
        );
        await SetAsync(f, started.Session.Id, row =>
            row.SetProperty(value => value.RevokedUtcTicks, (long?)null)
        );
        Assert.Equal(
            [own.Session.Id, older.Session.Id],
            (
                await f.Base.Store.ListSessionsAsync(
                    own.Session,
                    f.Base.Clock.GetUtcNow(),
                    InteractiveSessionService.MaximumListedSessions,
                    CancellationToken.None
                )
            ).Select(entry => entry.Id)
        );
        // The stale impersonation is filtered before the limit, so it does
        // not take the slot of the older live session.
        Assert.Equal(
            [own.Session.Id, older.Session.Id],
            (
                await f.Base.Store.ListSessionsAsync(
                    own.Session,
                    f.Base.Clock.GetUtcNow(),
                    2,
                    CancellationToken.None
                )
            ).Select(entry => entry.Id)
        );
    }

    private static async Task<Guid[]> IdsAsync(
        SessionFixture f,
        SessionGrant caller
    ) =>
        [
            .. (
                await f.Sessions.ListSessionsAsync(
                    caller.AccessToken,
                    f.Client(caller)
                )
            ).Select(entry => entry.Id),
        ];

    private static async Task SetAsync(
        SessionFixture f,
        Guid id,
        Action<Microsoft.EntityFrameworkCore.Query.UpdateSettersBuilder<InteractiveSessionRecord>> update
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context
                .Set<InteractiveSessionRecord>()
                .Where(row => row.Id == id)
                .ExecuteUpdateAsync(update)
        );
    }
}
