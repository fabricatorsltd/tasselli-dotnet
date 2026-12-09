using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The EF session store called directly: InteractiveSessionService screens
// these requests first, so only here does the store's own check decide.
public sealed class InteractiveSessionStoreTests
{
    private const string Invalid = "Authentication.InvalidSession";

    [Fact]
    public async Task ALoginReplayRechecksItsBindingPolicyAndSuccessor()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionStart start = await StartAsync(f);
        SessionGrant grant = await f.Base.Store.StartSessionAsync(
            start,
            default
        );

        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.StartSessionAsync(
                    start with
                    {
                        Client = start.Client with
                        {
                            Binding = AuthenticationRules.Token(),
                        },
                    },
                    default
                )
            )
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                f.Base.Store.StartSessionAsync(
                    start with
                    {
                        Policy = start.Policy with
                        {
                            RequiredAssurance =
                                AuthenticationAssurance.PhishingResistant,
                        },
                    },
                    default
                )
            )
        );
        Assert.True(
            (await f.Base.Store.StartSessionAsync(start, default)).Replayed
        );

        await f.Base.Store.RefreshSessionAsync(Refresh(f, grant), default);
        Assert.Equal(
            "Authentication.RefreshSuperseded",
            await CodeAsync(() =>
                f.Base.Store.StartSessionAsync(start, default)
            )
        );
    }

    [Fact]
    public async Task ALoginReplayNeverReturnsAnExpiredAccessToken()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionStart start = await StartAsync(f) with
        {
            AccessLifetime = TimeSpan.FromMinutes(1),
            RetryWindow = TimeSpan.FromMinutes(5),
        };
        await f.Base.Store.StartSessionAsync(start, default);
        f.Base.Clock.Advance(TimeSpan.FromMinutes(2));

        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.StartSessionAsync(
                    start with
                    {
                        Now = f.Base.Clock.GetUtcNow(),
                    },
                    default
                )
            )
        );
    }

    [Fact]
    public async Task ALoginNeedsAValidRestrictionAndAKnownSubject()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionStart start = await StartAsync(f);

        Assert.Equal(
            "Authentication.InvalidPolicy",
            await CodeAsync(() =>
                f.Base.Store.StartSessionAsync(
                    start with
                    {
                        Restriction = new(
                            SessionRestrictionKind.SetupRequired,
                            TimeSpan.FromDays(2)
                        ),
                    },
                    default
                )
            )
        );
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.StartSessionAsync(
                    start with
                    {
                        Subject = new("cloud", TestUserIds.Of("unknown")),
                    },
                    default
                )
            )
        );
    }

    [Fact]
    public async Task ARefreshRechecksTheSessionItRenews()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        SessionRefresh refresh = Refresh(f, grant);

        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.RefreshSessionAsync(
                    refresh with
                    {
                        ApplicationId = "other-product",
                    },
                    default
                )
            )
        );
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.RefreshSessionAsync(
                    refresh with
                    {
                        Client = refresh.Client with
                        {
                            Binding = AuthenticationRules.Token(),
                        },
                    },
                    default
                )
            )
        );
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.RefreshSessionAsync(
                    refresh with
                    {
                        AbsoluteLimit = refresh.Now,
                    },
                    default
                )
            )
        );

        // An impersonation whose staff versions moved since its start.
        SessionGrant impersonation = await SessionListTests.ImpersonateAsync(
            f,
            SessionListTests.Other
        );
        await StaleActorAsync(f, impersonation);
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.RefreshSessionAsync(
                    Refresh(f, impersonation),
                    default
                )
            )
        );
    }

    [Fact]
    public async Task StoreArgumentsOutsideTheirRangeAreRefused()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            f.Base.Store.PruneSessionsAsync(now, 0, default)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            f.Base.Store.InvalidateSubjectAsync(
                f.Base.Subject,
                Guid.Empty,
                now,
                default
            )
        );
        // An event id already used for another subject.
        var eventId = Guid.NewGuid();
        await f.Base.Store.InvalidateSubjectAsync(
            f.Base.Subject,
            eventId,
            now,
            default
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Base.Store.InvalidateSubjectAsync(
                SessionListTests.Other,
                eventId,
                now,
                default
            )
        );
    }

    [Fact]
    public async Task ARestrictionLiftRechecksTheSession()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();

        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.LiftSessionRestrictionAsync(
                    grant.Session with
                    {
                        ApplicationId = "other-product",
                    },
                    now,
                    null,
                    default
                )
            )
        );
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.LiftSessionRestrictionAsync(
                    grant.Session with
                    {
                        BindingHash = AuthenticationRules.Hash("other"),
                    },
                    now,
                    null,
                    default
                )
            )
        );
    }

    [Fact]
    public async Task AnElevationRechecksTheSessionBeforeItsProof()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        SessionElevationRequest request = new(
            grant.Session,
            f.Client(grant),
            AuthenticationRules.Hash(AuthenticationRules.Token()),
            f.Principals.Policy with
            {
                ElevationLifetime = TimeSpan.FromMinutes(5),
            },
            f.Base.Clock.GetUtcNow()
        );

        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.ElevateSessionAsync(
                    request with
                    {
                        Session = grant.Session with
                        {
                            ApplicationId = "other-product",
                        },
                    },
                    default
                )
            )
        );
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.ElevateSessionAsync(
                    request with
                    {
                        Client = request.Client with
                        {
                            Binding = AuthenticationRules.Token(),
                        },
                    },
                    default
                )
            )
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                f.Base.Store.ElevateSessionAsync(
                    request with
                    {
                        Policy = request.Policy with
                        {
                            RequiredAssurance =
                                AuthenticationAssurance.PhishingResistant,
                        },
                    },
                    default
                )
            )
        );
        Assert.Equal(
            "Authentication.ElevationUnavailable",
            await CodeAsync(() =>
                f.Base.Store.ElevateSessionAsync(
                    request with
                    {
                        Policy = f.Principals.Policy,
                    },
                    default
                )
            )
        );

        SessionGrant restricted = await f.Base.Store.StartSessionAsync(
            await StartAsync(f) with
            {
                Restriction = new(
                    SessionRestrictionKind.SetupRequired,
                    TimeSpan.FromHours(1)
                ),
            },
            default
        );
        Assert.Equal(
            "Authentication.SessionRestricted",
            await CodeAsync(() =>
                f.Base.Store.ElevateSessionAsync(
                    request with
                    {
                        Session = restricted.Session,
                        Client = f.Client(restricted),
                    },
                    default
                )
            )
        );
    }

    [Fact]
    public async Task AnAssuranceRaiseRechecksTheSessionAndItsMethod()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        SessionAssuranceRaise request = new(
            grant.Session,
            f.Client(grant),
            AuthenticationRules.Hash(grant.AccessToken),
            StrongAuthenticationMethods.Primary,
            new(
                AuthenticationRules.Token(),
                AuthenticationRules.Token(),
                grant.Binding
            ),
            f.Principals.Policy,
            f.Base.Clock.GetUtcNow(),
            TimeSpan.FromMinutes(5)
        );

        // Only an enrolled Totp or passkey raises the session.
        Assert.Null(
            await f.Base.Store.RaiseSessionAssuranceAsync(request, default)
        );
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.RaiseSessionAssuranceAsync(
                    request with
                    {
                        Session = grant.Session with
                        {
                            ApplicationId = "other-product",
                        },
                    },
                    default
                )
            )
        );
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.RaiseSessionAssuranceAsync(
                    request with
                    {
                        Client = request.Client with
                        {
                            Binding = AuthenticationRules.Token(),
                        },
                    },
                    default
                )
            )
        );
    }

    [Fact]
    public async Task AnImpersonationStartAndItsReplayAreChecked()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant own = await f.LoginAsync();
        SessionGrant staff = await SessionListTests.LoginAsync(
            f,
            SessionListTests.Other
        );
        SessionClient client = f.NewClient();
        ImpersonationStart start = new(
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
            AuthenticationRules.Hash(InteractiveSessionService.NewRequestId()),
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
        );

        // A subject never impersonates itself.
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.StartImpersonationAsync(
                    start with
                    {
                        ActorSession = own.Session,
                    },
                    default
                )
            )
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                f.Base.Store.StartImpersonationAsync(
                    start with
                    {
                        TargetPolicy = start.TargetPolicy with
                        {
                            RequiredAssurance =
                                AuthenticationAssurance.PhishingResistant,
                        },
                    },
                    default
                )
            )
        );
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.StartImpersonationAsync(
                    start with
                    {
                        AbsoluteLifetime = TimeSpan.FromSeconds(30),
                    },
                    default
                )
            )
        );

        await f.Base.Store.StartImpersonationAsync(start, default);
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.StartImpersonationAsync(
                    start with
                    {
                        ApplicationId = "other-product",
                    },
                    default
                )
            )
        );
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.StartImpersonationAsync(
                    start with
                    {
                        Client = client with
                        {
                            Binding = AuthenticationRules.Token(),
                        },
                    },
                    default
                )
            )
        );
        Assert.True(
            (
                await f.Base.Store.StartImpersonationAsync(start, default)
            ).Replayed
        );
    }

    [Fact]
    public async Task AContextSelectionRechecksTheSession()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();

        Assert.Equal(
            "Authentication.InvalidInput",
            await CodeAsync(() =>
                f.Base.Store.SelectSessionContextAsync(
                    grant.Session,
                    f.Client(grant),
                    " ",
                    now,
                    default
                )
            )
        );
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.SelectSessionContextAsync(
                    grant.Session with
                    {
                        ApplicationId = "other-product",
                    },
                    f.Client(grant),
                    "team-1",
                    now,
                    default
                )
            )
        );
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.SelectSessionContextAsync(
                    grant.Session,
                    f.Client(grant) with
                    {
                        Binding = AuthenticationRules.Token(),
                    },
                    "team-1",
                    now,
                    default
                )
            )
        );

        SessionGrant impersonation = await SessionListTests.ImpersonateAsync(
            f,
            SessionListTests.Other
        );
        await StaleActorAsync(f, impersonation);
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.SelectSessionContextAsync(
                    impersonation.Session,
                    f.Client(impersonation),
                    "team-1",
                    f.Base.Clock.GetUtcNow(),
                    default
                )
            )
        );
    }

    [Fact]
    public async Task ARevokeRechecksTheInitiatingSession()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();

        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.RevokeOtherSessionsAsync(
                    grant.Session with
                    {
                        ApplicationId = "other-product",
                    },
                    now,
                    default
                )
            )
        );
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.RevokeOtherSessionsAsync(
                    grant.Session with
                    {
                        BindingHash = AuthenticationRules.Hash("other"),
                    },
                    now,
                    default
                )
            )
        );
    }

    private static async Task<SessionStart> StartAsync(SessionFixture f)
    {
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        return new(
            f.Base.Subject,
            "test-product",
            client,
            AuthenticationRules.Hash(proof.Token),
            AuthenticationRules.Hash(InteractiveSessionService.NewRequestId()),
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
        );
    }

    private static SessionRefresh Refresh(
        SessionFixture f,
        SessionGrant grant
    ) =>
        new(
            AuthenticationRules.Hash(grant.RefreshToken),
            AuthenticationRules.Hash(InteractiveSessionService.NewRequestId()),
            "test-product",
            f.Client(grant),
            new(
                AuthenticationRules.Token(),
                AuthenticationRules.Token(),
                grant.Binding
            ),
            f.Principals.Policy,
            f.Base.Clock.GetUtcNow(),
            TimeSpan.FromMinutes(5),
            TimeSpan.FromDays(14),
            TimeSpan.FromSeconds(30)
        );

    // Moves the staff session version recorded on the impersonation row, as
    // a staff revoke that missed it would.
    private static async Task StaleActorAsync(
        SessionFixture f,
        SessionGrant impersonation
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        await context
            .Set<InteractiveSessionRecord>()
            .Where(value => value.Id == impersonation.Session.Id)
            .ExecuteUpdateAsync(update =>
                update.SetProperty(
                    value => value.ActorSessionVersion,
                    value => value.ActorSessionVersion + 1
                )
            );
    }

    private static async Task<string> CodeAsync(Func<Task> action) =>
        (await Assert.ThrowsAsync<StrongAuthenticationException>(action)).Code;
}
