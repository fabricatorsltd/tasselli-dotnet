using System.Text.Json.Nodes;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.Common;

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

        SessionGrant impersonation = await SessionListTests.ImpersonateAsync(
            f,
            SessionListTests.Other
        );
        Assert.Equal(
            ImpersonationRefusedError.DefaultCode,
            await CodeAsync(() =>
                f.Base.Store.ElevateSessionAsync(
                    request with
                    {
                        Session = impersonation.Session,
                        Client = f.Client(impersonation),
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

    [Fact]
    public async Task ALoginProofIsRedeemedOnlyBeforeItsExpiry()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionStart start = await StartAsync(f);
        DateTimeOffset expiry = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!
            .Completions.Single(value => value.TokenHash == start.ProofHash)
            .ExpiresAt;

        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.StartSessionAsync(
                    start with
                    {
                        Now = expiry,
                    },
                    default
                )
            )
        );
        Assert.False(
            (
                await f.Base.Store.StartSessionAsync(
                    start with
                    {
                        Now = expiry.AddTicks(-1),
                    },
                    default
                )
            ).Replayed
        );
    }

    // A person sees and ends the sessions of one application, so only those
    // count.
    [Fact]
    public async Task TheSessionLimitCountsOneApplication()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        await f.LoginAsync();
        SessionStart second = await StartAsync(f) with { MaximumSessions = 1 };
        Assert.Equal(
            "Authentication.SessionLimit",
            await CodeAsync(() =>
                f.Base.Store.StartSessionAsync(second, default)
            )
        );
        await using (
            StrongAuthenticationTests.AuthenticationContext db =
                f.Base.Factory.CreateDbContext()
        )
        {
            await db.Set<InteractiveSessionRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ApplicationId, "other")
                );
        }

        Assert.NotNull(await f.Base.Store.StartSessionAsync(second, default));
    }

    [Fact]
    public async Task TheSessionLimitSkipsASessionAtItsIdleExpiry()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant first = await f.Base.Store.StartSessionAsync(
            await StartAsync(f) with
            {
                RefreshLifetime = TimeSpan.FromSeconds(30),
            },
            default
        );
        SessionStart second = await StartAsync(f) with { MaximumSessions = 1 };

        Assert.Equal(
            "Authentication.SessionLimit",
            await CodeAsync(() =>
                f.Base.Store.StartSessionAsync(
                    second with
                    {
                        Now = first.RefreshExpiresAt.AddTicks(-1),
                    },
                    default
                )
            )
        );
        await f.Base.Store.StartSessionAsync(
            second with
            {
                Now = first.RefreshExpiresAt,
            },
            default
        );
    }

    [Fact]
    public async Task ALoginReplayEndsAtItsRetryWindowAndAtItsAccessExpiry()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionStart shortAccess = await StartAsync(f) with
        {
            AccessLifetime = TimeSpan.FromMinutes(1),
            RetryWindow = TimeSpan.FromMinutes(5),
        };
        SessionStart shortRetry = await StartAsync(f);
        await f.Base.Store.StartSessionAsync(shortAccess, default);
        await f.Base.Store.StartSessionAsync(shortRetry, default);

        foreach (
            (SessionStart start, DateTimeOffset end) in new[]
            {
                (shortAccess, shortAccess.Now + shortAccess.AccessLifetime),
                (shortRetry, shortRetry.Now + shortRetry.RetryWindow),
            }
        )
        {
            Assert.True(
                (
                    await f.Base.Store.StartSessionAsync(
                        start with
                        {
                            Now = end.AddTicks(-1),
                        },
                        default
                    )
                ).Replayed
            );
            Assert.Equal(
                Invalid,
                await CodeAsync(() =>
                    f.Base.Store.StartSessionAsync(
                        start with
                        {
                            Now = end,
                        },
                        default
                    )
                )
            );
        }
    }

    [Fact]
    public async Task ARotatedRefreshTokenRevokesAtTheEndOfItsRetryWindow()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionStart start = await StartAsync(f) with
        {
            RefreshLifetime = TimeSpan.FromMinutes(10),
        };
        SessionGrant grant = await f.Base.Store.StartSessionAsync(
            start,
            default
        );
        SessionRefresh refresh = Refresh(f, grant) with
        {
            Now = start.Now.AddMinutes(1),
            RefreshLifetime = TimeSpan.FromMinutes(10),
        };
        Assert.NotNull(
            await f.Base.Store.RefreshSessionAsync(refresh, default)
        );
        DateTimeOffset retryUntil = refresh.Now + refresh.RetryWindow;

        Assert.NotNull(
            await f.Base.Store.RefreshSessionAsync(
                refresh with
                {
                    Now = retryUntil.AddTicks(-1),
                },
                default
            )
        );
        // Past the retry window a reuse revokes the session.
        Assert.Null(
            await f.Base.Store.RefreshSessionAsync(
                refresh with
                {
                    Now = retryUntil,
                },
                default
            )
        );
    }

    [Fact]
    public async Task AnAccessTokenReadsOnlyBeforeItsExpiryAndTheIdleExpiry()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionStart start = await StartAsync(f);
        SessionGrant grant = await f.Base.Store.StartSessionAsync(
            start,
            default
        );
        string access = AuthenticationRules.Hash(grant.AccessToken);

        Assert.Null(await ReadAsync(f, grant, access, grant.AccessExpiresAt));
        Assert.NotNull(
            await ReadAsync(
                f,
                grant,
                access,
                grant.AccessExpiresAt.AddTicks(-1)
            )
        );

        // A refresh shortens the idle expiry below the first access token's.
        SessionGrant refreshed = (
            await f.Base.Store.RefreshSessionAsync(
                Refresh(f, grant) with
                {
                    Now = start.Now.AddMinutes(1),
                    RefreshLifetime = TimeSpan.FromMinutes(1),
                },
                default
            )
        )!;
        Assert.True(refreshed.RefreshExpiresAt < grant.AccessExpiresAt);
        Assert.Null(
            await ReadAsync(f, grant, access, refreshed.RefreshExpiresAt)
        );
        Assert.NotNull(
            await ReadAsync(
                f,
                grant,
                access,
                refreshed.RefreshExpiresAt.AddTicks(-1)
            )
        );
    }

    [Fact]
    public async Task ASessionIsListedOnlyBeforeItsIdleExpiry()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.Base.Store.StartSessionAsync(
            await StartAsync(f) with
            {
                RefreshLifetime = TimeSpan.FromMinutes(1),
            },
            default
        );

        Assert.Empty(
            await f.Base.Store.ListSessionsAsync(
                grant.Session,
                grant.RefreshExpiresAt,
                10,
                default
            )
        );
        Assert.Single(
            await f.Base.Store.ListSessionsAsync(
                grant.Session,
                grant.RefreshExpiresAt.AddTicks(-1),
                10,
                default
            )
        );
    }

    [Fact]
    public async Task APruneAcceptsBatchesOfOneAndOneThousand()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();

        Assert.Equal(0, await f.Base.Store.PruneSessionsAsync(now, 1, default));
        Assert.Equal(
            0,
            await f.Base.Store.PruneSessionsAsync(now, 1000, default)
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            f.Base.Store.PruneSessionsAsync(now, 1001, default)
        );
    }

    [Fact]
    public async Task APruneTakesTokensAndSessionsFromTheirExpiryInstant()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionStart start = await StartAsync(f) with
        {
            AccessLifetime = TimeSpan.FromMinutes(1),
            RefreshLifetime = TimeSpan.FromMinutes(2),
        };
        SessionGrant grant = await f.Base.Store.StartSessionAsync(
            start,
            default
        );
        string access = AuthenticationRules.Hash(grant.AccessToken);

        await PruneAsync(f, grant.AccessExpiresAt.AddTicks(-1));
        Assert.True(await TokenExistsAsync(f, access));
        await PruneAsync(f, grant.AccessExpiresAt);
        Assert.False(await TokenExistsAsync(f, access));

        await PruneAsync(f, grant.RefreshExpiresAt.AddTicks(-1));
        Assert.True(await SessionExistsAsync(f, grant.Session.Id));
        await PruneAsync(f, grant.RefreshExpiresAt);
        Assert.False(await SessionExistsAsync(f, grant.Session.Id));
    }

    [Fact]
    public async Task APruneDropsARetryResponseFromTheEndOfItsWindow()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionStart start = await StartAsync(f);
        SessionGrant grant = await f.Base.Store.StartSessionAsync(
            start,
            default
        );
        SessionRefresh refresh = Refresh(f, grant) with
        {
            Now = start.Now.AddMinutes(1),
        };
        await f.Base.Store.RefreshSessionAsync(refresh, default);
        DateTimeOffset retryUntil = refresh.Now + refresh.RetryWindow;
        string used = AuthenticationRules.Hash(grant.RefreshToken);

        await PruneAsync(f, retryUntil.AddTicks(-1));
        Assert.True(await ResponseKeptAsync(f, used));
        await PruneAsync(f, retryUntil);
        Assert.False(await ResponseKeptAsync(f, used));
    }

    [Fact]
    public Task APruneTakesChallengesFromTheirExpiryInstant() =>
        ChallengePruneAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresPruneTakesChallengesFromTheirExpiryInstant() =>
        ChallengePruneAsync(true);

    [Fact]
    public Task APruneRacingRenewalsOfExpiredChallengesLosesNone() =>
        ChallengeRenewalRaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAPruneRacingRenewalsOfExpiredChallengesLosesNone() =>
        ChallengeRenewalRaceAsync(true);

    // As an approval renews the expired pointer of its browser, between the
    // read of its key and the delete.
    [Fact]
    public async Task APruneKeepsAChallengeRenewedSinceItsRead()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        AuthenticationChallenge[] expired = await ExpiredChallengesAsync(f, 3);
        DateTimeOffset now = f.Clock.GetUtcNow();
        string? renewed = null;
        f.Commands.Before = _ =>
        {
            f.Commands.Before = null;
            using StrongAuthenticationTests.AuthenticationContext other =
                f.Factory.CreateDbContext();
            renewed = other
                .Set<AuthenticationChallengeRecord>()
                .OrderBy(row => row.Key)
                .Select(row => row.Key)
                .First();
            other
                .Set<AuthenticationChallengeRecord>()
                .Where(row => row.Key == renewed)
                .ExecuteUpdate(update =>
                    update.SetProperty(
                        row => row.ExpiresUtcTicks,
                        now.AddMinutes(1).UtcTicks
                    )
                );
        };

        Assert.Equal(2, await f.Store.PruneSessionsAsync(now, 100, default));

        AuthenticationChallenge kept = Assert.Single(expired, challenge =>
            AuthenticationRules.Hash(challenge.Id) == renewed
        );
        Assert.True(await ChallengeExistsAsync(f, kept.Id));
        // One statement per row.
        Assert.Equal(3, f.Commands.Of("DELETE", "authentication_challenges"));
    }

    [Fact]
    public async Task APruneTakesExpiredChallengesInBatches()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        TotpEnrollment enrollment = await f.Service.BeginTotpEnrollmentAsync(
            "Device"
        );
        AuthenticationChallenge begun = (
            await f.Store.ReadChallengeAsync(enrollment.ChallengeId, default)
        )!;
        string[] ids = new string[3];
        for (int index = 0; index < ids.Length; index++)
        {
            ids[index] = AuthenticationRules.Token();
            await f.Store.CreateChallengeAsync(
                begun with
                {
                    Id = ids[index],
                    ExpiresAt = begun.CreatedAt.AddTicks(index + 1),
                },
                default
            );
        }
        DateTimeOffset expiry = begun.CreatedAt.AddTicks(ids.Length);

        Assert.Equal(2, await f.Store.PruneSessionsAsync(expiry, 2, default));
        Assert.False(await ChallengeExistsAsync(f, ids[0]));
        Assert.False(await ChallengeExistsAsync(f, ids[1]));
        Assert.True(await ChallengeExistsAsync(f, ids[2]));
        Assert.Equal(1, await f.Store.PruneSessionsAsync(expiry, 2, default));
        Assert.Equal(0, await f.Store.PruneSessionsAsync(expiry, 2, default));
        Assert.True(await ChallengeExistsAsync(f, begun.Id));
    }

    [Fact]
    public async Task APruneWithoutTheChallengeMappingTakesSessionsOnly()
    {
        string path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-sessions-" + Guid.NewGuid().ToString("N") + ".db"
        );
        var factory = new PooledDbContextFactory<SessionsOnlyContext>(
            new DbContextOptionsBuilder<SessionsOnlyContext>()
                .UseSqlite("Data Source=" + path + ";Pooling=False")
                .Options
        );
        try
        {
            await using (
                SessionsOnlyContext context =
                    await factory.CreateDbContextAsync()
            )
            {
                await context.Database.EnsureCreatedAsync();
            }
            var store = new EfStrongAuthenticationStore<SessionsOnlyContext>(
                factory,
                new DataProtectionAuthenticationStateProtector(
                    new EphemeralDataProtectionProvider()
                )
            );

            Assert.Equal(
                0,
                await store.PruneSessionsAsync(
                    DateTimeOffset.UtcNow,
                    100,
                    default
                )
            );
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task AnAssuranceRaiseNeedsAnAccessTokenBeforeItsExpiry()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        await f.Base.EnrollTotpAsync();
        SessionGrant grant = await f.LoginAsync();
        SessionAssuranceRaise request = new(
            grant.Session,
            f.Client(grant),
            AuthenticationRules.Hash(grant.AccessToken),
            StrongAuthenticationMethods.Totp,
            new(
                AuthenticationRules.Token(),
                AuthenticationRules.Token(),
                grant.Binding
            ),
            f.Principals.Policy,
            grant.AccessExpiresAt,
            TimeSpan.FromMinutes(5)
        );

        Assert.Null(
            await f.Base.Store.RaiseSessionAssuranceAsync(request, default)
        );
        Assert.NotNull(
            await f.Base.Store.RaiseSessionAssuranceAsync(
                request with
                {
                    Now = grant.AccessExpiresAt.AddTicks(-1),
                },
                default
            )
        );
        // The login's retry window went with its response.
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        Assert.False(
            await context
                .Set<InteractiveSessionTokenRecord>()
                .AnyAsync(row =>
                    row.RetryUntilUtcTicks != null
                    || row.ProtectedResponse != null
                )
        );
    }

    [Fact]
    public async Task AStepUpProofAndTheElevationItOpensEndAtTheirExpiry()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();
        string proof = await StepUpProofAsync(f, grant, now, now.AddMinutes(1));
        SessionElevationRequest request = new(
            grant.Session,
            f.Client(grant),
            proof,
            f.Principals.Policy with
            {
                ElevationLifetime = TimeSpan.FromMinutes(5),
            },
            now.AddMinutes(1)
        );

        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() =>
                f.Base.Store.ElevateSessionAsync(request, default)
            )
        );
        SessionElevation elevation = (
            await f.Base.Store.ElevateSessionAsync(
                request with
                {
                    Now = request.Now.AddTicks(-1),
                },
                default
            )
        ).Elevation!;
        Assert.Equal(now.AddMinutes(5), elevation.ExpiresAt);

        // A retry of the consumed proof finds the elevation only while open.
        Assert.NotNull(
            (
                await f.Base.Store.ElevateSessionAsync(
                    request with
                    {
                        Now = elevation.ExpiresAt.AddTicks(-1),
                    },
                    default
                )
            ).Elevation
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() =>
                f.Base.Store.ElevateSessionAsync(
                    request with
                    {
                        Now = elevation.ExpiresAt,
                    },
                    default
                )
            )
        );
    }

    [Fact]
    public async Task OnlyAnUnboundDeviceKeyProofOpensAnElevation()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();
        SessionElevationRequest request = new(
            grant.Session,
            f.Client(grant),
            await StepUpProofAsync(
                f,
                grant,
                now,
                now.AddMinutes(1),
                StrongAuthenticationMethods.DeviceKey,
                "action-challenge"
            ),
            f.Principals.Policy with
            {
                Methods =
                    f.Principals.Policy.Methods
                    | StrongAuthenticationMethods.DeviceKey,
                ElevationLifetime = TimeSpan.FromMinutes(5),
            },
            now
        );

        // A proof signed for an action belongs to its verification.
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() =>
                f.Base.Store.ElevateSessionAsync(request, default)
            )
        );
        SessionElevation elevation = (
            await f.Base.Store.ElevateSessionAsync(
                request with
                {
                    ProofHash = await StepUpProofAsync(
                        f,
                        grant,
                        now,
                        now.AddMinutes(1),
                        StrongAuthenticationMethods.DeviceKey
                    ),
                },
                default
            )
        ).Elevation!;
        Assert.Equal(StrongAuthenticationMethods.DeviceKey, elevation.Method);

        // The next request reads the elevated session back.
        SessionState read = (
            await ReadAsync(
                f,
                grant,
                AuthenticationRules.Hash(grant.AccessToken),
                now
            )
        )!;
        Assert.Equal(elevation, read.Elevation);
    }

    [Fact]
    public async Task AnElevationEndingWithItsSessionStillDecodes()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionStart start = await StartAsync(f) with
        {
            AbsoluteLifetime = TimeSpan.FromMinutes(2),
        };
        SessionGrant grant = await f.Base.Store.StartSessionAsync(
            start,
            default
        );
        SessionState elevated = await f.Base.Store.ElevateSessionAsync(
            new(
                grant.Session,
                f.Client(grant),
                await StepUpProofAsync(
                    f,
                    grant,
                    start.Now,
                    start.Now.AddMinutes(1)
                ),
                f.Principals.Policy with
                {
                    ElevationLifetime = TimeSpan.FromMinutes(5),
                },
                start.Now
            ),
            default
        );
        Assert.Equal(elevated.AbsoluteExpiresAt, elevated.Elevation!.ExpiresAt);

        SessionState read = (
            await ReadAsync(
                f,
                grant,
                AuthenticationRules.Hash(grant.AccessToken),
                start.Now.AddMinutes(1)
            )
        )!;
        Assert.Equal(elevated.Elevation, read.Elevation);
    }

    [Fact]
    public async Task AStoredElevationEndingWhereItStartedIsRefused()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();
        await f.Base.Store.ElevateSessionAsync(
            new(
                grant.Session,
                f.Client(grant),
                await StepUpProofAsync(f, grant, now, now.AddMinutes(1)),
                f.Principals.Policy with
                {
                    ElevationLifetime = TimeSpan.FromMinutes(5),
                },
                now
            ),
            default
        );
        await ResealAsync(f, grant.Session.Id, stored =>
            stored["Elevation"]!["ExpiresAt"] = stored["Elevation"]![
                "AuthenticatedAt"
            ]!.DeepClone()
        );

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ReadAsync(
                f,
                grant,
                AuthenticationRules.Hash(grant.AccessToken),
                now
            )
        );
    }

    [Fact]
    public async Task ARestrictionEndingBeforeItsSessionStillDecodes()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionStart start = await StartAsync(f) with
        {
            Restriction = new(
                SessionRestrictionKind.SetupRequired,
                TimeSpan.FromHours(1)
            ),
        };
        SessionGrant grant = await f.Base.Store.StartSessionAsync(
            start,
            default
        );
        await using (
            StrongAuthenticationTests.AuthenticationContext context =
                f.Base.Factory.CreateDbContext()
        )
        {
            await context
                .Set<InteractiveSessionRecord>()
                .Where(value => value.Id == grant.Session.Id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        value => value.AbsoluteExpiresUtcTicks,
                        value => value.AbsoluteExpiresUtcTicks + 1
                    )
                );
        }

        SessionState read = (
            await ReadAsync(
                f,
                grant,
                AuthenticationRules.Hash(grant.AccessToken),
                start.Now
            )
        )!;
        Assert.Equal(grant.Session.Restriction, read.Restriction);
    }

    [Fact]
    public async Task AnImpersonationNeedsALiveStaffSessionAndABoundedLifetime()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant staff = await SessionListTests.LoginAsync(
            f,
            SessionListTests.Other
        );
        DateTimeOffset now = f.Base.Clock.GetUtcNow();

        await StaffExpiryAsync(f, staff, now.UtcTicks);
        Assert.Equal(
            Invalid,
            await CodeAsync(() =>
                f.Base.Store.StartImpersonationAsync(
                    Impersonation(f, staff, now, TimeSpan.FromHours(1)),
                    default
                )
            )
        );
        await StaffExpiryAsync(f, staff, now.UtcTicks + 1);
        await f.Base.Store.StartImpersonationAsync(
            Impersonation(f, staff, now, TimeSpan.FromMinutes(1)),
            default
        );

        SessionGrant longest = await SessionListTests.LoginAsync(
            f,
            SessionListTests.Other
        );
        await f.Base.Store.StartImpersonationAsync(
            Impersonation(f, longest, now, TimeSpan.FromHours(8)),
            default
        );
    }

    [Fact]
    public async Task AContextIdOfTheMaximumLengthIsSelected()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        string contextId = new('c', 128);

        Assert.Equal(
            contextId,
            (
                await f.Base.Store.SelectSessionContextAsync(
                    grant.Session,
                    f.Client(grant),
                    contextId,
                    f.Base.Clock.GetUtcNow(),
                    default
                )
            ).ContextId
        );
    }

    [Fact]
    public async Task ARevokeThatEndsNoSessionIsNotAudited()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();

        await f.Base.Store.RevokeSessionAsync(
            grant.Session,
            Guid.NewGuid(),
            now,
            false,
            default
        );
        Assert.Equal(0, await RevokedAuditsAsync(f));
        await f.Base.Store.RevokeSessionAsync(
            grant.Session,
            grant.Session.Id,
            now,
            false,
            default
        );
        Assert.Equal(1, await RevokedAuditsAsync(f));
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

    private static Task<SessionState?> ReadAsync(
        SessionFixture f,
        SessionGrant grant,
        string accessHash,
        DateTimeOffset now
    ) =>
        f.Base.Store.ReadSessionAsync(
            accessHash,
            false,
            "test-product",
            f.Client(grant),
            now,
            default
        );

    // A step-up proof on the account, bound to the grant's client.
    private static async Task<string> StepUpProofAsync(
        SessionFixture f,
        SessionGrant grant,
        DateTimeOffset authenticatedAt,
        DateTimeOffset expiresAt,
        StrongAuthenticationMethods method =
            StrongAuthenticationMethods.Primary,
        string? actionChallengeId = null
    )
    {
        AuthenticationAccount account = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        string proof = AuthenticationRules.Hash(AuthenticationRules.Token());
        Assert.True(
            await f.Base.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Completions = account.Completions.Add(
                            new(
                                proof,
                                method,
                                "test-product",
                                grant.Binding,
                                AuthenticationPurpose.StepUp,
                                AuthenticationAssurance.Primary,
                                authenticatedAt,
                                expiresAt,
                                account.SecurityVersion,
                                account.SessionVersion
                            )
                            {
                                ActionChallengeId = actionChallengeId,
                            }
                        ),
                    },
                    account.Version,
                    null,
                    authenticatedAt,
                    3,
                    "Test.StepUp"
                ),
                default
            )
        );
        return proof;
    }

    // Rewrites the protected authentication of a session row.
    private static async Task ResealAsync(
        SessionFixture f,
        Guid sessionId,
        Action<JsonNode> change
    )
    {
        string purpose = "session:" + sessionId.ToString("N");
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        InteractiveSessionRecord row = await context
            .Set<InteractiveSessionRecord>()
            .SingleAsync(value => value.Id == sessionId);
        JsonNode stored = JsonNode.Parse(
            f.Base.StateProtector.Unprotect(
                purpose,
                row.ProtectedAuthentication
            )
        )!;
        change(stored);
        row.ProtectedAuthentication = f.Base.StateProtector.Protect(
            purpose,
            stored.ToJsonString()
        );
        await context.SaveChangesAsync();
    }

    private static ImpersonationStart Impersonation(
        SessionFixture f,
        SessionGrant staff,
        DateTimeOffset now,
        TimeSpan lifetime
    )
    {
        SessionClient client = f.NewClient();
        return new(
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
            now,
            TimeSpan.FromMinutes(5),
            lifetime,
            TimeSpan.FromSeconds(30)
        );
    }

    private static async Task StaffExpiryAsync(
        SessionFixture f,
        SessionGrant staff,
        long ticks
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        await context
            .Set<InteractiveSessionRecord>()
            .Where(value => value.Id == staff.Session.Id)
            .ExecuteUpdateAsync(update =>
                update.SetProperty(
                    value => value.AbsoluteExpiresUtcTicks,
                    ticks
                )
            );
    }

    private static Task<int> PruneAsync(SessionFixture f, DateTimeOffset now) =>
        f.Base.Store.PruneSessionsAsync(now, 100, default);

    // A challenge goes at its expiry instant, consumed or not, and a
    // completion with a purged one answers as with an expired one.
    private static async Task ChallengePruneAsync(bool postgres)
    {
        await using var f = new StrongAuthenticationTests.AuthenticationFixture(
            postgres
        );
        await f.InitializeAsync();
        TotpEnrollment enrollment = await f.Service.BeginTotpEnrollmentAsync(
            "Device"
        );
        AuthenticationChallenge begun = (
            await f.Store.ReadChallengeAsync(enrollment.ChallengeId, default)
        )!;
        var tick = TimeSpan.FromTicks(1);
        AuthenticationChallenge brief = begun with
        {
            Id = AuthenticationRules.Token(),
            ExpiresAt = begun.CreatedAt + tick,
        };
        AuthenticationChallenge next = begun with
        {
            Id = AuthenticationRules.Token(),
            ExpiresAt = begun.CreatedAt + tick + tick,
        };
        await f.Store.CreateChallengeAsync(brief, default);
        await f.Store.CreateChallengeAsync(next, default);
        f.Clock.Advance(tick);
        Task CompleteBriefAsync() =>
            f.Service.CompleteTotpEnrollmentAsync(
                brief.Id,
                f.Code(enrollment.SharedSecret)
            );

        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(CompleteBriefAsync)
        );
        Assert.Equal(
            1,
            await f.Store.PruneSessionsAsync(f.Clock.GetUtcNow(), 100, default)
        );
        Assert.False(await ChallengeExistsAsync(f, brief.Id));
        Assert.True(await ChallengeExistsAsync(f, next.Id));
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(CompleteBriefAsync)
        );

        await f.Service.CompleteTotpEnrollmentAsync(
            enrollment.ChallengeId,
            f.Code(enrollment.SharedSecret)
        );
        f.Clock.Advance(tick);
        Assert.Equal(
            1,
            await f.Store.PruneSessionsAsync(f.Clock.GetUtcNow(), 100, default)
        );
        Assert.False(await ChallengeExistsAsync(f, next.Id));
        Assert.True(await ChallengeExistsAsync(f, begun.Id));
        f.Clock.Advance(begun.ExpiresAt - f.Clock.GetUtcNow() - tick);
        Assert.Equal(
            0,
            await f.Store.PruneSessionsAsync(f.Clock.GetUtcNow(), 100, default)
        );
        f.Clock.Advance(tick);
        Assert.Equal(
            1,
            await f.Store.PruneSessionsAsync(f.Clock.GetUtcNow(), 100, default)
        );
        Assert.False(await ChallengeExistsAsync(f, begun.Id));
    }

    // Each challenge is expired. A renewal rewrites it before the prune
    // deletes it, or inserts it again after: either way it is there, and no
    // command fails, a retried one included.
    private static async Task ChallengeRenewalRaceAsync(bool postgres)
    {
        await using var f = new StrongAuthenticationTests.AuthenticationFixture(
            postgres
        );
        await f.InitializeAsync();
        AuthenticationChallenge[] expired = await ExpiredChallengesAsync(f, 40);
        DateTimeOffset now = f.Clock.GetUtcNow();

        var prune = Task.Run(async () =>
        {
            for (int pass = 0; pass < 5; pass++)
            {
                await f.Store.PruneSessionsAsync(now, 1000, default);
            }
        });
        // Bounded: the other tests of the run share the server's connections.
        await Parallel.ForEachAsync(
            expired,
            new ParallelOptions { MaxDegreeOfParallelism = 16 },
            async (challenge, token) =>
                Assert.True(
                    await f.Store.UpdateChallengeAsync(
                        challenge with
                        {
                            CreatedAt = now,
                            ExpiresAt = now.AddMinutes(2),
                        },
                        -1,
                        now,
                        null,
                        token
                    )
                )
        );
        await prune;

        Assert.Equal(0, f.Commands.Failures);
        foreach (AuthenticationChallenge challenge in expired)
        {
            Assert.True(await ChallengeExistsAsync(f, challenge.Id));
        }
    }

    // The only challenges of the store, all expired at the fixture's now.
    private static async Task<AuthenticationChallenge[]> ExpiredChallengesAsync(
        StrongAuthenticationTests.AuthenticationFixture f,
        int count
    )
    {
        TotpEnrollment enrollment = await f.Service.BeginTotpEnrollmentAsync(
            "Device"
        );
        AuthenticationChallenge begun = (
            await f.Store.ReadChallengeAsync(enrollment.ChallengeId, default)
        )!;
        AuthenticationChallenge[] challenges =
        [
            begun,
            .. Enumerable
                .Range(1, count - 1)
                .Select(_ => begun with { Id = AuthenticationRules.Token() }),
        ];
        foreach (AuthenticationChallenge challenge in challenges.Skip(1))
        {
            await f.Store.CreateChallengeAsync(challenge, default);
        }
        f.Clock.Advance(begun.ExpiresAt - f.Clock.GetUtcNow());
        return challenges;
    }

    private static async Task<bool> ChallengeExistsAsync(
        StrongAuthenticationTests.AuthenticationFixture f,
        string id
    )
    {
        string key = AuthenticationRules.Hash(id);
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationChallengeRecord>()
            .AnyAsync(value => value.Key == key);
    }

    private static async Task<bool> TokenExistsAsync(
        SessionFixture f,
        string hash
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        return await context
            .Set<InteractiveSessionTokenRecord>()
            .AnyAsync(value => value.Hash == hash);
    }

    private static async Task<bool> ResponseKeptAsync(
        SessionFixture f,
        string hash
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        return await context
            .Set<InteractiveSessionTokenRecord>()
            .AnyAsync(value =>
                value.Hash == hash && value.ProtectedResponse != null
            );
    }

    private static async Task<bool> SessionExistsAsync(
        SessionFixture f,
        Guid id
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        return await context
            .Set<InteractiveSessionRecord>()
            .AnyAsync(value => value.Id == id);
    }

    private static async Task<int> RevokedAuditsAsync(SessionFixture f)
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row =>
                row.EventCode == "Authentication.SessionRevoked"
            );
    }

    private static async Task<string> CodeAsync(Func<Task> action) =>
        (await Assert.ThrowsAsync<StrongAuthenticationException>(action)).Code;

    // The session tables of a host that maps no challenges.
    private sealed class SessionsOnlyContext(
        DbContextOptions<SessionsOnlyContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new InteractiveSessionTokenConfiguration()
            );
        }
    }
}
