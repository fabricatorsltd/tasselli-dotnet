using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class InteractiveSessionTests
{
    [Fact]
    public async Task TrustedIdentityInvalidationCancelsSessionsAndPendingProofsWithoutAnActiveCaller()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        await f.Base.Store.InvalidateSubjectAsync(
            f.Base.Subject,
            Guid.NewGuid(),
            f.Base.Clock.GetUtcNow(),
            default
        );
        SessionGrant first = await f.LoginAsync();
        SessionClient pending = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(pending);
        var securityEvent = Guid.NewGuid();
        await f.Base.Store.InvalidateSubjectAsync(
            f.Base.Subject,
            securityEvent,
            f.Base.Clock.GetUtcNow(),
            default
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(first.AccessToken, f.Client(first))
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.LoginAsync(
                f.Base.Subject,
                proof.Token,
                InteractiveSessionService.NewRequestId(),
                pending
            )
        );
        SessionGrant fresh = await f.LoginAsync();
        Assert.Equal(2, fresh.Session.Authentication.SessionVersion);
        await f.Base.Store.InvalidateSubjectAsync(
            f.Base.Subject,
            securityEvent,
            f.Base.Clock.GetUtcNow(),
            default
        );
        await f.Sessions.AuthenticateAsync(fresh.AccessToken, f.Client(fresh));
    }

    [Fact]
    public async Task PruningRetiresRetrySecretsAndExpiredFamiliesWithoutRemovingLiveReplayEvidence()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant first = await f.LoginAsync();
        await f.Sessions.RefreshAsync(
            first.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(first)
        );
        f.Base.Clock.Advance(TimeSpan.FromSeconds(31));
        await f.Base.Store.PruneSessionsAsync(
            f.Base.Clock.GetUtcNow(),
            1000,
            default
        );
        await using (
            StrongAuthenticationTests.AuthenticationContext db =
                f.Base.Factory.CreateDbContext()
        )
        {
            Assert.All(
                await db.Set<InteractiveSessionTokenRecord>().ToArrayAsync(),
                row =>
                {
                    Assert.Null(row.ProtectedResponse);
                    Assert.Null(row.RetryUntilUtcTicks);
                }
            );
            Assert.Single(
                await db.Set<InteractiveSessionTokenRecord>()
                    .Where(row => row.UsedUtcTicks != null)
                    .ToListAsync()
            );
        }
        f.Base.Clock.Advance(TimeSpan.FromDays(31));
        await f.Base.Store.PruneSessionsAsync(
            f.Base.Clock.GetUtcNow(),
            1000,
            default
        );
        await using StrongAuthenticationTests.AuthenticationContext empty =
            f.Base.Factory.CreateDbContext();
        Assert.Empty(
            await empty.Set<InteractiveSessionRecord>().ToArrayAsync()
        );
        Assert.Empty(
            await empty.Set<InteractiveSessionTokenRecord>().ToArrayAsync()
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task LoginAccessRefreshAndLogoutShareTheSameStateMachine(
        SessionProfile profile
    )
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant first = await f.LoginAsync(profile);
        SessionClient client = f.Client(first);
        SessionIdentity identity = await f.Sessions.AuthenticateAsync(
            first.AccessToken,
            client
        );
        Assert.Equal(f.Base.Subject, identity.Session.Authentication.Subject);
        Assert.Equal(first.AccessExpiresAt, identity.Session.TokenExpiresAt);
        Assert.Null(first.Session.TokenExpiresAt);
        f.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(first.AccessToken, client)
        );
        SessionGrant next = await f.Sessions.RefreshAsync(
            first.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            client
        );
        Assert.Equal(first.Session.Id, next.Session.Id);
        Assert.Equal(first.Session.Authentication, next.Session.Authentication);
        Assert.NotEqual(first.AccessToken, next.AccessToken);
        Assert.Equal(
            next.AccessExpiresAt,
            (await f.Sessions.AuthenticateAsync(next.AccessToken, client))
                .Session
                .TokenExpiresAt
        );
        await f.Sessions.LogoutAsync(next.RefreshToken, client);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(next.AccessToken, client)
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RefreshAsync(
                next.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                client
            )
        );
        await f.Sessions.LogoutAsync(next.RefreshToken, client);
    }

    [Fact]
    public async Task APruneKeepsASessionExtendedSinceItsRead()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant extended = await f.LoginAsync();
        SessionGrant expired = await f.LoginAsync();
        DateTimeOffset now = extended.Session.AbsoluteExpiresAt;
        long later = now.AddDays(1).UtcTicks;
        f.Base.Commands.Before = text =>
        {
            if (!text.Contains("DELETE FROM \"interactive_sessions\""))
            {
                return;
            }
            f.Base.Commands.Before = null;
            using StrongAuthenticationTests.AuthenticationContext db =
                f.Base.Factory.CreateDbContext();
            db.Set<InteractiveSessionRecord>()
                .Where(row => row.Id == extended.Session.Id)
                .ExecuteUpdate(update =>
                    update
                        .SetProperty(row => row.AbsoluteExpiresUtcTicks, later)
                        .SetProperty(row => row.RefreshExpiresUtcTicks, later)
                );
        };

        await f.Base.Store.PruneSessionsAsync(now, 1000, default);

        Assert.Null(f.Base.Commands.Before);
        await using StrongAuthenticationTests.AuthenticationContext left =
            f.Base.Factory.CreateDbContext();
        InteractiveSessionRecord kept = Assert.Single(
            await left.Set<InteractiveSessionRecord>().ToArrayAsync()
        );
        Assert.Equal(extended.Session.Id, kept.Id);
        Assert.NotEqual(expired.Session.Id, kept.Id);
    }

    // A prune deletes the session, or another request revokes it, after the
    // logout read its token: before the store reads the row, or between that
    // read and the update.
    [Theory]
    [InlineData("authentication_accounts", false)]
    [InlineData("interactive_sessions", false)]
    [InlineData("authentication_accounts", true)]
    [InlineData("interactive_sessions", true)]
    public async Task ALogoutOfASessionEndedMeanwhileSucceedsWithoutAnAudit(
        string before,
        bool revoked
    )
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant gone = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync();

        f.Base.Commands.PruneRevokes = revoked;
        f.Base.Commands.Prune = (before, gone.Session.Id);
        await f.Sessions.LogoutAsync(gone.RefreshToken, f.Client(gone));

        Assert.Null(f.Base.Commands.Prune);
        await f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other));
        Assert.Equal(0, await RevokedAuditsAsync(f));
    }

    [Fact]
    public async Task ASessionOfAnErasedAccountEndsItselfButNoOther()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant gone = await f.LoginAsync();
        SessionState state = (
            await f.Sessions.AuthenticateAsync(gone.AccessToken, f.Client(gone))
        ).Session;
        await using (
            StrongAuthenticationTests.AuthenticationContext db =
                f.Base.Factory.CreateDbContext()
        )
        {
            await db.Set<InteractiveSessionRecord>().ExecuteDeleteAsync();
            await db.Set<AuthenticationAccountRecord>().ExecuteDeleteAsync();
        }

        await RevokeAsync(state.Id);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            RevokeAsync(Guid.NewGuid())
        );

        Task RevokeAsync(Guid target) =>
            f.Base.Store.RevokeSessionAsync(
                state,
                target,
                f.Base.Clock.GetUtcNow(),
                false,
                default
            );
    }

    [Fact]
    public async Task ASessionPrunedMeanwhileCannotEndAnother()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant gone = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync();

        f.Base.Commands.Prune = ("authentication_accounts", gone.Session.Id);
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.RevokeAsync(
                    gone.AccessToken,
                    f.Client(gone),
                    other.Session.Id
                )
            );

        Assert.Null(f.Base.Commands.Prune);
        Assert.Equal("Authentication.InvalidSession", error.Code);
        await f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other));
        Assert.Equal(0, await RevokedAuditsAsync(f));
    }

    // Past the check of the caller, the audit follows the target: one row
    // when it ended, none when the prune took it first.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task EndingAnotherSessionIsAuditedWhenItEnded(
        bool callerPruned
    )
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        SessionGrant target = await f.LoginAsync();

        f.Base.Commands.Prune = (
            "interactive_sessions",
            (callerPruned ? caller : target).Session.Id
        );
        await f.Sessions.RevokeAsync(
            caller.AccessToken,
            f.Client(caller),
            target.Session.Id
        );

        Assert.Null(f.Base.Commands.Prune);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(target.AccessToken, f.Client(target))
        );
        Assert.Equal(callerPruned ? 1 : 0, await RevokedAuditsAsync(f));
    }

    [Fact]
    public async Task LostLoginResponseReplaysExactlyOneCommittedSession()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionClient before = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(before);
        string id = InteractiveSessionService.NewRequestId();
        SessionGrant first = await f.Sessions.LoginAsync(
            f.Base.Subject,
            proof.Token,
            id,
            before
        );
        Assert.Equal(
            first,
            await f.Sessions.LoginAsync(f.Base.Subject, proof.Token, id, before)
        );
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.Single(await db.Set<InteractiveSessionRecord>().ToListAsync());
        Assert.Empty(
            (await f.Base.Store.ReadAsync(f.Base.Subject, default))!.Completions
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.LoginAsync(
                f.Base.Subject,
                proof.Token,
                InteractiveSessionService.NewRequestId(),
                before
            )
        );
    }

    [Fact]
    public async Task ParallelSameRequestRefreshesReturnExactlyOneSuccessor()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant first = await f.LoginAsync();
        SessionClient client = f.Client(first);
        string id = InteractiveSessionService.NewRequestId();
        SessionGrant[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(_ =>
                    Task.Run(() =>
                        f.Sessions.RefreshAsync(first.RefreshToken, id, client)
                    )
                )
        );
        Assert.All(results, result => Assert.Equal(results[0], result));
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.Equal(
            2,
            await db.Set<InteractiveSessionTokenRecord>()
                .CountAsync(value => value.Kind == 1)
        );
        Assert.Equal(
            1,
            await db.Set<InteractiveSessionTokenRecord>()
                .CountAsync(value =>
                    value.Kind == 1 && value.UsedUtcTicks != null
                )
        );
    }

    [Fact]
    public async Task CompetingIdsAndSupersededResponsesDoNotKillTheWinner()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant first = await f.LoginAsync();
        SessionClient client = f.Client(first);
        string id = InteractiveSessionService.NewRequestId();
        SessionGrant second = await f.Sessions.RefreshAsync(
            first.RefreshToken,
            id,
            client
        );
        Assert.Equal(
            "Authentication.RefreshConflict",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    f.Sessions.RefreshAsync(
                        first.RefreshToken,
                        InteractiveSessionService.NewRequestId(),
                        client
                    )
                )
            ).Code
        );
        SessionGrant third = await f.Sessions.RefreshAsync(
            second.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            client
        );
        Assert.Equal(
            "Authentication.RefreshSuperseded",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    f.Sessions.RefreshAsync(first.RefreshToken, id, client)
                )
            ).Code
        );
        await f.Sessions.AuthenticateAsync(third.AccessToken, client);
    }

    [Fact]
    public async Task ReplayAfterWindowCommitsFamilyRevocationAndLeavesOtherDevicesAlive()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant first = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync(SessionProfile.Native);
        SessionClient client = f.Client(first);
        SessionGrant next = await f.Sessions.RefreshAsync(
            first.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            client
        );
        f.Base.Clock.Advance(TimeSpan.FromSeconds(31));
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RefreshAsync(
                first.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                client
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(next.AccessToken, client)
        );
        await f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other));
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.Single(
            await db.Set<AuthenticationAuditRecord>()
                .Where(value =>
                    value.EventCode == "Authentication.SessionReplayRevoked"
                )
                .ToListAsync()
        );
        Assert.Equal(
            0,
            (
                await f.Base.Store.ReadAsync(f.Base.Subject, default)
            )!.SessionVersion
        );
    }

    [Fact]
    public async Task APruneWithNothingToDoOnlyReads()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant live = await f.LoginAsync();
        f.Base.Commands.Clear();

        Assert.Equal(
            0,
            await f.Base.Store.PruneSessionsAsync(
                f.Base.Clock.GetUtcNow(),
                1000,
                default
            )
        );

        Assert.True(
            f.Base.Commands.Count == 4 && f.Base.Commands.Of("SELECT", "") == 4,
            f.Base.Commands.ToString()
        );
        await f.Sessions.AuthenticateAsync(live.AccessToken, f.Client(live));
    }

    // The prune clears the retry window with the receipt; the used token is
    // still replay evidence, with the same request id or another.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AReplayAfterThePruneStillRevokesTheFamily(
        bool sameRequest
    )
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant first = await f.LoginAsync();
        SessionClient client = f.Client(first);
        string request = InteractiveSessionService.NewRequestId();
        SessionGrant next = await f.Sessions.RefreshAsync(
            first.RefreshToken,
            request,
            client
        );
        f.Base.Clock.Advance(TimeSpan.FromSeconds(31));
        await f.Base.Store.PruneSessionsAsync(
            f.Base.Clock.GetUtcNow(),
            1000,
            default
        );
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.Null(
            (
                await db.Set<InteractiveSessionTokenRecord>()
                    .SingleAsync(row =>
                        row.Kind == 1 && row.UsedUtcTicks != null
                    )
            ).RetryUntilUtcTicks
        );
        await f.Sessions.AuthenticateAsync(next.AccessToken, client);

        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RefreshAsync(
                first.RefreshToken,
                sameRequest
                    ? request
                    : InteractiveSessionService.NewRequestId(),
                client
            )
        );

        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(next.AccessToken, client)
        );
        Assert.NotNull(
            (
                await db.Set<InteractiveSessionRecord>().SingleAsync()
            ).RevokedUtcTicks
        );
        Assert.Equal(
            1,
            await db.Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.SessionReplayRevoked"
                )
        );
    }

    // The session goes on past the idle time of its first token, with a prune on
    // the way: that token is still known when it comes back.
    [Fact]
    public Task AReplayAfterTheIdleTimeStillRevokesTheFamily() =>
        LateReplayAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAReplayAfterTheIdleTimeStillRevokesTheFamily() =>
        LateReplayAsync(true);

    // A node whose clock runs 2 seconds ahead prunes 29 seconds into the
    // window of 30: a retry is refused, not taken for a replay. After the
    // window the same request is one.
    [Theory]
    [InlineData(true, "Authentication.InvalidSession")]
    [InlineData(false, "Authentication.RefreshConflict")]
    public async Task ARetryAfterAnEarlyPruneIsRefusedAndOnlyAReplayRevokes(
        bool sameRequest,
        string refusal
    )
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant first = await f.LoginAsync();
        SessionClient client = f.Client(first);
        string request = InteractiveSessionService.NewRequestId();
        SessionGrant next = await f.Sessions.RefreshAsync(
            first.RefreshToken,
            request,
            client
        );
        string again = sameRequest
            ? request
            : InteractiveSessionService.NewRequestId();
        f.Base.Clock.Advance(TimeSpan.FromSeconds(29));
        await f.Base.Store.PruneSessionsAsync(
            f.Base.Clock.GetUtcNow().AddSeconds(2),
            1000,
            default
        );
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        InteractiveSessionTokenRecord used =
            await db.Set<InteractiveSessionTokenRecord>()
                .AsNoTracking()
                .SingleAsync(row => row.Kind == 1 && row.UsedUtcTicks != null);
        Assert.Null(used.ProtectedResponse);
        Assert.Null(used.RetryUntilUtcTicks);

        Assert.Equal(refusal, await RefusalAsync());
        await f.Sessions.AuthenticateAsync(next.AccessToken, client);
        Assert.Equal(0, await ReplaysAsync());

        // The window ends 30 seconds after the use.
        f.Base.Clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal("Authentication.InvalidSession", await RefusalAsync());
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(next.AccessToken, client)
        );
        Assert.Equal(1, await ReplaysAsync());

        async Task<string> RefusalAsync() =>
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    f.Sessions.RefreshAsync(first.RefreshToken, again, client)
                )
            ).Code;

        Task<int> ReplaysAsync() =>
            db.Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.SessionReplayRevoked"
                );
    }

    [Fact]
    public async Task WrongBindingApplicationOrTransportCannotReadRefreshOrRevoke()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant first = await f.LoginAsync();
        SessionClient good = f.Client(first);
        foreach (
            SessionClient bad in new[]
            {
                good with
                {
                    Binding = AuthenticationRules.Token(),
                },
                good with
                {
                    Profile = SessionProfile.Native,
                },
                good with
                {
                    ClientId = "other-client",
                },
            }
        )
        {
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.AuthenticateAsync(first.AccessToken, bad)
            );
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.RefreshAsync(
                    first.RefreshToken,
                    InteractiveSessionService.NewRequestId(),
                    bad
                )
            );
        }
        var otherApp = new InteractiveSessionService(
            f.Base.Store,
            f.Principals,
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "other-app",
                }
            ),
            f.Base.Clock
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            otherApp.AuthenticateAsync(first.AccessToken, good)
        );
        await f.Sessions.AuthenticateAsync(first.AccessToken, good);
    }

    [Fact]
    public async Task AuditFailureRollsBackProofConsumptionAndTheEntireRefresh()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionClient before = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(before);
        string id = InteractiveSessionService.NewRequestId();
        f.Base.Failure.Enabled = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Sessions.LoginAsync(f.Base.Subject, proof.Token, id, before)
        );
        Assert.Single(
            (await f.Base.Store.ReadAsync(f.Base.Subject, default))!.Completions
        );
        await using (
            StrongAuthenticationTests.AuthenticationContext db =
                f.Base.Factory.CreateDbContext()
        )
        {
            Assert.Empty(
                await db.Set<InteractiveSessionRecord>().ToListAsync()
            );
            Assert.Empty(
                await db.Set<InteractiveSessionTokenRecord>().ToListAsync()
            );
        }
        f.Base.Failure.Enabled = false;
        SessionGrant grant = await f.Sessions.LoginAsync(
            f.Base.Subject,
            proof.Token,
            id,
            before
        );
        f.Base.Failure.Enabled = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Sessions.RefreshAsync(grant.RefreshToken, id, f.Client(grant))
        );
        f.Base.Failure.Enabled = false;
        await f.Sessions.RefreshAsync(grant.RefreshToken, id, f.Client(grant));
    }

    [Fact]
    public async Task CurrentRolesDisabledUsersAndPolicyChangesAreAuthoritative()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        SessionClient client = f.Client(grant);
        f.Principals.Roles = ["changed-role"];
        Assert.Equal(
            "changed-role",
            Assert.Single(
                (
                    await f.Sessions.AuthenticateAsync(
                        grant.AccessToken,
                        client
                    )
                ).Roles
            )
        );
        f.Principals.Enabled = false;
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(grant.AccessToken, client)
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RefreshAsync(
                grant.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                client
            )
        );
        f.Principals.Enabled = true;
        f.Principals.Policy = f.Principals.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.MultiFactor,
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(grant.AccessToken, client)
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RefreshAsync(
                grant.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                client
            )
        );
    }

    [Fact]
    public async Task GlobalLogoutAndExplicitFactorPolicyRevokeExistingSessions()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant first = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync(SessionProfile.Native);
        SessionClient pending = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(pending);
        await f.Sessions.RevokeAsync(
            first.AccessToken,
            f.Client(first),
            all: true
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other))
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.LoginAsync(
                f.Base.Subject,
                proof.Token,
                InteractiveSessionService.NewRequestId(),
                pending
            )
        );
        SessionGrant fresh = await f.LoginAsync();
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            SessionEffect = FactorChangeSessionEffect.RevokeAll,
        };
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            SessionBinding = f.Client(fresh).Binding,
        };
        await f.Base.EnrollTotpAsync();
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(fresh.AccessToken, f.Client(fresh))
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RefreshAsync(
                fresh.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(fresh)
            )
        );
    }

    [Fact]
    public async Task RefreshPreservesMfaTimeEpochAndAbsoluteExpiry()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionClient client = f.NewClient();
        TotpEnrollment enrollment = await f.Base.EnrollTotpAsync();
        f.Base.Clock.Advance();
        AuthenticationOptions challenge =
            await f.Base.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp,
                AuthenticationPurpose.Login
            );
        AuthenticationTicket proof =
            await f.Base.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                f.Base.Code(enrollment.SharedSecret),
                AuthenticationPurpose.Login
            );
        f.Principals.Policy = f.Principals.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.MultiFactor,
        };
        SessionGrant first = await f.Sessions.LoginAsync(
            f.Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client
        );
        f.Base.Clock.Advance(TimeSpan.FromDays(10));
        SessionGrant next = await f.Sessions.RefreshAsync(
            first.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(first)
        );
        Assert.Equal(first.Session.Authentication, next.Session.Authentication);
        Assert.Equal(
            first.Session.AbsoluteExpiresAt,
            next.Session.AbsoluteExpiresAt
        );
        SessionIdentity identity = await f.Sessions.AuthenticateAsync(
            next.AccessToken,
            f.Client(next)
        );
        Assert.Throws<StrongAuthenticationException>(() =>
            identity.RequireAssurance(
                AuthenticationAssurance.MultiFactor,
                TimeSpan.FromMinutes(10),
                f.Base.Clock.GetUtcNow()
            )
        );
        f.Base.Clock.Advance(TimeSpan.FromDays(21));
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RefreshAsync(
                next.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(next)
            )
        );
    }

    [Fact]
    public async Task TrustedPrimaryCannotBypassMfaOrLaunderAuthenticationTime()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionClient before = f.NewClient();
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.MultiFactor,
        };
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Primary.CompletePrimaryLoginAsync()
        );
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Primary,
        };
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            AuthenticatedAt = f.Base.Clock.GetUtcNow().AddMinutes(-9),
        };
        AuthenticationTicket proof =
            await f.Primary.CompletePrimaryLoginAsync();
        SessionGrant grant = await f.Sessions.LoginAsync(
            f.Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            before
        );
        Assert.Equal(
            f.Base.Authority.Actor.AuthenticatedAt,
            grant.Session.Authentication.AuthenticatedAt
        );
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.All(
            await db.Set<InteractiveSessionTokenRecord>().ToArrayAsync(),
            value =>
            {
                Assert.DoesNotContain(grant.AccessToken, value.Hash);
                Assert.DoesNotContain(
                    grant.RefreshToken,
                    value.ProtectedResponse ?? ""
                );
            }
        );
    }

    private static async Task LateReplayAsync(bool server)
    {
        await using var f = new SessionFixture(server);
        await f.InitializeAsync();
        SessionGrant first = await f.LoginAsync();
        SessionClient client = f.Client(first);
        SessionGrant last = first;
        for (int week = 0; week < 3; week++)
        {
            last = await f.Sessions.RefreshAsync(
                last.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                client
            );
            f.Base.Clock.Advance(TimeSpan.FromDays(7));
            await f.Base.Store.PruneSessionsAsync(
                f.Base.Clock.GetUtcNow(),
                1000,
                default
            );
        }
        last = await f.Sessions.RefreshAsync(
            last.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            client
        );
        await f.Sessions.AuthenticateAsync(last.AccessToken, client);

        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RefreshAsync(
                first.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                client
            )
        );

        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(last.AccessToken, client)
        );
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await db.Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.SessionReplayRevoked"
                )
        );
        // The rows of a used token go with their session.
        f.Base.Clock.Advance(TimeSpan.FromDays(30));
        await f.Base.Store.PruneSessionsAsync(
            f.Base.Clock.GetUtcNow(),
            1000,
            default
        );
        Assert.Empty(
            await db.Set<InteractiveSessionTokenRecord>().ToListAsync()
        );
    }

    private static async Task<int> RevokedAuditsAsync(SessionFixture f)
    {
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        return await db.Set<AuthenticationAuditRecord>()
            .CountAsync(row =>
                row.EventCode == "Authentication.SessionRevoked"
            );
    }
}
