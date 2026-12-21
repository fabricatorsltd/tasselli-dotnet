using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class PostgresSessionTests
{
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task FactorResetRacingRemovalAndItsOwnReplayCommitsOnce()
    {
        await using var f = new StrongAuthenticationTests.AuthenticationFixture(
            postgres: true
        );
        await f.InitializeAsync();
        (AuthenticationAccount seeded, string secret) =
            await TrustedIdentityTests.SeedWithSecretAsync(f);
        await f.ElevateAsync(secret);
        var eventId = Guid.NewGuid();
        Task<bool> removal = Task.Run(async () =>
        {
            try
            {
                await f.Service.RemoveFactorAsync("key-1");
                return true;
            }
            catch (StrongAuthenticationException)
            {
                return false;
            }
        });
        Task<bool>[] resets =
        [
            .. Enumerable
                .Range(0, 3)
                .Select(_ =>
                    Task.Run(() =>
                        f.Service.ResetFactorsAsync(
                            f.Subject,
                            eventId,
                            FactorResetScope.All,
                            "operator:7"
                        )
                    )
                ),
        ];
        bool removed = await removal;
        bool[] applied = await Task.WhenAll(resets);
        Assert.Single(applied, value => value);
        AuthenticationAccount account = (
            await f.Store.ReadAsync(f.Subject, default)
        )!;
        Assert.Null(account.Totp);
        Assert.Empty(account.Passkeys);
        Assert.Empty(account.RecoveryHashes);
        Assert.Equal(seeded.SecurityVersion + 1, account.SecurityVersion);
        Assert.Equal(
            seeded.CredentialVersion + (removed ? 2 : 1),
            account.CredentialVersion
        );
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context
                .Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.FactorsReset"
                )
        );
        Assert.False(
            await context.Set<AuthenticationCredentialRecord>().AnyAsync()
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ARecoveryTotpSwapCommitsOnceAndRevokesTheOtherSessions() =>
        RecoveryTotpSwapAsync(postgres: true);

    [Fact]
    public Task ARecoveryTotpSwapCommitsOnceAndRevokesTheOtherSessionsOnSqlite() =>
        RecoveryTotpSwapAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ARecoveryRemovalRevokesTheOtherSessions() =>
        RecoveryRemovalAsync(postgres: true);

    [Fact]
    public Task ARecoveryRemovalRevokesTheOtherSessionsOnSqlite() =>
        RecoveryRemovalAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task OtherSessionRefreshRacingRevocationCannotResurrectTheOtherSession()
    {
        await using var f = new SessionFixture(postgres: true);
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync(SessionProfile.Native);
        Task<SessionGrant?> refresh = Task.Run(async () =>
        {
            try
            {
                return await f.Sessions.RefreshAsync(
                    other.RefreshToken,
                    InteractiveSessionService.NewRequestId(),
                    f.Client(other)
                );
            }
            catch (StrongAuthenticationException)
            {
                return null;
            }
        });
        await Task.WhenAll(
            refresh,
            f.Sessions.RevokeOtherSessionsAsync(
                caller.AccessToken,
                f.Client(caller)
            )
        );
        if (await refresh is { } successor)
        {
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.AuthenticateAsync(
                    successor.AccessToken,
                    f.Client(successor)
                )
            );
        }
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other))
        );
        await f.Sessions.AuthenticateAsync(
            caller.AccessToken,
            f.Client(caller)
        );
        await f.Sessions.RefreshAsync(
            caller.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(caller)
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task FactorEnrollmentRacingRefreshPreservesTheSession()
    {
        await using var f = new SessionFixture(postgres: true);
        await f.InitializeAsync();
        SessionGrant caller = await f.LoginAsync();
        f.Base.Authority.Actor = new(
            f.Base.Subject,
            caller.Binding,
            f.Base.Clock.GetUtcNow(),
            AuthenticationAssurance.Primary,
            0
        );
        TotpEnrollment setup = await f.Base.Service.BeginTotpEnrollmentAsync(
            "Authenticator"
        );
        Task<SessionGrant> refresh = Task.Run(() =>
            f.Sessions.RefreshAsync(
                caller.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(caller)
            )
        );
        await Task.WhenAll(
            refresh,
            f.Base.Service.CompleteTotpEnrollmentAsync(
                setup.ChallengeId,
                f.Base.Code(setup.SharedSecret)
            )
        );
        SessionGrant next = await refresh;
        await f.Sessions.AuthenticateAsync(next.AccessToken, f.Client(next));
        Assert.Equal(0, next.Session.Authentication.SecurityVersion);
        Assert.Equal(
            1,
            (
                await f.Base.Store.ReadAsync(f.Base.Subject, default)
            )!.CredentialVersion
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ParallelRefreshesUseRowLocksAndReturnOneSuccessor()
    {
        await using var f = new SessionFixture(postgres: true);
        await f.InitializeAsync();
        SessionGrant first = await f.LoginAsync();
        string id = InteractiveSessionService.NewRequestId();
        SessionGrant[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 12)
                .Select(_ =>
                    Task.Run(() =>
                        f.Sessions.RefreshAsync(
                            first.RefreshToken,
                            id,
                            f.Client(first)
                        )
                    )
                )
        );
        Assert.All(results, value => Assert.Equal(results[0], value));
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.Equal(
            2,
            await db.Set<InteractiveSessionTokenRecord>()
                .CountAsync(value => value.Kind == 1)
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task AuditFailureRollsBackLoginAndRefreshAndGlobalRevocation()
    {
        await using var f = new SessionFixture(postgres: true);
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
        f.Base.Failure.Enabled = false;
        SessionGrant first = await f.Sessions.LoginAsync(
            f.Base.Subject,
            proof.Token,
            id,
            before
        );
        f.Base.Failure.Enabled = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Sessions.RefreshAsync(first.RefreshToken, id, f.Client(first))
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Sessions.RevokeAsync(
                first.AccessToken,
                f.Client(first),
                all: true
            )
        );
        f.Base.Failure.Enabled = false;
        await f.Sessions.AuthenticateAsync(first.AccessToken, f.Client(first));
        await f.Sessions.RefreshAsync(first.RefreshToken, id, f.Client(first));
        Assert.Equal(
            0,
            (
                await f.Base.Store.ReadAsync(f.Base.Subject, default)
            )!.SessionVersion
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task RefreshRacingLogoutCannotResurrectARevokedSession()
    {
        await using var f = new SessionFixture(postgres: true);
        await f.InitializeAsync();
        SessionGrant first = await f.LoginAsync();
        SessionClient client = f.Client(first);
        Task<SessionGrant?> refresh = Task.Run(async () =>
        {
            try
            {
                return await f.Sessions.RefreshAsync(
                    first.RefreshToken,
                    InteractiveSessionService.NewRequestId(),
                    client
                );
            }
            catch (StrongAuthenticationException)
            {
                return null;
            }
        });
        Task revoke = f.Sessions.RevokeAsync(
            first.AccessToken,
            client,
            all: true
        );
        await Task.WhenAll(refresh, revoke);
        if (await refresh is { } successor)
        {
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.AuthenticateAsync(successor.AccessToken, client)
            );
        }
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(first.AccessToken, client)
        );
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.All(
            await db.Set<InteractiveSessionRecord>().ToArrayAsync(),
            value => Assert.NotNull(value.RevokedUtcTicks)
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public Task APruneRacingRefreshesAndLogoutsRevokesNoOtherSession() =>
        PruneRaceAsync(postgres: true);

    [Fact]
    public Task APruneRacingRefreshesAndLogoutsRevokesNoOtherSessionOnSqlite() =>
        PruneRaceAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ConcurrentLogoutsOfOneSessionAllSucceed() =>
        SameSessionLogoutsAsync(postgres: true);

    [Fact]
    public Task ConcurrentLogoutsOfOneSessionAllSucceedOnSqlite() =>
        SameSessionLogoutsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task LogoutsRacingThePruneOfTheirSessionsSucceed() =>
        PrunedLogoutsAsync(postgres: true);

    [Fact]
    public Task LogoutsRacingThePruneOfTheirSessionsSucceedOnSqlite() =>
        PrunedLogoutsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task AccessTokenReadReportsTheTokenExpiry()
    {
        await using var f = new SessionFixture(postgres: true);
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync(SessionProfile.Native);
        Assert.Equal(
            grant.AccessExpiresAt,
            (
                await f.Sessions.AuthenticateAsync(
                    grant.AccessToken,
                    f.Client(grant)
                )
            )
                .Session
                .TokenExpiresAt
        );
    }

    // The prune runs on a clock past every retry window, so it clears the
    // responses while the sessions they belong to rotate again or end.
    private static async Task PruneRaceAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        var sessions = new List<(SessionGrant First, SessionGrant Next)>();
        for (int i = 0; i < 8; i++)
        {
            SessionGrant first = await f.LoginAsync();
            sessions.Add((first, await RefreshAsync(first)));
        }
        DateTimeOffset ahead = f.Base.Clock.GetUtcNow().AddSeconds(31);

        var prune = Task.Run(async () =>
        {
            for (int pass = 0; pass < 5; pass++)
            {
                await f.Base.Store.PruneSessionsAsync(ahead, 1000, default);
            }
        });
        var logouts = Task.WhenAll(
            sessions
                .Skip(4)
                .Select(pair =>
                    Task.Run(() =>
                        f.Sessions.LogoutAsync(
                            pair.Next.RefreshToken,
                            f.Client(pair.Next)
                        )
                    )
                )
        );
        SessionGrant[] rotated = await Task.WhenAll(
            sessions
                .Take(4)
                .Select(pair => Task.Run(() => RefreshAsync(pair.Next)))
        );
        await Task.WhenAll(prune, logouts);
        await f.Base.Store.PruneSessionsAsync(ahead, 1000, default);

        // Still inside the window here: a conflict, not a replay.
        foreach ((SessionGrant first, _) in sessions.Take(4))
        {
            Assert.Equal(
                "Authentication.RefreshConflict",
                (
                    await Assert.ThrowsAsync<StrongAuthenticationException>(
                        () =>
                            RefreshAsync(first)
                    )
                ).Code
            );
        }
        foreach (SessionGrant grant in rotated)
        {
            await f.Sessions.AuthenticateAsync(
                grant.AccessToken,
                f.Client(grant)
            );
        }
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.Equal(
            sessions.Skip(4).Select(pair => pair.Next.Session.Id).Order(),
            (
                await db.Set<InteractiveSessionRecord>()
                    .Where(row => row.RevokedUtcTicks != null)
                    .Select(row => row.Id)
                    .ToArrayAsync()
            ).Order()
        );
        Assert.Equal(
            4,
            await db.Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.SessionRevoked"
                )
        );
        Assert.False(
            await db.Set<InteractiveSessionTokenRecord>()
                .AnyAsync(row =>
                    row.RetryUntilUtcTicks != null
                    || row.ProtectedResponse != null
                )
        );

        Task<SessionGrant> RefreshAsync(SessionGrant grant) =>
            f.Sessions.RefreshAsync(
                grant.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(grant)
            );
    }

    private static async Task SameSessionLogoutsAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();

        await Task.WhenAll(
            Enumerable
                .Range(0, 6)
                .Select(_ =>
                    Task.Run(() =>
                        f.Sessions.LogoutAsync(
                            grant.RefreshToken,
                            f.Client(grant)
                        )
                    )
                )
        );

        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await db.Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.SessionRevoked"
                )
        );
    }

    // The prune's clock is past the end of every session, the logouts' is
    // not: each logout ends its row or finds it gone.
    private static async Task PrunedLogoutsAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        var grants = new List<SessionGrant>();
        for (int i = 0; i < 8; i++)
        {
            grants.Add(await f.LoginAsync());
        }

        await Task.WhenAll(
            grants
                .Select(grant =>
                    Task.Run(() =>
                        f.Sessions.LogoutAsync(
                            grant.RefreshToken,
                            f.Client(grant)
                        )
                    )
                )
                .Append(
                    Task.Run(() =>
                        f.Base.Store.PruneSessionsAsync(
                            grants.Max(grant =>
                                grant.Session.AbsoluteExpiresAt
                            ),
                            1000,
                            default
                        )
                    )
                )
        );

        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.False(await db.Set<InteractiveSessionRecord>().AnyAsync());
        Assert.InRange(
            await db.Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.SessionRevoked"
                ),
            0,
            grants.Count
        );
    }

    // Two completions of one Recovery-level TOTP swap race: one commits, in
    // the same transaction the subject's other sessions are revoked and the
    // actor's session stays, under FactorChangeEffect Preserve.
    private static async Task RecoveryTotpSwapAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        SessionGrant keep = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync(SessionProfile.Native);
        await f.Base.EnrollTotpAsync();
        f.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        AuthenticationAccount before = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            AuthenticatedAt = f.Base.Clock.GetUtcNow(),
            Assurance = AuthenticationAssurance.Recovery,
            SecurityVersion = before.SecurityVersion,
            SessionId = keep.Session.Id,
        };
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
            RequireEnrolledFactor = false,
        };
        TotpEnrollment swap = await f.Base.Service.BeginTotpEnrollmentAsync(
            "New phone"
        );
        string code = f.Base.Code(swap.SharedSecret);
        bool[] committed = await Task.WhenAll([
            .. new[] { f.Base.Service, f.Base.CreateService() }.Select(
                service =>
                    Task.Run(async () =>
                    {
                        try
                        {
                            await service.CompleteTotpEnrollmentAsync(
                                swap.ChallengeId,
                                code
                            );
                            return true;
                        }
                        catch (StrongAuthenticationException)
                        {
                            return false;
                        }
                    })
            ),
        ]);
        Assert.Single(committed, value => value);
        AuthenticationAccount after = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        Assert.Equal(swap.SharedSecret, after.Totp!.Secret);
        Assert.NotEqual(before.Totp!.Id, after.Totp.Id);
        Assert.Equal(before.SecurityVersion, after.SecurityVersion);

        await f.Sessions.AuthenticateAsync(keep.AccessToken, f.Client(keep));
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other))
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RefreshAsync(
                other.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(other)
            )
        );
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context
                .Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.RecoveryTotpReplaced"
                )
        );
    }

    // A Recovery session enrolls a passkey, then removes the lost TOTP: the
    // removal completes the replacement and revokes the subject's other
    // sessions in its commit, under FactorChangeEffect Preserve, keeping the
    // actor's session and the security version.
    private static async Task RecoveryRemovalAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        SessionGrant keep = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync(SessionProfile.Native);
        await f.Base.EnrollTotpAsync();
        f.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        AuthenticationAccount before = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            AuthenticatedAt = f.Base.Clock.GetUtcNow(),
            Assurance = AuthenticationAssurance.Recovery,
            SecurityVersion = before.SecurityVersion,
            SessionId = keep.Session.Id,
        };
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
            RequireEnrolledFactor = false,
        };
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService service = f.Base.CreateService(
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey
                | StrongAuthenticationMethods.Recovery,
            PasskeyTests.Verifier(f.Base, services)
        );
        using var device = new PasskeyTests.SoftwareAuthenticator();
        AuthenticationOptions registration =
            await service.BeginPasskeyEnrollmentAsync();
        await service.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "New phone"
        );
        // The enrollment alone revokes nothing.
        await f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other));

        await service.RemoveFactorAsync(before.Totp!.Id);

        AuthenticationAccount after = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        Assert.Null(after.Totp);
        Assert.Single(after.Passkeys);
        Assert.Equal(before.SecurityVersion, after.SecurityVersion);
        await f.Sessions.AuthenticateAsync(keep.AccessToken, f.Client(keep));
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other))
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.RefreshAsync(
                other.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(other)
            )
        );
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context
                .Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.RecoveryFactorRemoved"
                )
        );
    }
}
