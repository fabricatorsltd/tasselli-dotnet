using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace Fabricators.Integrations.Tests;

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
}

internal sealed class PostgresFactAttribute : FactAttribute
{
    public PostgresFactAttribute()
    {
        if (
            string.IsNullOrWhiteSpace(
                Environment.GetEnvironmentVariable("FOUNDATION_TEST_POSTGRES")
            )
        )
        {
            Skip =
                "Run scripts/verify.sh postgres with a disposable PostgreSQL server.";
        }
    }
}
