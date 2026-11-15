using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace Fabricators.Integrations.Tests;

public sealed class PostgresSessionTests
{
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
