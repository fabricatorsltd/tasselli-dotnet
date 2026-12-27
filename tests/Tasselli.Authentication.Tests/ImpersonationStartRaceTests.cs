using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Starts that run at the same time: a staff session is replaced once, and two
// staff members who start on each other end without a deadlock.
public sealed class ImpersonationStartRaceTests
{
    private const int Rounds = 8;

    [Fact]
    public Task OneStaffSessionStartsOneImpersonation() =>
        OneSessionAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerOneStaffSessionStartsOneImpersonation() =>
        OneSessionAsync(true);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerStartsOnEachOtherBothEnd()
    {
        await using var f = new SessionFixture(true);
        await f.InitializeAsync();
        for (int round = 0; round < Rounds; round++)
        {
            AuthenticationSubject ada = Subject("ada", round);
            AuthenticationSubject bob = Subject("bob", round);
            SessionGrant first = await SessionListTests.LoginAsync(f, ada);
            SessionGrant second = await SessionListTests.LoginAsync(f, bob);
            SessionClient client = f.NewClient();

            bool[] started = await Task.WhenAll(
                Task.Run(() => TryAsync(f, first, bob, client)),
                Task.Run(() => TryAsync(f, second, ada, client))
            );

            Assert.Equal([true, true], started);
        }
        // A deadlock is tried again, so it shows only here.
        Assert.Equal(0, f.Base.Commands.Failures);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerAStartRacingARevokeOfEverySessionLeavesNoneAlive()
    {
        await using var f = new SessionFixture(true);
        await f.InitializeAsync();
        for (int round = 0; round < Rounds; round++)
        {
            AuthenticationSubject staff = Subject("staff", round);
            SessionGrant grant = await SessionListTests.LoginAsync(f, staff);
            SessionClient client = f.NewClient();

            Task<bool> start = Task.Run(() =>
                TryAsync(f, grant, Subject("target", round), client)
            );
            var revoke = Task.Run(() =>
                f.Base.Store.InvalidateSubjectAsync(
                    staff,
                    Guid.NewGuid(),
                    f.Base.Clock.GetUtcNow(),
                    default
                )
            );
            await Task.WhenAll(start, revoke);
        }

        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        Assert.Equal(
            0,
            await db.Set<InteractiveSessionRecord>()
                .CountAsync(row => row.RevokedUtcTicks == null)
        );
    }

    private static async Task OneSessionAsync(bool server)
    {
        await using var f = new SessionFixture(server);
        await f.InitializeAsync();
        for (int round = 0; round < Rounds; round++)
        {
            SessionGrant staff = await SessionListTests.LoginAsync(
                f,
                Subject("staff", round)
            );
            SessionClient client = f.NewClient();
            AuthenticationSubject[] targets =
            [
                .. Enumerable
                    .Range(0, 4)
                    .Select(index => Subject("target" + index, round)),
            ];

            bool[] started = await Task.WhenAll(
                targets.Select(target =>
                    Task.Run(() => TryAsync(f, staff, target, client))
                )
            );

            Assert.Single(started, value => value);
        }
    }

    private static AuthenticationSubject Subject(string name, int round) =>
        new("cloud", TestUserIds.Of(name + "-" + round));

    // False when the staff session is refused; any other failure is thrown.
    private static async Task<bool> TryAsync(
        SessionFixture f,
        SessionGrant staff,
        AuthenticationSubject target,
        SessionClient client
    )
    {
        try
        {
            await f.Base.Store.StartImpersonationAsync(
                new(
                    staff.Session,
                    target,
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
            return true;
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.InvalidSession")
        {
            return false;
        }
    }
}
