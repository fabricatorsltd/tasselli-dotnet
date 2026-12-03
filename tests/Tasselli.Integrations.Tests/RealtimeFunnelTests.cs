using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Realtime.SignalR;
using static Tasselli.Integrations.Tests.RealtimeHost;

namespace Tasselli.Integrations.Tests;

// One test per funnel row of RT 4.2: the write commits through the service
// the host's container builds, the matching hub connections close within a
// second and the others stay open. Each row runs on SQLite, on a custom
// (forwarding) store and, tagged, on PostgreSQL.
public sealed class RealtimeFunnelTests
{
    private static readonly AuthenticationSubject Alice = new(
        "cloud",
        TestUserIds.Of("realtime-alice")
    );
    private static readonly AuthenticationSubject Bob = new(
        "cloud",
        TestUserIds.Of("realtime-bob")
    );

    [Theory]
    [InlineData(Store.Sqlite)]
    [InlineData(Store.Custom)]
    public Task LogoutClosesThatSession(Store store) => RunAsync(store, Logout);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresLogoutClosesThatSession() =>
        RunAsync(Store.Postgres, Logout);

    [Theory]
    [InlineData(Store.Sqlite)]
    [InlineData(Store.Custom)]
    public Task RevokeClosesTheTargetThenTheSubject(Store store) =>
        RunAsync(store, Revoke);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresRevokeClosesTheTargetThenTheSubject() =>
        RunAsync(Store.Postgres, Revoke);

    [Theory]
    [InlineData(Store.Sqlite)]
    [InlineData(Store.Custom)]
    public Task RevokeOthersKeepsTheCallersSession(Store store) =>
        RunAsync(store, RevokeOthers);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresRevokeOthersKeepsTheCallersSession() =>
        RunAsync(Store.Postgres, RevokeOthers);

    [Theory]
    [InlineData(Store.Sqlite)]
    [InlineData(Store.Custom)]
    public Task SubjectInvalidationClosesTheSubject(Store store) =>
        RunAsync(store, Invalidation);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresSubjectInvalidationClosesTheSubject() =>
        RunAsync(Store.Postgres, Invalidation);

    [Theory]
    [InlineData(Store.Sqlite)]
    [InlineData(Store.Custom)]
    public Task ImpersonationStartClosesTheStaffSession(Store store) =>
        RunAsync(store, ImpersonationStart);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresImpersonationStartClosesTheStaffSession() =>
        RunAsync(Store.Postgres, ImpersonationStart);

    [Theory]
    [InlineData(Store.Sqlite)]
    [InlineData(Store.Custom)]
    public Task ACascadeClosesTheImpersonationsItEnded(Store store) =>
        RunAsync(store, ImpersonationCascade);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresACascadeClosesTheImpersonationsItEnded() =>
        RunAsync(Store.Postgres, ImpersonationCascade);

    [Theory]
    [InlineData(Store.Sqlite)]
    [InlineData(Store.Custom)]
    public Task AnImpersonationEndedByTheServiceCloses(Store store) =>
        RunAsync(store, ImpersonationEnd);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnImpersonationEndedByTheServiceCloses() =>
        RunAsync(Store.Postgres, ImpersonationEnd);

    [Theory]
    [InlineData(Store.Sqlite)]
    [InlineData(Store.Custom)]
    public Task ARefreshReplayClosesTheSession(Store store) =>
        RunAsync(store, Replay);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARefreshReplayClosesTheSession() =>
        RunAsync(Store.Postgres, Replay);

    [Theory]
    [InlineData(Store.Sqlite)]
    [InlineData(Store.Custom)]
    public Task AFactorWriteThatEndsSessionsClosesTheSubject(Store store) =>
        RunAsync(store, FactorWrite);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAFactorWriteThatEndsSessionsClosesTheSubject() =>
        RunAsync(Store.Postgres, FactorWrite);

    [Theory]
    [InlineData(Store.Sqlite)]
    [InlineData(Store.Custom)]
    public Task AnAdminFactorResetClosesTheSubject(Store store) =>
        RunAsync(store, FactorReset);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnAdminFactorResetClosesTheSubject() =>
        RunAsync(Store.Postgres, FactorReset);

    [Theory]
    [InlineData(Store.Sqlite)]
    [InlineData(Store.Custom)]
    public Task AnEnrollmentRaiseClosesTheOldCredentialsOnly(Store store) =>
        RunAsync(store, Raise);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnEnrollmentRaiseClosesTheOldCredentialsOnly() =>
        RunAsync(Store.Postgres, Raise);

    internal static async Task RunAsync(
        Store store,
        Func<RealtimeHost, Task> row,
        Action<TasselliRealtimeOptions>? configure = null,
        Action<IServiceCollection>? services = null
    )
    {
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture(
                store == Store.Postgres
            );
        await data.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            store == Store.Custom
                ? new ForwardingSessionStore(data.Store)
                : null,
            configure,
            services
        );
        await row(host);
    }

    private static async Task Logout(RealtimeHost host)
    {
        Session one = await host.LoginAsync(Alice);
        Session two = await host.LoginAsync(Alice);
        Session bob = await host.LoginAsync(Bob);
        await using Watch closing = await host.ConnectAsync(one);
        await using Watch same = await host.ConnectAsync(two);
        await using Watch other = await host.ConnectAsync(bob);

        await host.UseAsync<InteractiveSessionService>(sessions =>
            sessions.LogoutAsync(one.Grant.RefreshToken, one.Client)
        );

        await closing.ClosesAsync();
        await StayOpenAsync(same, other);
    }

    private static async Task Revoke(RealtimeHost host)
    {
        Session one = await host.LoginAsync(Alice);
        Session two = await host.LoginAsync(Alice);
        Session bob = await host.LoginAsync(Bob);
        await using Watch target = await host.ConnectAsync(one);
        await using Watch caller = await host.ConnectAsync(two);
        await using Watch other = await host.ConnectAsync(bob);

        await host.UseAsync<InteractiveSessionService>(sessions =>
            sessions.RevokeAsync(two.AccessToken, two.Client, one.Id)
        );
        await target.ClosesAsync();
        await StayOpenAsync(caller, other);

        await host.UseAsync<InteractiveSessionService>(sessions =>
            sessions.RevokeAsync(two.AccessToken, two.Client, null, all: true)
        );
        await caller.ClosesAsync();
        await StayOpenAsync(other);
    }

    private static async Task RevokeOthers(RealtimeHost host)
    {
        Session one = await host.LoginAsync(Alice);
        Session two = await host.LoginAsync(Alice);
        Session bob = await host.LoginAsync(Bob);
        await using Watch caller = await host.ConnectAsync(one);
        await using Watch closing = await host.ConnectAsync(two);
        await using Watch other = await host.ConnectAsync(bob);

        await host.UseAsync<InteractiveSessionService>(sessions =>
            sessions.RevokeOtherSessionsAsync(one.AccessToken, one.Client)
        );

        await closing.ClosesAsync();
        await StayOpenAsync(caller, other);
    }

    private static async Task Invalidation(RealtimeHost host)
    {
        Session one = await host.LoginAsync(Alice);
        Session two = await host.LoginAsync(Alice);
        Session bob = await host.LoginAsync(Bob);
        await using Watch first = await host.ConnectAsync(one);
        await using Watch second = await host.ConnectAsync(two);
        await using Watch other = await host.ConnectAsync(bob);

        await host.UseAsync<InteractiveSessionService>(sessions =>
            sessions.InvalidateSubjectAsync(Alice, Guid.NewGuid())
        );

        await Task.WhenAll(first.ClosesAsync(), second.ClosesAsync());
        await StayOpenAsync(other);
    }

    private static async Task<Session> ImpersonateAsync(
        RealtimeHost host,
        Session staff
    )
    {
        SessionGrant grant = await host.UseAsync<
            InteractiveSessionService,
            SessionGrant
        >(async sessions =>
            await sessions.StartImpersonationAsync(
                await sessions.AuthenticateAsync(
                    staff.AccessToken,
                    staff.Client
                ),
                Alice,
                "support",
                InteractiveSessionService.NewRequestId(),
                staff.Client,
                new(TimeSpan.FromHours(1))
            )
        );
        return new(Alice, grant, ClientOf(grant));
    }

    private static async Task ImpersonationStart(RealtimeHost host)
    {
        Session staff = await host.LoginAsync(Bob);
        Session staffOther = await host.LoginAsync(Bob);
        Session alice = await host.LoginAsync(Alice);
        await using Watch replaced = await host.ConnectAsync(staff);
        await using Watch kept = await host.ConnectAsync(staffOther);
        await using Watch other = await host.ConnectAsync(alice);

        await ImpersonateAsync(host, staff);

        await replaced.ClosesAsync();
        await StayOpenAsync(kept, other);
    }

    private static async Task ImpersonationCascade(RealtimeHost host)
    {
        Session staff = await host.LoginAsync(Bob);
        Session alice = await host.LoginAsync(Alice);
        Session impersonation = await ImpersonateAsync(host, staff);
        await using Watch acting = await host.ConnectAsync(impersonation);
        await using Watch own = await host.ConnectAsync(alice);

        // Ending the staff subject ends the impersonation it started; that
        // session's subject is the target, so it closes by its id alone.
        await host.UseAsync<InteractiveSessionService>(sessions =>
            sessions.InvalidateSubjectAsync(Bob, Guid.NewGuid())
        );

        await acting.ClosesAsync();
        await StayOpenAsync(own);
    }

    private static async Task ImpersonationEnd(RealtimeHost host)
    {
        Session staff = await host.LoginAsync(Bob);
        Session alice = await host.LoginAsync(Alice);
        Session impersonation = await ImpersonateAsync(host, staff);
        await using Watch acting = await host.ConnectAsync(impersonation);
        await using Watch own = await host.ConnectAsync(alice);

        host.Principals.Disable(Bob);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            host.UseAsync<InteractiveSessionService, SessionIdentity>(
                sessions =>
                    sessions.AuthenticateAsync(
                        impersonation.AccessToken,
                        impersonation.Client
                    )
            )
        );

        await acting.ClosesAsync();
        await StayOpenAsync(own);
    }

    private static async Task Replay(RealtimeHost host)
    {
        Session one = await host.LoginAsync(Alice);
        Session two = await host.LoginAsync(Alice);
        await using Watch replayed = await host.ConnectAsync(one);
        await using Watch other = await host.ConnectAsync(two);

        await host.UseAsync<InteractiveSessionService, SessionGrant>(sessions =>
            sessions.RefreshAsync(
                one.Grant.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                one.Client
            )
        );
        // A refresh leaves the old access token valid.
        await StayOpenAsync(replayed);
        // Past the retry window, a second use is a replay.
        host.Clock.Advance(TimeSpan.FromSeconds(31));
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            host.UseAsync<InteractiveSessionService, SessionGrant>(sessions =>
                sessions.RefreshAsync(
                    one.Grant.RefreshToken,
                    InteractiveSessionService.NewRequestId(),
                    one.Client
                )
            )
        );

        await replayed.ClosesAsync();
        await StayOpenAsync(other);
    }

    private static async Task EnrollTotpAsync(RealtimeHost host, Session actor)
    {
        host.ActAs(actor);
        await host.UseAsync<StrongAuthenticationService>(async service =>
        {
            TotpEnrollment enrollment = await service.BeginTotpEnrollmentAsync(
                "Authenticator"
            );
            await service.CompleteTotpEnrollmentAsync(
                enrollment.ChallengeId,
                Totp.Compute(
                    enrollment.SharedSecret,
                    host.Clock.GetUtcNow().ToUnixTimeSeconds() / 30
                )
            );
        });
    }

    private static async Task FactorWrite(RealtimeHost host)
    {
        Session one = await host.LoginAsync(Alice);
        Session two = await host.LoginAsync(Alice);
        Session bob = await host.LoginAsync(Bob);
        await using Watch first = await host.ConnectAsync(one);
        await using Watch second = await host.ConnectAsync(two);
        await using Watch other = await host.ConnectAsync(bob);
        host.Authority.Policy = host.Authority.Policy with
        {
            SessionEffect = FactorChangeSessionEffect.RevokeAll,
        };

        await EnrollTotpAsync(host, one);

        await Task.WhenAll(first.ClosesAsync(), second.ClosesAsync());
        await StayOpenAsync(other);
    }

    private static async Task FactorReset(RealtimeHost host)
    {
        Session one = await host.LoginAsync(Alice);
        Session two = await host.LoginAsync(Alice);
        Session bob = await host.LoginAsync(Bob);
        await using Watch first = await host.ConnectAsync(one);
        await using Watch second = await host.ConnectAsync(two);
        await using Watch other = await host.ConnectAsync(bob);
        // A commit that only records state ends nothing.
        await EnrollTotpAsync(host, one);
        await StayOpenAsync(first, second, other);

        Assert.True(
            await host.UseAsync<StrongAuthenticationService, bool>(service =>
                service.ResetFactorsAsync(
                    Alice,
                    Guid.NewGuid(),
                    FactorResetScope.All,
                    "test:admin"
                )
            )
        );

        await Task.WhenAll(first.ClosesAsync(), second.ClosesAsync());
        await StayOpenAsync(other);
    }

    private static async Task Raise(RealtimeHost host)
    {
        Session one = await host.LoginAsync(Alice);
        Session two = await host.LoginAsync(Alice);
        await using Watch raised = await host.ConnectAsync(one);
        await using Watch other = await host.ConnectAsync(two);
        await EnrollTotpAsync(host, one);
        await StayOpenAsync(raised, other);

        SessionGrant? grant = await host.UseAsync<
            InteractiveSessionService,
            SessionGrant?
        >(async sessions =>
            await sessions.RaiseAfterEnrollmentAsync(
                one.AccessToken,
                one.Client,
                (
                    await sessions.AuthenticateAsync(
                        one.AccessToken,
                        one.Client
                    )
                ).Session,
                StrongAuthenticationMethods.Totp,
                CancellationToken.None
            )
        );
        Assert.NotNull(grant);

        await raised.ClosesAsync();
        await StayOpenAsync(other);
        // The session lives on: its new credentials connect inside the
        // tombstone window, after a check.
        await using Watch again = await host.ConnectAsync(
            one with
            {
                Grant = grant,
                Client = ClientOf(grant!),
            }
        );
        await StayOpenAsync(again);
    }

    public enum Store
    {
        Sqlite,
        Custom,
        Postgres,
    }
}
