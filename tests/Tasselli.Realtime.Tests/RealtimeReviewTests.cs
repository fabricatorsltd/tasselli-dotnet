using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Infrastructure.Security;
using Tasselli.Realtime.SignalR;
using static Tasselli.Integrations.Tests.RealtimeHost;

namespace Tasselli.Integrations.Tests;

// The remaining password funnels, impersonations closed with their staff
// account's ends, and the unnamed close of a raised session's old
// credentials.
public sealed class RealtimeReviewTests
{
    private const string NewPassword = "another correct horse battery";

    private static readonly AuthenticationSubject Bob = new(
        "cloud",
        TestUserIds.Of("realtime-bob")
    );

    private static readonly AuthenticationSubject Alice = new(
        "cloud",
        TestUserIds.Of("realtime-alice")
    );

    [Fact]
    public Task AStaffResetThatRevokesClosesTheSubject() =>
        ResetAsync(
            async (r, subject) =>
                await r.Reset.IssueForSubjectAsync(subject, "staff:42")
        );

    [Fact]
    public Task AResetCompletionClosesTheSubject() =>
        ResetAsync(
            async (r, subject) =>
            {
                PasswordResetLink link = Assert.Single(r.Mailer.Links);
                Assert.Equal(
                    PasswordResetStatus.Completed,
                    await r.Reset.CompleteAsync(link.Token, NewPassword)
                );
            },
            issueFirst: true
        );

    [Fact]
    public Task AReplacingImportClosesTheSubject() =>
        ResetAsync(
            async (r, subject) =>
                Assert.Equal(
                    PasswordImportStatus.Imported,
                    await r.F.Passwords.ImportAsync(
                        subject,
                        new Argon2idPasswordHasher().Hash(NewPassword),
                        "test:admin",
                        PasswordImportMode.Replace
                    )
                )
        );

    // The access check of each request belongs to requests: the registry's
    // check of a live connection has no gate, and must not end it for that.
    [Fact]
    public async Task TheAccessCheckOfEachRequestLeavesALiveConnectionOpen()
    {
        AccessPeer peer = new() { Address = "198.51.100.7" };
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture(access: true);
        await data.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            services: services =>
            {
                services.AddSingleton<IStartupFilter>(
                    new AccessPeerFilter(peer)
                );
                services.AddSingleton<IAccessPolicyStore, NoAccessStore>();
                services.AddTasselliAccess(options =>
                {
                    options.AddressSource = ClientAddressSource.SocketPeer;
                    options.EvaluateEveryRequest = true;
                    options.HostZones =
                    [
                        new NetworkZone(
                            "office",
                            "Office",
                            ["198.51.100.0/24"]
                        ),
                    ];
                    options.HostRules =
                    [
                        new AccessRule(
                            "office-only",
                            AccessPoint.Refresh,
                            AccessOutcome.Deny
                        )
                        {
                            Zone = ZoneCondition.OutsideAll,
                        },
                    ];
                });
            }
        );
        Session session = await host.LoginAsync(Alice);
        await using Watch watch = await host.ConnectAsync(
            session,
            HttpTransportType.WebSockets
        );
        // The handshake can answer before the registry has the connection.
        for (int index = 0; index < 1000; index++)
        {
            if (host.Registry.Snapshot().Length > 0)
            {
                break;
            }
            await Task.Delay(10);
        }
        RealtimeConnection connection = Assert.Single(host.Registry.Snapshot());

        Assert.Equal(
            SessionCheck.Live,
            await host
                .Services.GetRequiredService<RealtimeSessionChecks>()
                .CheckAsync(connection, CancellationToken.None)
        );

        // A new connection is a request, and is checked.
        peer.Address = "203.0.113.50";
        await Assert.ThrowsAnyAsync<Exception>(() =>
            host.ConnectAsync(session, HttpTransportType.WebSockets)
        );
        await StayOpenAsync(watch);
    }

    [Fact]
    public async Task AStaffFactorWriteClosesTheImpersonationsItStarted()
    {
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock
        );
        Session staff = await host.LoginAsync(Bob);
        Session alice = await host.LoginAsync(Alice);
        Session impersonation = await ImpersonateAsync(host, staff);
        await using Watch acting = await host.ConnectAsync(impersonation);
        await using Watch own = await host.ConnectAsync(alice);
        host.Authority.Policy = host.Authority.Policy with
        {
            SessionEffect = FactorChangeSessionEffect.RevokeAll,
        };

        // The staff end names Bob; the impersonation's subject is Alice.
        host.ActAs(staff);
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

        await acting.ClosesAsync();
        await StayOpenAsync(own);
    }

    [Fact]
    public async Task AStaffEndClosesAnImpersonationThatRegistersLate()
    {
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        var checks = new FailingChecks();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            services: checks.Install
        );
        Session staff = await host.LoginAsync(Bob);
        Session impersonation = await ImpersonateAsync(host, staff);
        checks.Fail = true;

        // A staff subject end lands before the impersonation registers: the
        // staff tombstone sends it to a check, which fails.
        host.Registry.Apply(
            new(
                Bob,
                null,
                null,
                DateTimeOffset.UnixEpoch,
                SessionEndReasons.Factors
            )
        );
        Exception? error = await StartAsync(host.Open(impersonation));

        Assert.Contains(
            "Authentication.SessionRevoked",
            error?.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AFailedCheckAfterARaiseClosesWithoutTheRevokedName()
    {
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        var checks = new FailingChecks();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            services: checks.Install
        );
        Session raised = await host.LoginAsync(Alice);
        Session revoked = await host.LoginAsync(Bob);
        host.Registry.Apply(
            new(
                Alice,
                raised.Id,
                null,
                DateTimeOffset.UnixEpoch,
                SessionEndReasons.Raised
            )
        );
        host.Registry.Apply(
            new(
                Bob,
                null,
                null,
                DateTimeOffset.UnixEpoch,
                SessionEndReasons.Factors
            )
        );
        // The handshakes pass; both checks at registration fail.
        checks.Fail = true;

        Exception? renew = await StartAsync(host.Open(raised));
        Exception? stop = await StartAsync(host.Open(revoked));

        // The raise ended old credentials only: the client renews.
        Assert.NotNull(renew);
        Assert.DoesNotContain(
            "Authentication.SessionRevoked",
            renew.Message,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Authentication.SessionRevoked",
            stop?.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ALiteralNullStillBindsTheOlderConstructor()
    {
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        // Compiles only while the new overloads rank below the 0.31 ones.
        var sessions = new InteractiveSessionService(
            data.Store,
            new RealtimePrincipals(),
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            data.Clock,
            [],
            new LoginFlowScope(),
            null
        );
        var strong = new StrongAuthenticationService(
            data.Store,
            data.Authority,
            Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = "cloud",
                    Issuer = "Test",
                    Methods = StrongAuthenticationMethods.Totp,
                }
            ),
            data.Clock,
            new AuthenticationActorScope(),
            [],
            null
        );
        Assert.NotNull(sessions);
        Assert.NotNull(strong);
        await Task.CompletedTask;
    }

    [Fact]
    public async Task AConnectionOverTheLimitClosesUntilAnotherOneLeaves()
    {
        await using var data =
            new StrongAuthenticationTests.AuthenticationFixture();
        await data.InitializeAsync();
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            data.Store,
            data.Clock,
            configure: options =>
            {
                options.ReauthenticationInterval = null;
                options.MaximumConnectionsPerSession = 1;
            }
        );
        Session session = await host.LoginAsync(Alice);
        await using (await host.ConnectAsync(session))
        {
            await CountAsync(host, 1);
            Exception? refused = await StartAsync(host.Open(session));

            Assert.NotNull(refused);
            Assert.DoesNotContain(
                "Authentication.SessionRevoked",
                refused.Message,
                StringComparison.Ordinal
            );
            Assert.Equal(1, host.Registry.Count);
        }
        await CountAsync(host, 0);

        await using Watch next = await host.ConnectAsync(session);
        await CountAsync(host, 1);
    }

    // The client may be connected before the hub registers it.
    private static async Task CountAsync(RealtimeHost host, int expected)
    {
        using var timeout = new CancellationTokenSource(
            TimeSpan.FromSeconds(30)
        );
        while (host.Registry.Count != expected)
        {
            await Task.Delay(10, timeout.Token);
        }
    }

    private static async Task<Exception?> StartAsync(Watch watch)
    {
        await using (watch)
        {
            try
            {
                // The handshake may answer before OnConnectedAsync throws.
                await watch.Connection.StartAsync();
                return await watch.ClosesAsync();
            }
            catch (Exception thrown) when (thrown is not TimeoutException)
            {
                return thrown;
            }
        }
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

    private static async Task ResetAsync(
        Func<ResetFixture, AuthenticationSubject, Task> write,
        bool issueFirst = false
    )
    {
        var channel = new Relay();
        await using var r = new ResetFixture(more: services =>
            services.AddSingleton<ISessionEndChannel>(channel)
        );
        await r.InitializeAsync();
        await r.F.SeedAsync();
        if (issueFirst)
        {
            await r.Reset.IssueForSubjectAsync(
                r.F.Subject,
                "staff:42",
                revokeSessions: false
            );
        }
        await using RealtimeHost host = await RealtimeHost.StartAsync(
            r.F.Store,
            r.F.Clock
        );
        channel.Registry = host.Registry;
        Session one = await host.LoginAsync(r.F.Subject);
        Session two = await host.LoginAsync(r.F.Subject);
        Session bob = await host.LoginAsync(Bob);
        await using Watch first = await host.ConnectAsync(one);
        await using Watch second = await host.ConnectAsync(two);
        await using Watch other = await host.ConnectAsync(bob);

        await write(r, r.F.Subject);

        await Task.WhenAll(first.ClosesAsync(), second.ClosesAsync());
        await StayOpenAsync(other);
    }

    // Fails only the registry's own checks, so a handshake passes and the
    // check at registration does not.
    private sealed class FailingChecks
    {
        public bool Fail { get; set; }

        public void Install(IServiceCollection services)
        {
            ServiceDescriptor inner = services.Last(descriptor =>
                descriptor.ServiceType == typeof(IAuthenticationService)
            );
            services.Remove(inner);
            services.AddScoped<IAuthenticationService>(provider => new Checked(
                (IAuthenticationService)
                    ActivatorUtilities.CreateInstance(
                        provider,
                        inner.ImplementationType!
                    ),
                this
            ));
        }

        private sealed class Checked(
            IAuthenticationService inner,
            FailingChecks owner
        ) : IAuthenticationService
        {
            public Task<AuthenticateResult> AuthenticateAsync(
                HttpContext context,
                string? scheme
            ) =>
                owner.Fail
                && context.Features.Get<SessionReauthenticationFeature>()
                    is not null
                    ? Task.FromResult(AuthenticateResult.Fail("Ended."))
                    : inner.AuthenticateAsync(context, scheme);

            public Task ChallengeAsync(
                HttpContext context,
                string? scheme,
                AuthenticationProperties? properties
            ) => inner.ChallengeAsync(context, scheme, properties);

            public Task ForbidAsync(
                HttpContext context,
                string? scheme,
                AuthenticationProperties? properties
            ) => inner.ForbidAsync(context, scheme, properties);

            public Task SignInAsync(
                HttpContext context,
                string? scheme,
                System.Security.Claims.ClaimsPrincipal principal,
                AuthenticationProperties? properties
            ) => inner.SignInAsync(context, scheme, principal, properties);

            public Task SignOutAsync(
                HttpContext context,
                string? scheme,
                AuthenticationProperties? properties
            ) => inner.SignOutAsync(context, scheme, properties);
        }
    }

    private sealed class Relay : ISessionEndChannel
    {
        public RealtimeConnectionRegistry? Registry { get; set; }

        public Task PublishAsync(
            SessionEnd end,
            CancellationToken cancellationToken
        )
        {
            Registry?.Apply(end);
            return Task.CompletedTask;
        }
    }
}
