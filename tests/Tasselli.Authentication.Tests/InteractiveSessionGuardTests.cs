using System.Diagnostics.Metrics;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// The guards of InteractiveSessionService that run before the store or the
// principal source is asked, and the refusals a later read adds.
public sealed class InteractiveSessionGuardTests
{
    private static readonly SessionPolicy Policy = new(
        AuthenticationAssurance.Primary,
        StrongAuthenticationMethods.Primary,
        TimeSpan.FromHours(1)
    );

    [Fact]
    public async Task AnInvalidClientOrTokenIsRefusedBeforeTheStoreIsRead()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        var store = new GuardStore(f.Base.Store);
        var sessions = new InteractiveSessionService(
            store,
            f.Principals,
            Options(),
            f.Base.Clock
        );
        SessionClient client = f.Client(grant) with
        {
            Profile = (SessionProfile)99,
        };

        await InvalidSessionAsync(() =>
            sessions.RefreshAsync(
                grant.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                client
            )
        );
        await InvalidSessionAsync(() =>
            sessions.AuthenticateAsync(grant.AccessToken, client)
        );
        await InvalidSessionAsync(() =>
            sessions.LogoutAsync(grant.RefreshToken, client)
        );
        await InvalidSessionAsync(() =>
            sessions.AuthenticateStoredAsync(
                grant.AccessToken,
                client,
                CancellationToken.None
            )
        );
        await InvalidSessionAsync(() =>
            sessions.LogoutAsync("malformed", f.Client(grant))
        );

        Assert.Equal(0, store.Reads);
    }

    [Fact]
    public async Task ASubjectOfAnotherAuthorityIsRefusedBeforeTheSourceIsAsked()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        var principals = new DelegatePrincipals(subject =>
            new(subject, ["member"], f.Principals.Policy)
        );
        var sessions = new InteractiveSessionService(
            f.Base.Store,
            principals,
            Options("other"),
            f.Base.Clock
        );

        await InvalidSessionAsync(() =>
            sessions.AuthenticateAsync(grant.AccessToken, f.Client(grant))
        );

        Assert.Empty(principals.Requests);
    }

    [Fact]
    public async Task ElevationRefusesAStoredRestrictionTheSourceNoLongerReports()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        f.Principals.Restriction = SessionHttpTests.EnrollmentOnly;
        SessionGrant grant = await f.LoginAsync();
        f.Principals.Restriction = null;

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.ElevateAsync(
                    grant.AccessToken,
                    f.Client(grant),
                    "proof"
                )
            );

        Assert.Equal("Authentication.SessionRestricted", error.Code);
    }

    [Fact]
    public async Task ElevationWithoutALifetimeIsUnavailableBeforeTheStoreIsAsked()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        var store = new GuardStore(f.Base.Store);
        var sessions = new InteractiveSessionService(
            store,
            f.Principals,
            Options(),
            f.Base.Clock
        );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                sessions.ElevateAsync(
                    grant.AccessToken,
                    f.Client(grant),
                    "proof"
                )
            );

        Assert.Equal("Authentication.ElevationUnavailable", error.Code);
        Assert.Equal(0, store.Elevations);
    }

    [Fact]
    public async Task SelectingAContextRefusesARestrictedSession()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        f.Principals.Restriction = SessionHttpTests.EnrollmentOnly;

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.SelectContextAsync(
                    grant.AccessToken,
                    f.Client(grant),
                    "context-1"
                )
            );

        Assert.Equal("Authentication.SessionRestricted", error.Code);
    }

    [Fact]
    public async Task LiftingARepairedRestrictionOfAnUnrestrictedSessionAnswersNull()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();

        Assert.Null(
            await f.Sessions.LiftRepairedRestrictionAsync(
                grant.AccessToken,
                f.Client(grant),
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task RaisingAfterEnrollmentAnswersNullWhenTheSourceNowRestricts()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        var store = new GuardStore(f.Base.Store);
        InteractiveSessionService sessions = RestrictingOnSecondRead(f, store);

        Assert.Null(
            await sessions.RaiseAfterEnrollmentAsync(
                grant.AccessToken,
                f.Client(grant),
                grant.Session,
                StrongAuthenticationMethods.Totp,
                CancellationToken.None
            )
        );
        Assert.Equal(0, store.Raises);
    }

    [Fact]
    public void RequirePolicyRejectsAnInvalidPolicyAProofWouldMeet()
    {
        DateTimeOffset now = DateTimeOffset.UnixEpoch.AddDays(1);
        StrongAuthenticationException error =
            Assert.Throws<StrongAuthenticationException>(() =>
                SessionRules.RequirePolicy(
                    Proof(now),
                    Policy with
                    {
                        ElevationLifetime = TimeSpan.FromSeconds(1),
                    },
                    now
                )
            );

        Assert.Equal("Authentication.InvalidPolicy", error.Code);
    }

    [Fact]
    public void RequireLoginPolicyAppliesTheSessionPolicyFirst()
    {
        DateTimeOffset now = DateTimeOffset.UnixEpoch.AddDays(1);
        StrongAuthenticationException error =
            Assert.Throws<StrongAuthenticationException>(() =>
                SessionRules.RequireLoginPolicy(
                    Proof(now.AddHours(-2)),
                    Policy,
                    now
                )
            );

        Assert.Equal("Authentication.ReauthenticationRequired", error.Code);
    }

    [Fact]
    public void RequirePolicyAcceptsAProofExactlyAsOldAsTheMaximumAge()
    {
        DateTimeOffset now = DateTimeOffset.UnixEpoch.AddDays(1);

        SessionRules.RequirePolicy(Proof(now.AddHours(-1)), Policy, now);
        StrongAuthenticationException error =
            Assert.Throws<StrongAuthenticationException>(() =>
                SessionRules.RequirePolicy(
                    Proof(now.AddHours(-1).AddTicks(-1)),
                    Policy,
                    now
                )
            );

        Assert.Equal("Authentication.ReauthenticationRequired", error.Code);
    }

    [Fact]
    public void OptionsAcceptEveryExactBoundAndRefuseOneStepPast()
    {
        var tick = TimeSpan.FromTicks(1);
        Action<InteractiveSessionOptions>[] accepted =
        [
            options => options.Authority = new string('a', 128),
            options => options.ApplicationId = new string('a', 128),
            options => options.AccessLifetime = TimeSpan.FromSeconds(30),
            options => options.AccessLifetime = TimeSpan.FromMinutes(15),
            options => options.RefreshLifetime = options.AccessLifetime,
            options =>
            {
                options.AccessLifetime = TimeSpan.FromSeconds(30);
                options.RefreshLifetime = TimeSpan.FromSeconds(30);
                options.AbsoluteLifetime = TimeSpan.FromMinutes(1);
            },
            options => options.AbsoluteLifetime = TimeSpan.FromDays(90),
            options => options.RetryWindow = TimeSpan.FromSeconds(1),
            options => options.RetryWindow = TimeSpan.FromMinutes(1),
            options => options.MaximumSessions = 1,
            options => options.MaximumSessions = 100,
            options =>
                options.TransientAbsoluteLifetime = TimeSpan.FromMinutes(1),
        ];
        Action<InteractiveSessionOptions>[] refused =
        [
            options => options.Authority = new string('a', 129),
            options => options.ApplicationId = new string('a', 129),
            options => options.AccessLifetime = TimeSpan.FromSeconds(30) - tick,
            options => options.AccessLifetime = TimeSpan.FromMinutes(15) + tick,
            options => options.RefreshLifetime = options.AccessLifetime - tick,
            options =>
            {
                options.AccessLifetime = TimeSpan.FromSeconds(30);
                options.RefreshLifetime = TimeSpan.FromSeconds(30);
                options.AbsoluteLifetime = TimeSpan.FromMinutes(1) - tick;
            },
            options => options.AbsoluteLifetime = TimeSpan.FromDays(90) + tick,
            options => options.RetryWindow = TimeSpan.FromSeconds(1) - tick,
            options => options.RetryWindow = TimeSpan.FromMinutes(1) + tick,
            options => options.MaximumSessions = 0,
            options => options.MaximumSessions = 101,
            options =>
                options.TransientAbsoluteLifetime =
                    TimeSpan.FromMinutes(1) - tick,
        ];

        foreach (Action<InteractiveSessionOptions> configure in accepted)
        {
            Assert.True(Configured(configure).IsValid());
        }
        foreach (Action<InteractiveSessionOptions> configure in refused)
        {
            Assert.False(Configured(configure).IsValid());
        }
    }

    [Fact]
    public void APolicyIsValidAtEveryExactBoundAndInvalidOneStepPast()
    {
        var tick = TimeSpan.FromTicks(1);
        SessionPolicy[] accepted =
        [
            Policy with
            {
                MaximumAuthenticationAge = TimeSpan.FromDays(90),
            },
            Policy with
            {
                Revocation = new(AuthenticationAssurance.Primary, tick),
            },
            Policy with
            {
                Revocation = new(
                    AuthenticationAssurance.Primary,
                    TimeSpan.FromDays(90)
                ),
            },
            Policy with
            {
                ElevationLifetime = TimeSpan.FromMinutes(1),
            },
            Policy with
            {
                ElevationLifetime = SessionPolicy.MaximumElevationLifetime,
            },
        ];
        SessionPolicy[] refused =
        [
            Policy with
            {
                MaximumAuthenticationAge = TimeSpan.FromDays(90) + tick,
            },
            Policy with
            {
                Revocation = new(
                    AuthenticationAssurance.Primary,
                    TimeSpan.Zero
                ),
            },
            Policy with
            {
                Revocation = new(
                    AuthenticationAssurance.Primary,
                    TimeSpan.FromDays(90) + tick
                ),
            },
            Policy with
            {
                ElevationLifetime = TimeSpan.FromMinutes(1) - tick,
            },
            Policy with
            {
                ElevationLifetime =
                    SessionPolicy.MaximumElevationLifetime + tick,
            },
        ];

        foreach (SessionPolicy policy in accepted)
        {
            SessionRules.ValidatePolicy(policy);
        }
        foreach (SessionPolicy policy in refused)
        {
            Assert.Equal(
                "Authentication.InvalidPolicy",
                Assert
                    .Throws<StrongAuthenticationException>(() =>
                        SessionRules.ValidatePolicy(policy)
                    )
                    .Code
            );
        }
    }

    [Fact]
    public void ARestrictionLastsOneMinuteToOneDay()
    {
        var tick = TimeSpan.FromTicks(1);

        foreach (
            TimeSpan lifetime in new[]
            {
                TimeSpan.FromMinutes(1),
                TimeSpan.FromDays(1),
            }
        )
        {
            SessionRules.ValidateRestriction(
                new(SessionRestrictionKind.EnrollmentOnly, lifetime)
            );
        }
        foreach (
            TimeSpan lifetime in new[]
            {
                TimeSpan.FromMinutes(1) - tick,
                TimeSpan.FromDays(1) + tick,
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidPolicy",
                Assert
                    .Throws<StrongAuthenticationException>(() =>
                        SessionRules.ValidateRestriction(
                            new(SessionRestrictionKind.EnrollmentOnly, lifetime)
                        )
                    )
                    .Code
            );
        }
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    [InlineData(64, true)]
    [InlineData(65, false)]
    public void AnImpersonationReasonIsOneToSixtyFourCharacters(
        int length,
        bool valid
    ) =>
        Assert.Equal(
            valid,
            ImpersonationActions.ValidReason(new string('r', length))
        );

    [Theory]
    [InlineData(100, 128, true)]
    [InlineData(101, 128, false)]
    [InlineData(1, 129, false)]
    public async Task APrincipalHoldsUpToAHundredRolesOfUpTo128Characters(
        int count,
        int length,
        bool accepted
    )
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        f.Principals.Roles =
        [
            .. Enumerable.Repeat(new string('r', length), count),
        ];

        if (accepted)
        {
            SessionGrant grant = await f.LoginAsync();
            Assert.Equal(
                count,
                (
                    await f.Sessions.AuthenticateAsync(
                        grant.AccessToken,
                        f.Client(grant)
                    )
                )
                    .Roles
                    .Length
            );
        }
        else
        {
            await InvalidSessionAsync(() => f.LoginAsync());
        }
    }

    // A store that answers a restriction ending at the read instant; the EF
    // store never keeps one past its session, so only a faulty one could.
    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    public async Task AStoredRestrictionIsRefusedFromTheInstantItExpires(
        long ticks,
        bool accepted
    )
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        f.Principals.Restriction = SessionHttpTests.EnrollmentOnly;
        SessionGrant grant = await f.LoginAsync();
        var sessions = new InteractiveSessionService(
            new GuardStore(f.Base.Store)
            {
                Read = state =>
                    state with
                    {
                        Restriction = state.Restriction! with
                        {
                            ExpiresAt = f
                                .Base.Clock.GetUtcNow()
                                .AddTicks(ticks),
                        },
                    },
            },
            f.Principals,
            Options(),
            f.Base.Clock
        );
        Task<SessionIdentity> Authenticate() =>
            sessions.AuthenticateAsync(grant.AccessToken, f.Client(grant));

        if (accepted)
        {
            Assert.NotNull((await Authenticate()).Session.Restriction);
        }
        else
        {
            await InvalidSessionAsync(Authenticate);
        }
    }

    // The sign-in is past the default 10-minute revocation age; a step-up
    // proof stands in up to that age, inclusive.
    [Theory]
    [InlineData(0, true)]
    [InlineData(-1, false)]
    public async Task AStepUpProofExactlyAsOldAsTheRevocationAgeStillRevokes(
        long ticks,
        bool accepted
    )
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant login = await f.LoginAsync();
        f.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        SessionGrant grant = await f.Sessions.RefreshAsync(
            login.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(login)
        );
        var proof = new VerifiedAuthentication(
            f.Base.Subject,
            AuthenticationAssurance.Primary,
            f.Base.Clock.GetUtcNow()
                - SessionRevocationPolicy.Default.MaximumAuthenticationAge
                + TimeSpan.FromTicks(ticks),
            grant.Session.Authentication.SecurityVersion
        );
        Task Revoke() =>
            f.Sessions.RevokeOtherSessionsAsync(
                grant.AccessToken,
                f.Client(grant),
                proof
            );

        if (accepted)
        {
            await Revoke();
        }
        else
        {
            Assert.Equal(
                "Authentication.StepUpRequired",
                (
                    await Assert.ThrowsAsync<StrongAuthenticationException>(
                        Revoke
                    )
                ).Code
            );
        }
    }

    [Fact]
    public async Task AChannelCancelledAtTheLimitIsCountedAsATimeout()
    {
        // Only this test's publish is counted, whatever else runs at once.
        var mine = new AsyncLocal<bool> { Value = true };
        long timeouts = 0;
        long failures = 0;
        using MeterListener timeoutListener = PostLoginHookTests.Listen(
            "tasselli.session_end.channel_timeouts",
            value =>
            {
                if (mine.Value)
                {
                    Interlocked.Add(ref timeouts, value);
                }
            }
        );
        using MeterListener failureListener = PostLoginHookTests.Listen(
            "tasselli.session_end.channel_failures",
            value =>
            {
                if (mine.Value)
                {
                    Interlocked.Add(ref failures, value);
                }
            }
        );

        await SessionEndPublisher.PublishAsync(
            [new CancelledAtTheLimitChannel()],
            new SessionEnd(
                new("cloud", TestUserIds.Of("user-1")),
                null,
                null,
                DateTimeOffset.UnixEpoch,
                SessionEndReasons.Password
            )
        );

        Assert.Equal(1, Interlocked.Read(ref timeouts));
        Assert.Equal(0, Interlocked.Read(ref failures));
    }

    [Fact]
    public async Task ALoginWithAnInvalidClientIsRefusedBeforeTheProofIsSpent()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);

        await InvalidSessionAsync(() =>
            f.Sessions.LoginAsync(
                f.Base.Subject,
                proof.Token,
                InteractiveSessionService.NewRequestId(),
                client with
                {
                    Profile = (SessionProfile)99,
                }
            )
        );

        SessionGrant grant = await f.Sessions.LoginAsync(
            f.Base.Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            client
        );
        Assert.Equal(SessionProfile.Browser, grant.Session.Profile);
    }

    [Fact]
    public async Task ARefreshThatAccessLetsThroughKeepsTheSelectedContext()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        await f.Sessions.SelectContextAsync(
            grant.AccessToken,
            f.Client(grant),
            "context-1"
        );

        SessionGrant refreshed = await f.Sessions.RefreshAsync(
            grant.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(grant),
            (_, _) => ValueTask.FromResult(RefreshAccessOutcome.Continue),
            default
        );

        Assert.Equal("context-1", refreshed.Session.ContextId);
    }

    [Fact]
    public async Task ARefreshWithoutAccessKeepsTheContextTheStoreAnswered()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var store = new GuardStore(f.Base.Store)
        {
            Refreshed = grant =>
                grant with
                {
                    Session = grant.Session with { ContextId = "context-2" },
                },
        };
        InteractiveSessionService sessions = new(
            store,
            f.Principals,
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock,
            [],
            new LoginFlowScope()
        );
        SessionGrant grant = await f.LoginAsync();

        SessionGrant refreshed = await sessions.RefreshAsync(
            grant.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(grant)
        );

        // Only a refresh that access judged clears a context it did not judge.
        Assert.Equal("context-2", refreshed.Session.ContextId);
    }

    // RFC 0002 relaxations are opt-in: on a context shaped as before them (no
    // remembered factor table), the session store refreshes and revokes the
    // other sessions and every session as it did.
    [Fact]
    public async Task AContextWithoutTheRememberedFactorTableRefreshesAndRevokes()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        await using (
            StrongAuthenticationTests.AuthenticationContext context =
                f.Base.Factory.CreateDbContext()
        )
        {
            Assert.Null(
                context.Model.FindEntityType(typeof(RememberedFactorRecord))
            );
        }
        SessionGrant first = await f.LoginAsync();
        SessionGrant second = await f.LoginAsync();

        SessionGrant refreshed = await f.Sessions.RefreshAsync(
            first.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(first)
        );
        await f.Sessions.RevokeOtherSessionsAsync(
            refreshed.AccessToken,
            f.Client(refreshed)
        );
        await InvalidSessionAsync(() =>
            f.Sessions.RefreshAsync(
                second.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(second)
            )
        );
        await f.Sessions.RevokeAsync(
            refreshed.AccessToken,
            f.Client(refreshed),
            all: true
        );

        await InvalidSessionAsync(() =>
            f.Sessions.RefreshAsync(
                refreshed.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(refreshed)
            )
        );
    }

    // A callback that judged nothing (re-evaluation off, no remembered
    // factor) leaves the context as a host without access would: a judged
    // one would clear it, which this store cannot do.
    [Fact]
    public async Task AnUnjudgedRefreshKeepsTheContextTheStoreAnswered()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var store = new GuardStore(f.Base.Store)
        {
            Refreshed = grant =>
                grant with
                {
                    Session = grant.Session with { ContextId = "context-2" },
                },
        };
        InteractiveSessionService sessions = new(
            store,
            f.Principals,
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock,
            [],
            new LoginFlowScope()
        );
        SessionGrant grant = await f.LoginAsync();

        SessionGrant refreshed = await sessions.RefreshAsync(
            grant.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(grant),
            (_, _) => ValueTask.FromResult(RefreshAccessOutcome.Unjudged),
            default
        );

        Assert.Equal("context-2", refreshed.Session.ContextId);
    }

    [Fact]
    public async Task AReplayedRefreshTokenEndsTheSessionAsAReplay()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var ends = new SessionEnds();
        InteractiveSessionService sessions = new(
            f.Base.Store,
            f.Principals,
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock,
            [],
            new LoginFlowScope(),
            sessionEnds: [ends]
        );
        SessionGrant grant = await f.LoginAsync();
        await sessions.RefreshAsync(
            grant.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(grant)
        );
        f.Base.Clock.Advance(TimeSpan.FromMinutes(5));

        await InvalidSessionAsync(() =>
            sessions.RefreshAsync(
                grant.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(grant)
            )
        );

        SessionEnd end = Assert.Single(ends.Ends);
        Assert.Equal(SessionEndReasons.Replay, end.Reason);
        Assert.Equal(grant.Session.Id, end.SessionId);
    }

    [Fact]
    public void TheRevokeFailureCountersCarryTheirNamesAndDescriptions()
    {
        Dictionary<string, string?> described = [];
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, _) =>
            {
                if (instrument.Meter.Name == "Tasselli.Authentication")
                {
                    lock (described)
                    {
                        described[instrument.Name] = instrument.Description;
                    }
                }
            },
        };
        System.Runtime.CompilerServices.RuntimeHelpers.RunClassConstructor(
            typeof(InteractiveSessionService).TypeHandle
        );

        listener.Start();

        Assert.Equal(
            "Decoy sessions the session backstop could not revoke; the login was refused all the same.",
            described["tasselli.authentication.decoy_revoke_failures"]
        );
        Assert.Equal(
            "Sessions a refused login admission could not revoke; the login was refused all the same.",
            described["tasselli.authentication.admission_revoke_failures"]
        );
    }

    internal static async Task InvalidSessionAsync(Func<Task> call)
    {
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(call);
        Assert.Equal("Authentication.InvalidSession", error.Code);
    }

    private static SessionAuthentication Proof(DateTimeOffset at) =>
        new(
            new("cloud", TestUserIds.Of("user-1")),
            StrongAuthenticationMethods.Primary,
            AuthenticationAssurance.Primary,
            at,
            0,
            0
        );

    // The first principal read (AuthenticateAsync) is unrestricted, every
    // later one restricted.
    private static InteractiveSessionService RestrictingOnSecondRead(
        SessionFixture f,
        IInteractiveSessionStore store
    )
    {
        int reads = 0;
        return new(
            store,
            new DelegatePrincipals(subject =>
                new(subject, ["member"], f.Principals.Policy)
                {
                    Restriction =
                        ++reads > 1 ? SessionHttpTests.EnrollmentOnly : null,
                }
            ),
            Options(),
            f.Base.Clock
        );
    }

    private static InteractiveSessionOptions Configured(
        Action<InteractiveSessionOptions> configure
    )
    {
        var options = new InteractiveSessionOptions
        {
            Authority = "cloud",
            ApplicationId = "test-product",
        };
        configure(options);
        return options;
    }

    private static IOptions<InteractiveSessionOptions> Options(
        string authority = "cloud"
    ) =>
        Microsoft.Extensions.Options.Options.Create(
            new InteractiveSessionOptions
            {
                Authority = authority,
                ApplicationId = "test-product",
            }
        );

    // Holds the publish until the publisher's limit cancels its token, then
    // answers cancelled, as a channel honouring the token would.
    private sealed class CancelledAtTheLimitChannel : ISessionEndChannel
    {
        public Task PublishAsync(
            SessionEnd end,
            CancellationToken cancellationToken
        )
        {
            cancellationToken.WaitHandle.WaitOne(TimeSpan.FromSeconds(30));
            return Task.FromCanceled(cancellationToken);
        }
    }
}

// The service side of impersonation: start guards, refresh re-authorization
// and the exit from inside the session.
public sealed partial class ImpersonationTests
{
    [Fact]
    public async Task StartImpersonationChecksTheClientTheActorAndTheInputFirst()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant staff = await f.LoginAsync();
        var actor = new SessionIdentity(staff.Session, ["staff"]);
        SessionClient client = f.Client(staff);
        // Staff is unknown to the fixture source, so a start that went past
        // the guards would fail reading it.
        Task<SessionGrant> StartAsync(
            SessionIdentity identity,
            string reason,
            SessionClient caller
        ) =>
            f.Sessions.StartImpersonationAsync(
                identity,
                Staff,
                reason,
                InteractiveSessionService.NewRequestId(),
                caller,
                new(TimeSpan.FromHours(1))
            );

        await InteractiveSessionGuardTests.InvalidSessionAsync(() =>
            StartAsync(actor, "", client with { Profile = (SessionProfile)99 })
        );
        StrongAuthenticationException nested =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                StartAsync(
                    new(
                        staff.Session with
                        {
                            Actor = new(Staff, Guid.NewGuid()),
                        },
                        ["staff"]
                    ),
                    "support",
                    client
                )
            );
        Assert.Equal(ImpersonationRefusedError.DefaultCode, nested.Code);
        StrongAuthenticationException input =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                StartAsync(actor, "", client)
            );
        Assert.Equal("Authentication.InvalidInput", input.Code);
    }

    // Staff is unknown to the fixture source: a grant inside the bounds
    // passes the input guard and fails reading it.
    [Fact]
    public async Task StartImpersonationTakesAGrantOfOneMinuteToEightHours()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant staff = await f.LoginAsync();
        var actor = new SessionIdentity(staff.Session, ["staff"]);
        var tick = TimeSpan.FromTicks(1);

        foreach (
            (TimeSpan lifetime, string code) in new[]
            {
                (TimeSpan.FromMinutes(1) - tick, "Authentication.InvalidInput"),
                (TimeSpan.FromMinutes(1), "Authentication.InvalidSession"),
                (TimeSpan.FromHours(8), "Authentication.InvalidSession"),
                (TimeSpan.FromHours(8) + tick, "Authentication.InvalidInput"),
            }
        )
        {
            StrongAuthenticationException error =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    f.Sessions.StartImpersonationAsync(
                        actor,
                        Staff,
                        "support",
                        InteractiveSessionService.NewRequestId(),
                        f.Client(staff),
                        new(lifetime)
                    )
                );
            Assert.Equal(code, error.Code);
        }
    }

    [Fact]
    public async Task StartImpersonationRefusesAGrantTheStoreDidNotBindToTheActor()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant staff = await LoginAsync(f, Staff, 10);
        InteractiveSessionService sessions = GuardService(
            f,
            new GuardStore(f.Base.Store) { DropActor = true },
            new AnyPrincipals(f.Principals.Policy)
        );

        await InteractiveSessionGuardTests.InvalidSessionAsync(() =>
            sessions.StartImpersonationAsync(
                new(
                    staff.Session with
                    {
                        Authentication = staff.Session.Authentication with
                        {
                            Assurance = AuthenticationAssurance.MultiFactor,
                        },
                    },
                    ["staff"]
                ),
                f.Base.Subject,
                "support",
                InteractiveSessionService.NewRequestId(),
                f.Client(staff),
                new(TimeSpan.FromHours(1))
            )
        );
    }

    [Fact]
    public async Task ExitingFromInsideRevokesOnlyTheImpersonationAndReportsItOnce()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var ends = new SessionEnds();
        var sink = new SecurityEventSink();
        InteractiveSessionService sessions = GuardService(
            f,
            f.Base.Store,
            new AnyPrincipals(f.Principals.Policy),
            ends: ends,
            sink: sink
        );
        SessionGrant own = await LoginAsync(f, f.Base.Subject, 10);
        SessionGrant started = await StartedAsync(f);

        await sessions.RevokeAsync(started.AccessToken, f.Client(started));

        Assert.Null(await ReadAsync(f, started));
        Assert.NotNull(await ReadAsync(f, own));
        SessionEnd end = Assert.Single(ends.Ends);
        Assert.Equal(started.Session.Id, end.SessionId);
        Assert.Equal(SessionEndReasons.Revoked, end.Reason);
        Assert.Single(sink.Of(SecurityEventKind.ImpersonationEnded));
    }

    // Another request or a prune ended it first: that end has its own report.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnImpersonationEndedMeanwhileIsNotReportedByItsLogout(
        bool revoked
    )
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var sink = new SecurityEventSink();
        InteractiveSessionService sessions = GuardService(
            f,
            f.Base.Store,
            new AnyPrincipals(f.Principals.Policy),
            sink: sink
        );
        SessionGrant started = await StartedAsync(f);
        f.Base.Commands.PruneRevokes = revoked;
        f.Base.Commands.Prune = ("authentication_accounts", started.Session.Id);

        await sessions.LogoutAsync(started.RefreshToken, f.Client(started));

        Assert.Null(f.Base.Commands.Prune);
        Assert.Empty(sink.Of(SecurityEventKind.ImpersonationEnded));
    }

    [Fact]
    public async Task AnImpersonationThePolicyRevokesAfterItsLogoutIsReportedOnce()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var sink = new SecurityEventSink();
        InteractiveSessionService sessions = GuardService(
            f,
            f.Base.Store,
            new AnyPrincipals(f.Principals.Policy),
            new Lifetime(TimeSpan.FromHours(1)),
            sink: sink
        );
        SessionGrant started = await StartedAsync(f);

        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            sessions.RefreshAsync(
                started.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(started),
                async (_, token) =>
                {
                    await sessions.LogoutAsync(
                        started.RefreshToken,
                        f.Client(started),
                        token
                    );
                    return RefreshAccessOutcome.Revoke;
                },
                default
            )
        );

        Assert.Single(sink.Of(SecurityEventKind.ImpersonationEnded));
    }

    [Fact]
    public async Task ARefreshAStoreDidNotCapEndsTheImpersonation()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        InteractiveSessionService sessions = GuardService(
            f,
            new GuardStore(f.Base.Store) { IgnoreLimit = true },
            new AnyPrincipals(f.Principals.Policy),
            new Lifetime(TimeSpan.FromMinutes(30))
        );
        SessionGrant started = await StartedAsync(f);

        await InteractiveSessionGuardTests.InvalidSessionAsync(() =>
            sessions.RefreshAsync(
                started.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(started)
            )
        );
    }

    [Fact]
    public async Task ARefreshAfterTheStaffStopsResolvingEndsTheImpersonation()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var sink = new SecurityEventSink();
        InteractiveSessionService sessions = GuardService(
            f,
            f.Base.Store,
            new DelegatePrincipals(subject =>
                subject == Staff
                    ? null
                    : new(subject, ["member"], f.Principals.Policy)
            ),
            new Lifetime(TimeSpan.FromHours(1)),
            sink: sink
        );
        SessionGrant started = await StartedAsync(f);

        await InteractiveSessionGuardTests.InvalidSessionAsync(() =>
            sessions.RefreshAsync(
                started.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(started)
            )
        );

        Assert.Null(await ReadAsync(f, started));
        Assert.Single(sink.Of(SecurityEventKind.ImpersonationEnded));
    }

    [Fact]
    public async Task ARefreshPastTheRenewedGrantEndsTheImpersonation()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var ends = new SessionEnds();
        var sink = new SecurityEventSink();
        InteractiveSessionService sessions = GuardService(
            f,
            f.Base.Store,
            new AnyPrincipals(f.Principals.Policy),
            new Lifetime(TimeSpan.FromMinutes(1)),
            ends,
            sink
        );
        SessionGrant started = await StartedAsync(f);
        f.Base.Clock.Advance(TimeSpan.FromMinutes(2));

        await InteractiveSessionGuardTests.InvalidSessionAsync(() =>
            sessions.RefreshAsync(
                started.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(started)
            )
        );

        Assert.Equal(
            SessionEndReasons.Impersonation,
            Assert.Single(ends.Ends).Reason
        );
        Assert.Single(sink.Of(SecurityEventKind.ImpersonationEnded));
    }

    [Theory]
    [InlineData(-1, false)]
    [InlineData(0, true)]
    public async Task ARefreshAtTheInstantTheRenewedGrantRunsOutEndsTheImpersonation(
        long ticks,
        bool ended
    )
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var ends = new SessionEnds();
        var sink = new SecurityEventSink();
        InteractiveSessionService sessions = GuardService(
            f,
            f.Base.Store,
            new AnyPrincipals(f.Principals.Policy),
            new Lifetime(TimeSpan.FromMinutes(1)),
            ends,
            sink
        );
        SessionGrant started = await StartedAsync(f);
        f.Base.Clock.Advance(
            TimeSpan.FromMinutes(1) + TimeSpan.FromTicks(ticks)
        );
        Task<SessionGrant> Refresh() =>
            sessions.RefreshAsync(
                started.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(started)
            );

        if (!ended)
        {
            Assert.Equal(
                started.Session.CreatedAt + TimeSpan.FromMinutes(1),
                (await Refresh()).Session.AbsoluteExpiresAt
            );
            Assert.Empty(ends.Ends);
            return;
        }
        await InteractiveSessionGuardTests.InvalidSessionAsync(Refresh);

        Assert.Equal(
            SessionEndReasons.Impersonation,
            Assert.Single(ends.Ends).Reason
        );
        Assert.Single(sink.Of(SecurityEventKind.ImpersonationEnded));
        Assert.Null(await ReadAsync(f, started));
    }

    // The staff principal is read only for the actor, so its own policy and
    // restriction are validated there or nowhere.
    [Fact]
    public async Task AnInvalidStaffPolicyOrRestrictionRefusesTheImpersonation()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionGrant started = await StartedAsync(f);
        foreach (
            Func<SessionPrincipal, SessionPrincipal> invalid in new Func<
                SessionPrincipal,
                SessionPrincipal
            >[]
            {
                staff =>
                    staff with
                    {
                        Policy = staff.Policy with
                        {
                            MaximumAuthenticationAge = TimeSpan.Zero,
                        },
                    },
                staff =>
                    staff with
                    {
                        Restriction = new(
                            SessionRestrictionKind.EnrollmentOnly,
                            TimeSpan.Zero
                        ),
                    },
            }
        )
        {
            InteractiveSessionService sessions = GuardService(
                f,
                f.Base.Store,
                new DelegatePrincipals(subject =>
                {
                    var principal = new SessionPrincipal(
                        subject,
                        ["member"],
                        f.Principals.Policy
                    );
                    return subject == Staff ? invalid(principal) : principal;
                })
            );

            StrongAuthenticationException error =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    sessions.AuthenticateAsync(
                        started.AccessToken,
                        f.Client(started)
                    )
                );

            Assert.Equal("Authentication.InvalidPolicy", error.Code);
        }
    }

    [Fact]
    public async Task AnAccessRevokeAtRefreshEndsTheImpersonation()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        var ends = new SessionEnds();
        var sink = new SecurityEventSink();
        InteractiveSessionService sessions = GuardService(
            f,
            f.Base.Store,
            new AnyPrincipals(f.Principals.Policy),
            new Lifetime(TimeSpan.FromHours(1)),
            ends,
            sink
        );
        SessionGrant started = await StartedAsync(f);

        await InteractiveSessionGuardTests.InvalidSessionAsync(() =>
            sessions.RefreshAsync(
                started.RefreshToken,
                InteractiveSessionService.NewRequestId(),
                f.Client(started),
                (_, _) => ValueTask.FromResult(RefreshAccessOutcome.Revoke),
                default
            )
        );

        Assert.Equal(
            SessionEndReasons.AccessPolicy,
            Assert.Single(ends.Ends).Reason
        );
        Assert.Single(sink.Of(SecurityEventKind.ImpersonationEnded));
    }

    // An impersonation of the fixture subject by Staff, through the store.
    private static async Task<SessionGrant> StartedAsync(SessionFixture f)
    {
        SessionGrant staff = await LoginAsync(f, Staff, 10);
        return await f.Base.Store.StartImpersonationAsync(
            Start(f, staff.Session, f.NewClient(), NewRequest()),
            CancellationToken.None
        );
    }

    private static InteractiveSessionService GuardService(
        SessionFixture f,
        IInteractiveSessionStore store,
        ISessionPrincipalSource principals,
        IImpersonationAuthorizer? authorizer = null,
        SessionEnds? ends = null,
        SecurityEventSink? sink = null
    ) =>
        new(
            store,
            principals,
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock,
            [],
            new LoginFlowScope(),
            sessionEnds: ends is null ? [] : [ends],
            impersonation: authorizer,
            observers: sink is null ? [] : [sink]
        );

    private sealed class Lifetime(TimeSpan lifetime) : IImpersonationAuthorizer
    {
        public Task<ImpersonationGrant?> AuthorizeAsync(
            ImpersonationRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult<ImpersonationGrant?>(new(lifetime));
    }
}

internal sealed class DelegatePrincipals(
    Func<AuthenticationSubject, SessionPrincipal?> resolve
) : ISessionPrincipalSource
{
    public List<AuthenticationSubject> Requests { get; } = [];

    public Task<SessionPrincipal?> ResolveAsync(
        AuthenticationSubject requested,
        string applicationId,
        CancellationToken cancellationToken
    )
    {
        Requests.Add(requested);
        return Task.FromResult(resolve(requested));
    }
}

internal sealed class SessionEnds : ISessionEndChannel
{
    public List<SessionEnd> Ends { get; } = [];

    public Task PublishAsync(
        SessionEnd end,
        CancellationToken cancellationToken
    )
    {
        Ends.Add(end);
        return Task.CompletedTask;
    }
}

// Forwards to the EF store, counts the calls the guards must prevent and,
// when asked, answers as a faulty third-party store would.
internal sealed class GuardStore(IInteractiveSessionStore inner)
    : IInteractiveSessionStore
{
    public int Reads { get; private set; }

    public bool IgnoreLimit { get; init; }

    public bool DropActor { get; init; }

    public int Elevations { get; private set; }

    public int Refreshes { get; private set; }

    public int Raises { get; private set; }

    public Func<SessionState, SessionState>? Read { get; init; }

    public Func<SessionGrant, SessionGrant>? Refreshed { get; init; }

    public Task InvalidateSubjectAsync(
        AuthenticationSubject subject,
        Guid eventId,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => inner.InvalidateSubjectAsync(subject, eventId, now, cancellationToken);

    public Task<SessionGrant> StartSessionAsync(
        SessionStart request,
        CancellationToken cancellationToken
    ) => inner.StartSessionAsync(request, cancellationToken);

    public async Task<SessionGrant?> RefreshSessionAsync(
        SessionRefresh request,
        CancellationToken cancellationToken
    )
    {
        Refreshes++;
        SessionGrant? grant = await inner.RefreshSessionAsync(
            IgnoreLimit ? request with { AbsoluteLimit = null } : request,
            cancellationToken
        );
        return grant is not null && Refreshed is { } refreshed
            ? refreshed(grant)
            : grant;
    }

    public async Task<SessionState?> ReadSessionAsync(
        string tokenHash,
        bool refresh,
        string applicationId,
        SessionClient client,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        Reads++;
        SessionState? state = await inner.ReadSessionAsync(
            tokenHash,
            refresh,
            applicationId,
            client,
            now,
            cancellationToken
        );
        return state is not null && Read is { } read ? read(state) : state;
    }

    public Task RevokeSessionAsync(
        SessionState initiator,
        Guid targetSessionId,
        DateTimeOffset now,
        bool all,
        CancellationToken cancellationToken
    ) =>
        inner.RevokeSessionAsync(
            initiator,
            targetSessionId,
            now,
            all,
            cancellationToken
        );

    public Task<int> PruneSessionsAsync(
        DateTimeOffset now,
        int batchSize,
        CancellationToken cancellationToken
    ) => inner.PruneSessionsAsync(now, batchSize, cancellationToken);

    public async Task<SessionGrant> StartImpersonationAsync(
        ImpersonationStart request,
        CancellationToken cancellationToken
    )
    {
        SessionGrant started = await inner.StartImpersonationAsync(
            request,
            cancellationToken
        );
        return DropActor
            ? started with
            {
                Session = started.Session with { Actor = null },
            }
            : started;
    }

    public Task<SessionState> ElevateSessionAsync(
        SessionElevationRequest request,
        CancellationToken cancellationToken
    )
    {
        Elevations++;
        return inner.ElevateSessionAsync(request, cancellationToken);
    }

    public Task<SessionGrant?> RaiseSessionAssuranceAsync(
        SessionAssuranceRaise request,
        CancellationToken cancellationToken
    )
    {
        Raises++;
        return inner.RaiseSessionAssuranceAsync(request, cancellationToken);
    }
}
