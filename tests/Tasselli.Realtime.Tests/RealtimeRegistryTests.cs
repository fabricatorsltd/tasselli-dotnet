using System.Security.Claims;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Realtime.SignalR;

namespace Tasselli.Integrations.Tests;

// The immediate-close registry on its own: keying, the kept session, the
// register-then-check order, tombstones, their expiry and cap, and the
// connections of other schemes.
public sealed class RealtimeRegistryTests
{
    private static readonly AuthenticationSubject Alice = new(
        "cloud",
        TestUserIds.Of("alice")
    );
    private static readonly AuthenticationSubject Bob = new(
        "cloud",
        TestUserIds.Of("bob")
    );

    private readonly TestClock _clock = new(
        DateTimeOffset.FromUnixTimeSeconds(1_800_000_000)
    );

    [Fact]
    public void AnEndClosesItsSessionOrItsSubjectAndNothingElse()
    {
        RealtimeConnectionRegistry registry = Registry();
        var one = Guid.NewGuid();
        var two = Guid.NewGuid();
        var other = Guid.NewGuid();
        Caller first = Register(registry, Alice, one);
        Caller firstAgain = Register(registry, Alice, one);
        Caller second = Register(registry, Alice, two);
        Caller bob = Register(registry, Bob, other);

        registry.Apply(End(Alice, one));
        Assert.Equal(1, first.Aborts);
        Assert.Equal(1, firstAgain.Aborts);
        Assert.Equal(0, second.Aborts);
        Assert.Equal(0, bob.Aborts);

        // A session id is bound to its subject: Alice's end naming Bob's
        // session closes nothing.
        registry.Apply(End(Alice, other));
        Assert.Equal(0, bob.Aborts);

        registry.Apply(End(Alice, null));
        Assert.Equal(1, second.Aborts);
        Assert.Equal(0, bob.Aborts);
    }

    [Fact]
    public void AStaffEndClosesTheImpersonationsOfThatStaffMember()
    {
        RealtimeConnectionRegistry registry = Registry();
        var acting = new Caller(
            Guid.NewGuid().ToString("N"),
            Principal(Alice, Guid.NewGuid(), actor: Bob)
        );
        Assert.Equal(
            RegistrationOutcome.Admitted,
            registry.Register(RealtimeConnection.From(acting)!)
        );
        Caller own = Register(registry, Alice, Guid.NewGuid());

        // A session end of Bob names only Bob's session ids.
        registry.Apply(End(Bob, Guid.NewGuid()));
        Assert.Equal(0, acting.Aborts);

        registry.Apply(End(Bob, null));

        Assert.Equal(1, acting.Aborts);
        Assert.Equal(0, own.Aborts);
        // A late registration meets the staff tombstone too.
        Assert.Equal(
            RegistrationOutcome.Recheck,
            registry.Register(
                RealtimeConnection.From(
                    new Caller(
                        Guid.NewGuid().ToString("N"),
                        Principal(Alice, Guid.NewGuid(), actor: Bob)
                    )
                )!
            )
        );
    }

    [Fact]
    public void ASubjectEndSparesTheKeptSession()
    {
        RealtimeConnectionRegistry registry = Registry();
        var kept = Guid.NewGuid();
        var ended = Guid.NewGuid();
        Caller keep = Register(registry, Alice, kept);
        Caller end = Register(registry, Alice, ended);

        registry.Apply(End(Alice, null, kept));

        Assert.Equal(0, keep.Aborts);
        Assert.Equal(1, end.Aborts);
    }

    [Fact]
    public void AConnectionThatRegistersAfterAnEndMeetsItsTombstone()
    {
        RealtimeConnectionRegistry registry = Registry();
        var revoked = Guid.NewGuid();
        var kept = Guid.NewGuid();
        var raised = Guid.NewGuid();
        // The ends arrive between the handshakes and the registrations.
        registry.Apply(End(Alice, revoked));
        registry.Apply(End(Bob, null, kept));
        registry.Apply(
            End(Alice, raised) with
            {
                Reason = SessionEndReasons.Raised,
            }
        );

        Assert.Equal(
            RegistrationOutcome.Revoked,
            Outcome(registry, Alice, revoked)
        );
        // The same id under another subject is not revoked; Bob's own
        // subject end asks for a check.
        Assert.Equal(
            RegistrationOutcome.Recheck,
            Outcome(registry, Bob, revoked)
        );
        Assert.Equal(
            RegistrationOutcome.Recheck,
            Outcome(registry, Bob, Guid.NewGuid())
        );
        Assert.Equal(
            RegistrationOutcome.Admitted,
            Outcome(registry, Bob, kept)
        );
        // A raised session lives on: only its old credentials ended.
        Assert.Equal(
            RegistrationOutcome.RecheckRaised,
            Outcome(registry, Alice, raised)
        );
        Assert.Equal(
            RegistrationOutcome.Admitted,
            Outcome(registry, Alice, Guid.NewGuid())
        );
        // Registered before the check: a later end still finds it.
        Assert.Equal(6, registry.Count);
    }

    [Fact]
    public void TombstonesExpireAfterTheHandshakeTimeoutAndFifteenSeconds()
    {
        RealtimeConnectionRegistry registry = Registry(
            handshake: TimeSpan.FromSeconds(5)
        );
        var session = Guid.NewGuid();
        registry.Apply(End(Alice, session));
        registry.Apply(End(Bob, null));

        _clock.Advance(TimeSpan.FromSeconds(19));
        Assert.Equal(
            RegistrationOutcome.Revoked,
            Outcome(registry, Alice, session)
        );
        Assert.Equal(
            RegistrationOutcome.Recheck,
            Outcome(registry, Bob, Guid.NewGuid())
        );

        _clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(
            RegistrationOutcome.Admitted,
            Outcome(registry, Alice, session)
        );
        Assert.Equal(
            RegistrationOutcome.Admitted,
            Outcome(registry, Bob, Guid.NewGuid())
        );
    }

    [Fact]
    public void AFullTombstoneSetDropsTheOldestAndRechecksTheNextWindow()
    {
        RealtimeConnectionRegistry registry = Registry(capacity: 100);
        var first = Guid.NewGuid();
        registry.Apply(End(Alice, first));
        for (int index = 1; index < 100; index++)
        {
            registry.Apply(End(new("cloud", Guid.NewGuid()), Guid.NewGuid()));
        }
        Assert.Equal(
            RegistrationOutcome.Admitted,
            Outcome(registry, Bob, Guid.NewGuid())
        );

        registry.Apply(End(new("cloud", Guid.NewGuid()), Guid.NewGuid()));

        // The dropped tombstone is covered by a check of every registration.
        Assert.Equal(
            RegistrationOutcome.Recheck,
            Outcome(registry, Alice, first)
        );
        Assert.Equal(
            RegistrationOutcome.Recheck,
            Outcome(registry, Bob, Guid.NewGuid())
        );
        _clock.Advance(TimeSpan.FromSeconds(31));
        Assert.Equal(
            RegistrationOutcome.Admitted,
            Outcome(registry, Bob, Guid.NewGuid())
        );
    }

    [Fact]
    public void ARemovedConnectionIsNotAborted()
    {
        RealtimeConnectionRegistry registry = Registry();
        var session = Guid.NewGuid();
        Caller caller = Register(registry, Alice, session);
        registry.Remove(caller.ConnectionId);

        registry.Apply(End(Alice, session));

        Assert.Equal(0, caller.Aborts);
        Assert.Equal(0, registry.Count);
    }

    [Fact]
    public void ConnectionsOfAnotherSchemeAreNotRegistered()
    {
        var session = Guid.NewGuid();
        // The same claims under another scheme, and the session scheme with
        // a claim missing.
        Assert.Null(
            RealtimeConnection.From(
                new Caller("a", Principal(Alice, session, "fixture"))
            )
        );
        Assert.Null(
            RealtimeConnection.From(
                new Caller(
                    "b",
                    new ClaimsPrincipal(
                        new ClaimsIdentity(
                            [
                                new Claim(
                                    ClaimTypes.NameIdentifier,
                                    AuthenticationRules.SubjectKey(Alice)
                                ),
                            ],
                            InteractiveSessionDefaults.Scheme
                        )
                    )
                )
            )
        );
        Assert.NotNull(
            RealtimeConnection.From(new Caller("c", Principal(Alice, session)))
        );
    }

    [Fact]
    public void TheRegistryKeysMatchTheSessionHandler()
    {
        Assert.Equal(
            InteractiveSessionDefaults.Scheme,
            RealtimeConnection.SessionScheme
        );
        Assert.Equal(
            InteractiveSessionDefaults.SessionIdClaim,
            RealtimeConnection.SessionIdClaim
        );
        Assert.Equal(
            InteractiveSessionDefaults.ActorKeyClaim,
            RealtimeConnection.ActorKeyClaim
        );
        foreach (
            AuthenticationSubject subject in new[]
            {
                Alice,
                Bob,
                new("\u00fc-authority", Guid.NewGuid()),
            }
        )
        {
            Assert.Equal(
                AuthenticationRules.SubjectKey(subject),
                SessionSubjectKeys.Of(subject)
            );
        }
    }

    [Fact]
    public void ASessionAndAPersonHoldSoManyConnectionsAndGetThePlacesBack()
    {
        RealtimeConnectionRegistry registry = Registry(
            perSession: 2,
            perPerson: 3
        );
        var user = new AuthenticationSubject("tests", Guid.NewGuid());
        var other = new AuthenticationSubject("tests", Guid.NewGuid());
        var session = Guid.NewGuid();
        Caller first = Register(registry, user, session);
        Register(registry, user, session);
        Assert.Equal(
            RegistrationOutcome.LimitReached,
            Outcome(registry, user, session)
        );
        // A refused connection holds no place.
        Assert.Equal(2, registry.Count);

        Register(registry, user, Guid.NewGuid());
        Assert.Equal(
            RegistrationOutcome.LimitReached,
            Outcome(registry, user, Guid.NewGuid())
        );
        Register(registry, other, Guid.NewGuid());

        registry.Remove(first.ConnectionId);
        Register(registry, user, session);

        // An ended session still answers that it ended.
        registry.Apply(End(user, session));
        Assert.Equal(
            RegistrationOutcome.Revoked,
            Outcome(registry, user, session)
        );
    }

    [Fact]
    public void AnImpersonationCountsForTheStaffMember()
    {
        RealtimeConnectionRegistry registry = Registry(perPerson: 1);
        var user = new AuthenticationSubject("tests", Guid.NewGuid());
        var staff = new AuthenticationSubject("tests", Guid.NewGuid());
        RegistrationOutcome Impersonate() =>
            registry.Register(
                RealtimeConnection.From(
                    new Caller(
                        Guid.NewGuid().ToString("N"),
                        Principal(user, Guid.NewGuid(), actor: staff)
                    )
                )!
            );

        Assert.Equal(RegistrationOutcome.Admitted, Impersonate());
        Assert.Equal(RegistrationOutcome.LimitReached, Impersonate());
        Register(registry, user, Guid.NewGuid());
        Assert.Equal(
            RegistrationOutcome.LimitReached,
            Outcome(registry, staff, Guid.NewGuid())
        );
    }

    [Fact]
    public void InvalidOptionsAreRefused()
    {
        foreach (
            TasselliRealtimeOptions options in new TasselliRealtimeOptions[]
            {
                new()
                {
                    ReauthenticationInterval = TimeSpan.FromMilliseconds(500),
                },
                new() { ReauthenticationInterval = TimeSpan.FromHours(2) },
                new() { TombstoneCapacity = 99 },
                new() { MaximumConnectionsPerSession = 0 },
                new() { MaximumConnectionsPerPerson = 1_000_001 },
                new()
                {
                    ReauthenticationMode = (RealtimeReauthenticationMode)7,
                },
            }
        )
        {
            Assert.Throws<OptionsValidationException>(() =>
                new RealtimeConnectionRegistry(
                    Options.Create(options),
                    Options.Create(new HubOptions()),
                    _clock
                )
            );
        }
        Assert.NotNull(
            new RealtimeConnectionRegistry(
                Options.Create(
                    new TasselliRealtimeOptions
                    {
                        ReauthenticationInterval = null,
                    }
                ),
                Options.Create(new HubOptions()),
                _clock
            )
        );
    }

    internal static ClaimsPrincipal Principal(
        AuthenticationSubject subject,
        Guid session,
        string scheme = InteractiveSessionDefaults.Scheme,
        AuthenticationSubject? actor = null
    ) =>
        new(
            new ClaimsIdentity(
                [
                    new Claim(
                        ClaimTypes.NameIdentifier,
                        AuthenticationRules.SubjectKey(subject)
                    ),
                    new Claim(
                        InteractiveSessionDefaults.SessionIdClaim,
                        session.ToString("N")
                    ),
                    .. actor is null
                        ? Array.Empty<Claim>()
                        :
                        [
                            new Claim(
                                InteractiveSessionDefaults.ActorKeyClaim,
                                AuthenticationRules.SubjectKey(actor)
                            ),
                        ],
                ],
                scheme
            )
        );

    private static SessionEnd End(
        AuthenticationSubject subject,
        Guid? session,
        Guid? keep = null
    ) =>
        new(
            subject,
            session,
            keep,
            DateTimeOffset.UnixEpoch,
            SessionEndReasons.Revoked
        );

    private RealtimeConnectionRegistry Registry(
        int capacity = 10_000,
        TimeSpan? handshake = null,
        int perSession = 200,
        int perPerson = 1000
    ) =>
        new(
            Options.Create(
                new TasselliRealtimeOptions
                {
                    TombstoneCapacity = capacity,
                    MaximumConnectionsPerSession = perSession,
                    MaximumConnectionsPerPerson = perPerson,
                }
            ),
            Options.Create(new HubOptions { HandshakeTimeout = handshake }),
            _clock
        );

    private static Caller Register(
        RealtimeConnectionRegistry registry,
        AuthenticationSubject subject,
        Guid session
    )
    {
        var caller = new Caller(
            Guid.NewGuid().ToString("N"),
            Principal(subject, session)
        );
        Assert.Equal(
            RegistrationOutcome.Admitted,
            registry.Register(RealtimeConnection.From(caller)!)
        );
        return caller;
    }

    private static RegistrationOutcome Outcome(
        RealtimeConnectionRegistry registry,
        AuthenticationSubject subject,
        Guid session
    ) =>
        registry.Register(
            RealtimeConnection.From(
                new Caller(
                    Guid.NewGuid().ToString("N"),
                    Principal(subject, session)
                )
            )!
        );

    internal sealed class Caller(string connectionId, ClaimsPrincipal? user)
        : HubCallerContext
    {
        private int _aborts;

        public int Aborts => Volatile.Read(ref _aborts);

        public override string ConnectionId => connectionId;

        public override string? UserIdentifier => null;

        public override ClaimsPrincipal? User => user;

        public override IDictionary<object, object?> Items { get; } =
            new Dictionary<object, object?>();

        public override IFeatureCollection Features { get; } =
            new FeatureCollection();

        public override CancellationToken ConnectionAborted => default;

        public override void Abort() => Interlocked.Increment(ref _aborts);
    }
}
