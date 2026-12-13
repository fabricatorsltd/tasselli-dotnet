using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using static Tasselli.Integrations.Tests.StrongAuthenticationTests;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Weaker: longer step-up inside a zone, at the service: the age the
// assurance check measures, and what it never relaxes. The host decides when
// a request is inside a zone; the service applies the age it is given only to
// the authentication it names.
public sealed class ZoneStepUpServiceTests
{
    private static readonly TimeSpan Hour = TimeSpan.FromHours(1);

    [Fact]
    public async Task TheLongerAgeAcceptsTheAuthenticationItNamesAndReportsItWasNeeded()
    {
        await using AuthenticationFixture f = await StartAsync(minutes: 30);
        ZoneStepUpAge longer = Longer(f, session: true);

        bool relaxed = await Check(f, Requirement(Hour), longer);

        Assert.True(relaxed);
        // Without it the same check fails, and so does one that names another
        // instant.
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() => Check(f, Requirement(Hour), null))
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                Check(
                    f,
                    Requirement(Hour),
                    longer with
                    {
                        SessionAuthenticatedAt =
                            f.Authority.Actor.AuthenticatedAt
                            + TimeSpan.FromSeconds(1),
                    }
                )
            )
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                Check(
                    f,
                    Requirement(Hour),
                    longer with
                    {
                        SessionAuthenticatedAt = null,
                    }
                )
            )
        );
    }

    [Fact]
    public async Task ACheckTheNormalAgeAlsoPassesIsNotReportedAsRelaxed()
    {
        await using AuthenticationFixture f = await StartAsync(minutes: 2);

        Assert.False(
            await Check(f, Requirement(Hour), Longer(f, session: true))
        );
    }

    [Fact]
    public async Task TheLongerAgeStopsAtItsCeiling()
    {
        await using AuthenticationFixture f = await StartAsync(minutes: 50);
        ZoneStepUpAge longer = Longer(f, session: true) with
        {
            MaximumAge = TimeSpan.FromMinutes(45),
        };

        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() => Check(f, Requirement(Hour), longer))
        );
    }

    [Fact]
    public async Task ACeilingBelowThePolicyAgeChangesNothing()
    {
        await using AuthenticationFixture f = await StartAsync(minutes: 8);
        ZoneStepUpAge shorter = Longer(f, session: true) with
        {
            MaximumAge = TimeSpan.FromMinutes(5),
        };

        // The policy age of ten minutes stands: not lowered to five.
        Assert.False(await Check(f, Requirement(Hour), shorter));
    }

    [Fact]
    public async Task AnAgeTheRequirementDeclaresIsNeverExceeded()
    {
        await using AuthenticationFixture f = await StartAsync(minutes: 25);
        ZoneStepUpAge longer = Longer(f, session: true);

        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                Check(f, Requirement(TimeSpan.FromMinutes(20)), longer)
            )
        );
        f.Clock.Advance(TimeSpan.FromMinutes(-10));
        Assert.True(
            await Check(f, Requirement(TimeSpan.FromMinutes(20)), longer)
        );
    }

    [Fact]
    public async Task AnAgeEqualToThePolicyAgeIsNotExtended()
    {
        await using AuthenticationFixture f = await StartAsync(minutes: 15);

        // The age an action asks for may equal StepUpMaximumAge: still ten.
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                Check(
                    f,
                    Requirement(TimeSpan.FromMinutes(10)),
                    Longer(f, session: true)
                )
            )
        );
    }

    [Fact]
    public async Task AHostPolicyThatAsksForLessThanStepUpMaximumAgeKeepsItsOwnAge()
    {
        await using AuthenticationFixture f = await StartAsync(minutes: 5);
        f.Authority.Policy = f.Authority.Policy with
        {
            MaximumAuthenticationAge = TimeSpan.FromMinutes(2),
        };

        // The policy asks two minutes, below the ten of StepUpMaximumAge:
        // the zone does not lift it.
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                Check(f, Requirement(Hour), Longer(f, session: true))
            )
        );
        // At StepUpMaximumAge, or above it, the zone lifts it.
        f.Authority.Policy = f.Authority.Policy with
        {
            MaximumAuthenticationAge = TimeSpan.FromMinutes(10),
        };
        f.Clock.Advance(TimeSpan.FromMinutes(10));
        Assert.True(
            await Check(f, Requirement(Hour), Longer(f, session: true))
        );
    }

    [Fact]
    public async Task AnImpersonationIsNeverGivenTheLongerAge()
    {
        await using AuthenticationFixture f = await StartAsync(minutes: 30);
        f.Authority.Actor = f.Authority.Actor with
        {
            Impersonator = new SessionActor(
                new("cloud", TestUserIds.Of("staff")),
                Guid.NewGuid()
            ),
            ImpersonationAllowed = true,
        };

        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                Check(f, Requirement(Hour), Longer(f, session: true))
            )
        );
    }

    [Fact]
    public async Task AFloorAStepUpRuleRaisedIsNeverGivenTheLongerAge()
    {
        await using AuthenticationFixture f = await StartAsync(minutes: 30);
        var scope = new AuthenticationActorScope();
        scope.RaiseFloor(
            new AssuranceRequirement(AuthenticationAssurance.Primary, Hour)
        );
        StrongAuthenticationService service = Service(f, scope);

        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                service.RequireCurrentAssuranceAsync(
                    Requirement(Hour),
                    false,
                    Longer(f, session: true),
                    default
                )
            )
        );
    }

    [Fact]
    public async Task AnElevationWindowIsMeasuredFromItsOwnInstant()
    {
        await using AuthenticationFixture f = await StartAsync(minutes: 90);
        DateTimeOffset now = f.Clock.GetUtcNow();
        f.Authority.Actor = f.Authority.Actor with
        {
            Elevation = new SessionElevation(
                StrongAuthenticationMethods.Totp,
                AuthenticationAssurance.MultiFactor,
                now - TimeSpan.FromMinutes(12),
                now + TimeSpan.FromMinutes(3),
                0,
                0,
                0
            ),
        };
        ZoneStepUpAge window = new(
            TimeSpan.FromHours(2),
            TimeSpan.FromMinutes(10),
            null,
            f.Authority.Actor.Elevation!.AuthenticatedAt
        );

        Assert.True(await Check(f, Requirement(Hour), window, true));
        // The window of another instant, and no window instant, get the
        // normal age: the window is twelve minutes old against ten.
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                Check(
                    f,
                    Requirement(Hour),
                    window with
                    {
                        ElevationAuthenticatedAt = now,
                    },
                    true
                )
            )
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                Check(
                    f,
                    Requirement(Hour),
                    window with
                    {
                        ElevationAuthenticatedAt = null,
                    },
                    true
                )
            )
        );
        // The window ends at its own expiry, whatever the longer age.
        f.Clock.Advance(TimeSpan.FromMinutes(4));
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() => Check(f, Requirement(Hour), window, true))
        );
        f.Clock.Advance(TimeSpan.FromMinutes(-4));
        // An elevation is only consulted when the endpoint accepts it.
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() => Check(f, Requirement(Hour), window, false))
        );
    }

    [Fact]
    public async Task ThePublicChecksNeverRelaxAnything()
    {
        await using AuthenticationFixture f = await StartAsync(minutes: 30);

        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                f.Service.RequireCurrentAssuranceAsync(Requirement(Hour), false)
            )
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() => f.Service.RequireCurrentAssuranceAsync(false))
        );
    }

    // A session of the given age at MultiFactor, in a policy that asks Primary
    // and ten minutes.
    private static async Task<AuthenticationFixture> StartAsync(int minutes)
    {
        var f = new AuthenticationFixture();
        await f.InitializeAsync();
        DateTimeOffset login = f.Clock.GetUtcNow();
        f.Authority.Actor = f.Authority.Actor with
        {
            AuthenticatedAt = login,
            Assurance = AuthenticationAssurance.MultiFactor,
        };
        f.Authority.Policy = f.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Primary,
            MaximumAuthenticationAge = TimeSpan.FromMinutes(10),
        };
        f.Clock.Advance(TimeSpan.FromMinutes(minutes));
        return f;
    }

    private static AssuranceRequirement Requirement(TimeSpan age) =>
        new(AuthenticationAssurance.Primary, age);

    private static ZoneStepUpAge Longer(
        AuthenticationFixture f,
        bool session
    ) =>
        new(
            TimeSpan.FromHours(6),
            TimeSpan.FromMinutes(10),
            session ? f.Authority.Actor.AuthenticatedAt : null,
            null
        );

    private static Task<bool> Check(
        AuthenticationFixture f,
        AssuranceRequirement requirement,
        ZoneStepUpAge? longer,
        bool acceptElevation = false
    ) =>
        Service(f, null)
            .RequireCurrentAssuranceAsync(
                requirement,
                acceptElevation,
                longer,
                default
            );

    private static StrongAuthenticationService Service(
        AuthenticationFixture f,
        AuthenticationActorScope? scope
    ) =>
        scope is null
            ? f.Service
            : new StrongAuthenticationService(
                f.Store,
                f.Authority,
                Options.Create(
                    new StrongAuthenticationOptions
                    {
                        Authority = f.Subject.Authority,
                        Issuer = "Test product",
                        Methods =
                            StrongAuthenticationMethods.Totp
                            | StrongAuthenticationMethods.Recovery,
                    }
                ),
                f.Clock,
                scope
            );

    private static async Task<string> CodeAsync(Func<Task> action) =>
        (await Assert.ThrowsAsync<StrongAuthenticationException>(action)).Code;
}
