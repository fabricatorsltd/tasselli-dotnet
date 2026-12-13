using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The raise of a Primary session to MultiFactor after a factor enrollment
// proven in it, through InteractiveSessionService and the EF store.
public sealed class EnrollmentAssuranceTests
{
    private const string Raised = "Authentication.SessionAssuranceRaised";

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ARaiseKeepsTheSignInTimeAndReplacesEveryCredential(
        SessionProfile profile
    )
    {
        await using SessionFixture f = await StartAsync();
        DateTimeOffset login = f.Base.Clock.GetUtcNow();
        SessionGrant grant = await f.LoginAsync(profile);
        f.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        await f.Base.EnrollTotpAsync();
        SessionState started = await StateAsync(f, grant);

        DateTimeOffset raisedAt = f.Base.Clock.GetUtcNow();
        SessionGrant raised = (await RaiseAsync(f, grant, started))!;
        Assert.Equal(grant.Session.Id, raised.Session.Id);
        Assert.Equal(grant.Binding, raised.Binding);
        Assert.NotEqual(grant.AccessToken, raised.AccessToken);
        Assert.NotEqual(grant.RefreshToken, raised.RefreshToken);
        SessionAuthentication proof = raised.Session.Authentication;
        Assert.Equal(AuthenticationAssurance.MultiFactor, proof.Assurance);
        // The first-factor method stays, as the sign-in time does.
        Assert.Equal(grant.Session.Authentication.Method, proof.Method);
        Assert.Equal(login, proof.AuthenticatedAt);
        Assert.Equal(
            grant.Session.AbsoluteExpiresAt,
            raised.Session.AbsoluteExpiresAt
        );
        Assert.Equal(1, await AuditsAsync(f, Raised));

        // The new access token reads the raised session; the sign-in is as
        // old as before, so a recent-password check still asks for one.
        SessionState read = await StateAsync(f, raised);
        Assert.Equal(proof, read.Authentication);
        f.Base.Clock.Advance(TimeSpan.FromMinutes(9));
        Assert.Equal(
            "Authentication.StepUpRequired",
            Assert
                .Throws<StrongAuthenticationException>(() =>
                    new SessionIdentity(read, []).RequireAssurance(
                        AuthenticationAssurance.Primary,
                        TimeSpan.FromMinutes(10),
                        f.Base.Clock.GetUtcNow()
                    )
                )
                .Code
        );

        // A request or node that read its clock before the raise still
        // finds the old credentials ended.
        DateTimeOffset before = raisedAt - TimeSpan.FromSeconds(1);
        Assert.Null(
            await f.Base.Store.ReadSessionAsync(
                AuthenticationRules.Hash(grant.AccessToken),
                false,
                "test-product",
                f.Client(grant),
                before,
                default
            )
        );
        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() =>
                f.Base.Store.RefreshSessionAsync(
                    new(
                        AuthenticationRules.Hash(grant.RefreshToken),
                        AuthenticationRules.Hash(
                            InteractiveSessionService.NewRequestId()
                        ),
                        "test-product",
                        f.Client(grant),
                        new(
                            AuthenticationRules.Token(),
                            AuthenticationRules.Token(),
                            grant.Binding
                        ),
                        f.Principals.Policy,
                        before,
                        TimeSpan.FromMinutes(5),
                        TimeSpan.FromDays(14),
                        TimeSpan.FromSeconds(30)
                    ),
                    default
                )
            )
        );

        // Every credential issued before the raise is refused, without the
        // replay revoke that would end the raised session.
        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() =>
                f.Sessions.AuthenticateAsync(grant.AccessToken, f.Client(grant))
            )
        );
        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() =>
                f.Sessions.RefreshAsync(
                    grant.RefreshToken,
                    InteractiveSessionService.NewRequestId(),
                    f.Client(grant)
                )
            )
        );
        SessionGrant refreshed = await f.Sessions.RefreshAsync(
            raised.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(raised)
        );
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            (await StateAsync(f, refreshed)).Authentication.Assurance
        );
        Assert.Equal(
            0,
            await AuditsAsync(f, "Authentication.SessionReplayRevoked")
        );
    }

    [Fact]
    public async Task ARetriedLoginCannotReplayTheCredentialsBeforeTheRaise()
    {
        await using SessionFixture f = await StartAsync();
        SessionClient client = f.NewClient();
        AuthenticationTicket ticket = await f.ProofAsync(client);
        string requestId = InteractiveSessionService.NewRequestId();
        SessionGrant grant = await f.Sessions.LoginAsync(
            f.Base.Subject,
            ticket.Token,
            requestId,
            client
        );
        await f.Base.EnrollTotpAsync();
        Assert.NotNull(await RaiseAsync(f, grant, await StateAsync(f, grant)));
        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() =>
                f.Sessions.LoginAsync(
                    f.Base.Subject,
                    ticket.Token,
                    requestId,
                    client
                )
            )
        );
    }

    [Fact]
    public async Task ARaiseFromAnotherStateWritesNothing()
    {
        await using SessionFixture f = await StartAsync();
        SessionGrant grant = await f.LoginAsync();
        SessionState started = await StateAsync(f, grant);

        // No factor of that method on the account.
        Assert.Null(await RaiseAsync(f, grant, started));
        await f.Base.EnrollTotpAsync();
        Assert.Null(
            await RaiseAsync(
                f,
                grant,
                started,
                StrongAuthenticationMethods.Passkey
            )
        );
        // The session the request started with is not the one stored.
        Assert.Null(
            await RaiseAsync(
                f,
                grant,
                started with
                {
                    Authentication = started.Authentication with
                    {
                        AuthenticatedAt =
                            started.Authentication.AuthenticatedAt.AddSeconds(
                                -1
                            ),
                    },
                }
            )
        );
        Assert.Null(
            await RaiseAsync(
                f,
                grant,
                started with
                {
                    Authentication = started.Authentication with
                    {
                        SessionVersion =
                            started.Authentication.SessionVersion + 1,
                    },
                }
            )
        );
        // An impersonation session never gains the factor of its target.
        Assert.Null(
            await RaiseAsync(
                f,
                grant,
                started with
                {
                    Actor = new(
                        new("cloud", TestUserIds.Of("staff")),
                        Guid.NewGuid()
                    ),
                }
            )
        );
        // The store itself refuses a request it did not read: an unknown
        // access token or an authentication it does not hold.
        SessionAssuranceRaise request = new(
            started,
            f.Client(grant),
            AuthenticationRules.Hash(AuthenticationRules.Token()),
            StrongAuthenticationMethods.Totp,
            new(
                AuthenticationRules.Token(),
                AuthenticationRules.Token(),
                grant.Binding
            ),
            f.Principals.Policy,
            f.Base.Clock.GetUtcNow(),
            TimeSpan.FromMinutes(5)
        );
        Assert.Null(
            await f.Base.Store.RaiseSessionAssuranceAsync(request, default)
        );
        Assert.Null(
            await f.Base.Store.RaiseSessionAssuranceAsync(
                request with
                {
                    AccessTokenHash = AuthenticationRules.Hash(
                        grant.AccessToken
                    ),
                    Session = started with
                    {
                        Authentication = started.Authentication with
                        {
                            Assurance = AuthenticationAssurance.MultiFactor,
                        },
                    },
                },
                default
            )
        );
        // A policy the raised session would not meet.
        Assert.Null(
            await f.Base.Store.RaiseSessionAssuranceAsync(
                request with
                {
                    AccessTokenHash = AuthenticationRules.Hash(
                        grant.AccessToken
                    ),
                    Policy = f.Principals.Policy with
                    {
                        RequiredAssurance =
                            AuthenticationAssurance.PhishingResistant,
                    },
                },
                default
            )
        );

        Assert.Equal(0, await AuditsAsync(f, Raised));
        Assert.Equal(
            AuthenticationAssurance.Primary,
            (await StateAsync(f, grant)).Authentication.Assurance
        );
        await f.Sessions.RefreshAsync(
            grant.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(grant)
        );
    }

    [Fact]
    public async Task ARestrictedOrEndedSessionIsNotRaised()
    {
        await using SessionFixture f = await StartAsync();
        f.Principals.Restriction = new(
            SessionRestrictionKind.EnrollmentOnly,
            TimeSpan.FromHours(1)
        );
        SessionGrant restricted = await f.LoginAsync();
        await f.Base.EnrollTotpAsync();
        Assert.Null(
            await RaiseAsync(f, restricted, await StateAsync(f, restricted))
        );

        // A product restriction added after the login refuses as well.
        f.Principals.Restriction = null;
        SessionGrant grant = await f.LoginAsync();
        SessionState started = await StateAsync(f, grant);
        f.Principals.Restriction = new(
            SessionRestrictionKind.EnrollmentOnly,
            TimeSpan.FromHours(1)
        );
        Assert.Null(await RaiseAsync(f, grant, started));
        f.Principals.Restriction = null;

        // A security version moved since the request read the session.
        await f.Sessions.InvalidateSubjectAsync(f.Base.Subject, Guid.NewGuid());
        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() => RaiseAsync(f, grant, started))
        );
        Assert.Equal(0, await AuditsAsync(f, Raised));
    }

    // A primary step-up proof names the session it was minted for, through
    // the redemption and onto an enrollment challenge begun under it, so a
    // raise can tell it from a proof of another session.
    [Fact]
    public async Task APrimaryProofCarriesItsSessionAndMethod()
    {
        await using SessionFixture f = await StartAsync();
        SessionGrant grant = await f.LoginAsync();
        AuthenticationAccount account = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            SessionBinding = grant.Binding,
            AuthenticatedAt = f.Base.Clock.GetUtcNow(),
            Assurance = AuthenticationAssurance.Primary,
            SecurityVersion = account.SecurityVersion,
            SessionId = grant.Session.Id,
        };
        string token = (
            await f.Primary.CompletePrimaryStepUpAsync(
                account.CredentialVersion,
                account.SessionVersion
            )
        ).Token;
        VerifiedAuthentication verified = (
            await f.Primary.RedeemStepUpAsync(
                token,
                f.Base.Subject,
                null,
                AuthenticationAssurance.Primary,
                default
            )
        )!;
        Assert.Equal(StrongAuthenticationMethods.Primary, verified.Method);
        Assert.Equal(grant.Session.Id, verified.SessionId);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresConcurrentRaisesOfOneSessionIssueOneGrant()
    {
        await using SessionFixture f = await StartAsync(postgres: true);
        SessionGrant grant = await f.LoginAsync();
        await f.Base.EnrollTotpAsync();
        SessionState started = await StateAsync(f, grant);
        SessionGrant?[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 4)
                .Select(_ =>
                    Task.Run(async () =>
                    {
                        try
                        {
                            return await RaiseAsync(f, grant, started);
                        }
                        catch (StrongAuthenticationException)
                        {
                            return null;
                        }
                    })
                )
        );
        SessionGrant winner = Assert.Single(results.OfType<SessionGrant>());
        Assert.Equal(1, await AuditsAsync(f, Raised));
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            (await StateAsync(f, winner)).Authentication.Assurance
        );
    }

    // The raise ends the earlier tokens and the stored login response with
    // bulk updates, which this runs on the provider.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresARaiseRefusesEveryCredentialIssuedBeforeIt()
    {
        await using SessionFixture f = await StartAsync(postgres: true);
        SessionClient client = f.NewClient();
        AuthenticationTicket ticket = await f.ProofAsync(client);
        string requestId = InteractiveSessionService.NewRequestId();
        SessionGrant grant = await f.Sessions.LoginAsync(
            f.Base.Subject,
            ticket.Token,
            requestId,
            client
        );
        await f.Base.EnrollTotpAsync();
        SessionGrant raised = (
            await RaiseAsync(f, grant, await StateAsync(f, grant))
        )!;

        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() =>
                f.Sessions.AuthenticateAsync(grant.AccessToken, f.Client(grant))
            )
        );
        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() =>
                f.Sessions.RefreshAsync(
                    grant.RefreshToken,
                    InteractiveSessionService.NewRequestId(),
                    f.Client(grant)
                )
            )
        );
        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() =>
                f.Sessions.LoginAsync(
                    f.Base.Subject,
                    ticket.Token,
                    requestId,
                    client
                )
            )
        );
        SessionGrant refreshed = await f.Sessions.RefreshAsync(
            raised.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(raised)
        );
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            (await StateAsync(f, refreshed)).Authentication.Assurance
        );
        Assert.Equal(
            0,
            await AuditsAsync(f, "Authentication.SessionReplayRevoked")
        );
    }

    private static async Task<SessionFixture> StartAsync(bool postgres = false)
    {
        var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        return f;
    }

    private static async Task<SessionState> StateAsync(
        SessionFixture f,
        SessionGrant grant
    ) =>
        (
            await f.Sessions.AuthenticateAsync(
                grant.AccessToken,
                f.Client(grant)
            )
        ).Session;

    private static Task<SessionGrant?> RaiseAsync(
        SessionFixture f,
        SessionGrant grant,
        SessionState started,
        StrongAuthenticationMethods method = StrongAuthenticationMethods.Totp
    ) =>
        f.Sessions.RaiseAfterEnrollmentAsync(
            grant.AccessToken,
            f.Client(grant),
            started,
            method,
            default
        );

    private static async Task<int> AuditsAsync(SessionFixture f, string code)
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(value => value.EventCode == code);
    }

    private static async Task<string> CodeAsync(Func<Task> action) =>
        (await Assert.ThrowsAsync<StrongAuthenticationException>(action)).Code;
}
