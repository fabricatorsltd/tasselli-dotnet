using System.Text.Json;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

public sealed class SessionElevationTests
{
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(5);

    [Fact]
    public async Task AnElevationInsideTheOperationAgePassesAfterTheLoginIsStale()
    {
        await using SessionFixture f = await StartAsync();
        DateTimeOffset login = f.Base.Clock.GetUtcNow();
        TotpEnrollment totp = await f.Base.EnrollTotpAsync();
        SessionGrant grant = await f.LoginAsync();
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.MultiFactor,
            MaximumAuthenticationAge = TimeSpan.FromMinutes(10),
            AllowStepUpFromExistingSession = true,
        };
        f.Base.Clock.Advance(TimeSpan.FromSeconds(450));
        grant = await RefreshAsync(f, grant);
        await ActAsync(f, grant);
        string proof = await TotpProofAsync(f, grant, totp.SharedSecret);
        DateTimeOffset stepUp = f.Base.Clock.GetUtcNow();
        Assert.Equal(login + TimeSpan.FromMinutes(8), stepUp);

        SessionElevation elevation = (
            await ElevateAsync(f, grant, proof)
        ).Elevation!;
        Assert.Equal(StrongAuthenticationMethods.Totp, elevation.Method);
        Assert.Equal(AuthenticationAssurance.MultiFactor, elevation.Assurance);
        Assert.Equal(stepUp, elevation.AuthenticatedAt);
        Assert.Equal(stepUp + Window, elevation.ExpiresAt);

        f.Base.Clock.Advance(TimeSpan.FromMinutes(3));
        SessionState session = await ActAsync(f, grant);
        Assert.Equal(login, session.Authentication.AuthenticatedAt);
        Assert.Equal(
            AuthenticationAssurance.Primary,
            session.Authentication.Assurance
        );
        await f.Base.Service.RequireCurrentAssuranceAsync();
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                f.Base.Service.RequireCurrentAssuranceAsync(false)
            )
        );
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            Elevation = null,
        };
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() => f.Base.Service.RequireCurrentAssuranceAsync())
        );

        f.Principals.Policy = f.Principals.Policy with
        {
            Methods = StrongAuthenticationMethods.Primary,
        };
        Assert.Null((await ActAsync(f, grant)).Elevation);
    }

    [Fact]
    public async Task AnElevationThatFailsThePolicyReturnsTheSessionError()
    {
        await using SessionFixture f = await StartAsync();
        TotpEnrollment totp = await f.Base.EnrollTotpAsync();
        SessionGrant grant = await f.LoginAsync();
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.MultiFactor,
            AllowStepUpFromExistingSession = true,
        };
        f.Base.Clock.Advance(TimeSpan.FromSeconds(450));
        grant = await RefreshAsync(f, grant);
        await ActAsync(f, grant);
        await ElevateAsync(
            f,
            grant,
            await TotpProofAsync(f, grant, totp.SharedSecret)
        );
        f.Base.Clock.Advance(TimeSpan.FromMinutes(3));
        await ActAsync(f, grant);
        await f.Base.Service.RequireCurrentAssuranceAsync();

        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            MaximumAuthenticationAge = TimeSpan.FromMinutes(2),
        };
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() => f.Base.Service.RequireCurrentAssuranceAsync())
        );

        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            MaximumAuthenticationAge = TimeSpan.FromMinutes(10),
            RequiredAssurance = AuthenticationAssurance.PhishingResistant,
        };
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            AuthenticatedAt = f.Base.Clock.GetUtcNow(),
        };
        Assert.Equal(
            "Authentication.StepUpRequired",
            await CodeAsync(() => f.Base.Service.RequireCurrentAssuranceAsync())
        );
    }

    [Fact]
    public async Task PrimaryStepUpElevatesFromItsProviderTimeAndRecoveryNever()
    {
        await using SessionFixture f = await StartAsync();
        TotpEnrollment totp = await f.Base.EnrollTotpAsync();
        await f.Base.ElevateAsync(totp.SharedSecret);
        string[] codes =
        [
            .. await f.Base.Service.RegenerateRecoveryCodesAsync(),
        ];
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.Primary,
        };
        SessionGrant grant = await f.LoginAsync();
        DateTimeOffset now = f.Base.Clock.GetUtcNow();

        string stale = await PrimaryProofAsync(f, grant, Window);
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() => ElevateAsync(f, grant, stale))
        );

        SessionElevation elevation = (
            await ElevateAsync(
                f,
                grant,
                await PrimaryProofAsync(f, grant, TimeSpan.FromMinutes(1))
            )
        ).Elevation!;
        Assert.Equal(StrongAuthenticationMethods.Primary, elevation.Method);
        Assert.Equal(AuthenticationAssurance.Primary, elevation.Assurance);
        Assert.Equal(now - TimeSpan.FromMinutes(1), elevation.AuthenticatedAt);
        Assert.Equal(now + TimeSpan.FromMinutes(4), elevation.ExpiresAt);

        f.Principals.Policy = f.Principals.Policy with
        {
            Methods =
                f.Principals.Policy.Methods
                | StrongAuthenticationMethods.Recovery,
        };
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
        };
        AuthenticationOptions challenge =
            await f.Base.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Recovery
            );
        AuthenticationTicket recovery =
            await f.Base.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                codes[0]
            );
        Assert.Equal(AuthenticationAssurance.Recovery, recovery.Assurance);
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() => ElevateAsync(f, grant, recovery.Token))
        );
        SessionElevation open = (await ActAsync(f, grant)).Elevation!;
        Assert.Equal(AuthenticationAssurance.Primary, open.Assurance);

        f.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        foreach (
            SessionElevation forged in new[]
            {
                open with
                {
                    Method = StrongAuthenticationMethods.Recovery,
                    Assurance = AuthenticationAssurance.Recovery,
                },
                open with
                {
                    Assurance = AuthenticationAssurance.Recovery,
                },
            }
        )
        {
            f.Base.Authority.Actor = f.Base.Authority.Actor with
            {
                AuthenticatedAt = now,
                Elevation = forged with
                {
                    AuthenticatedAt = f.Base.Clock.GetUtcNow(),
                    ExpiresAt = f.Base.Clock.GetUtcNow() + Window,
                },
            };
            Assert.Equal(
                "Authentication.ReauthenticationRequired",
                await CodeAsync(() =>
                    f.Base.Service.RequireCurrentAssuranceAsync()
                )
            );
        }
    }

    [Fact]
    public async Task UserVerifiedPasskeyElevatesAsPhishingResistant()
    {
        await using SessionFixture f = await StartAsync();
        using ServiceProvider services = new ServiceCollection()
            .AddDataProtection()
            .Services.BuildServiceProvider();
        StrongAuthenticationService passkeys = f.Base.CreateService(
            StrongAuthenticationMethods.Passkey,
            PasskeyTests.Verifier(f.Base, services)
        );
        using var device = new PasskeyTests.SoftwareAuthenticator();
        AuthenticationOptions registration =
            await passkeys.BeginPasskeyEnrollmentAsync();
        await passkeys.CompletePasskeyEnrollmentAsync(
            registration.ChallengeId,
            device.Register(registration.PublicKeyJson),
            "Device passkey"
        );
        SessionGrant grant = await f.LoginAsync();
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            SessionBinding = grant.Binding,
        };
        AuthenticationOptions stepUp = await passkeys.BeginVerificationAsync(
            StrongAuthenticationMethods.Passkey
        );
        AuthenticationTicket ticket = await passkeys.CompletePasskeyStepUpAsync(
            stepUp.ChallengeId,
            device.Assert(stepUp.PublicKeyJson)
        );

        SessionElevation elevation = (
            await ElevateAsync(f, grant, ticket.Token)
        ).Elevation!;
        Assert.Equal(StrongAuthenticationMethods.Passkey, elevation.Method);
        Assert.Equal(
            AuthenticationAssurance.PhishingResistant,
            elevation.Assurance
        );
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.PhishingResistant,
        };
        await ActAsync(f, grant);
        await passkeys.RequireCurrentAssuranceAsync();
        Assert.Equal(
            "Authentication.StepUpRequired",
            await CodeAsync(() => passkeys.RequireCurrentAssuranceAsync(false))
        );
    }

    [Fact]
    public async Task ElevationNeverOutlivesThePolicyOrTheSession()
    {
        await using SessionFixture f = await StartAsync();
        SessionGrant grant = await f.LoginAsync();
        DateTimeOffset start = f.Base.Clock.GetUtcNow();
        await ElevateAsync(f, grant, await PrimaryProofAsync(f, grant));

        f.Principals.Policy = f.Principals.Policy with
        {
            ElevationLifetime = TimeSpan.FromMinutes(2),
        };
        Assert.Equal(
            start + TimeSpan.FromMinutes(2),
            (await ActAsync(f, grant)).Elevation!.ExpiresAt
        );
        f.Principals.Policy = f.Principals.Policy with
        {
            ElevationLifetime = null,
        };
        Assert.Null((await ActAsync(f, grant)).Elevation);
        f.Principals.Policy = f.Principals.Policy with
        {
            ElevationLifetime = Window,
        };
        Assert.Equal(
            start + Window,
            (await ActAsync(f, grant)).Elevation!.ExpiresAt
        );
        f.Base.Clock.Advance(Window);
        Assert.Null((await RefreshAsync(f, grant)).Session.Elevation);

        var shortLived = new InteractiveSessionService(
            f.Base.Store,
            f.Principals,
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                    AccessLifetime = TimeSpan.FromMinutes(1),
                    RefreshLifetime = TimeSpan.FromMinutes(3),
                    AbsoluteLifetime = TimeSpan.FromMinutes(3),
                }
            ),
            f.Base.Clock
        );
        SessionClient client = f.NewClient();
        SessionGrant capped = await shortLived.LoginAsync(
            f.Base.Subject,
            (await f.ProofAsync(client)).Token,
            InteractiveSessionService.NewRequestId(),
            client
        );
        SessionState elevated = await shortLived.ElevateAsync(
            capped.AccessToken,
            f.Client(capped),
            await PrimaryProofAsync(f, capped)
        );
        Assert.Equal(
            capped.Session.AbsoluteExpiresAt,
            elevated.Elevation!.ExpiresAt
        );
    }

    [Theory]
    [InlineData("logout")]
    [InlineData("revoke")]
    [InlineData("revoke-all")]
    [InlineData("invalidate")]
    [InlineData("factor-reset")]
    [InlineData("factor-change-revoking-all")]
    public async Task EndingTheSessionEndsTheElevation(string action)
    {
        await using SessionFixture f = await StartAsync();
        SessionGrant grant = await f.LoginAsync();
        await ElevateAsync(f, grant, await PrimaryProofAsync(f, grant));
        SessionClient client = f.Client(grant);
        switch (action)
        {
            case "logout":
                await f.Sessions.LogoutAsync(grant.RefreshToken, client);
                break;
            case "revoke":
                await f.Sessions.RevokeAsync(grant.AccessToken, client);
                break;
            case "revoke-all":
                await f.Sessions.RevokeAsync(
                    grant.AccessToken,
                    client,
                    all: true
                );
                break;
            case "invalidate":
                await f.Base.Store.InvalidateSubjectAsync(
                    f.Base.Subject,
                    Guid.NewGuid(),
                    f.Base.Clock.GetUtcNow(),
                    default
                );
                break;
            case "factor-reset":
                await f.Base.EnrollTotpAsync();
                Assert.True(
                    await f.Base.Service.ResetFactorsAsync(
                        f.Base.Subject,
                        Guid.NewGuid(),
                        FactorResetScope.All,
                        "operator:1"
                    )
                );
                break;
            default:
                f.Base.Authority.Policy = f.Base.Authority.Policy with
                {
                    SessionEffect = FactorChangeSessionEffect.RevokeAll,
                };
                await f.Base.EnrollTotpAsync();
                break;
        }
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(grant.AccessToken, client)
        );
    }

    [Fact]
    public async Task AFactorChangeOrRestrictionDropsTheElevationButKeepsTheSession()
    {
        await using SessionFixture f = await StartAsync();
        SessionGrant grant = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync(SessionProfile.Native);
        await ElevateAsync(f, grant, await PrimaryProofAsync(f, grant));

        await f.Sessions.RevokeOtherSessionsAsync(
            grant.AccessToken,
            f.Client(grant)
        );
        Assert.NotNull((await ActAsync(f, grant)).Elevation);
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other))
        );

        f.Principals.Restriction = new(
            SessionRestrictionKind.EnrollmentOnly,
            TimeSpan.FromMinutes(10)
        );
        SessionState restricted = (
            await f.Sessions.AuthenticateAsync(
                grant.AccessToken,
                f.Client(grant)
            )
        ).Session;
        Assert.NotNull(restricted.Restriction);
        Assert.Null(restricted.Elevation);
        Assert.Equal(
            "Authentication.SessionRestricted",
            await CodeAsync(async () =>
                await ElevateAsync(f, grant, await PrimaryProofAsync(f, grant))
            )
        );
        f.Principals.Restriction = null;

        await f.Base.EnrollTotpAsync();
        Assert.Null((await ActAsync(f, grant)).Elevation);
        Assert.Null((await RefreshAsync(f, grant)).Session.Elevation);
    }

    [Fact]
    public async Task APersistedRestrictionCannotBeElevated()
    {
        await using SessionFixture f = await StartAsync();
        f.Principals.Restriction = new(
            SessionRestrictionKind.SetupRequired,
            TimeSpan.FromMinutes(10)
        );
        SessionGrant grant = await f.LoginAsync();
        f.Principals.Restriction = null;
        Assert.Equal(
            "Authentication.SessionRestricted",
            await CodeAsync(async () =>
                await ElevateAsync(f, grant, await PrimaryProofAsync(f, grant))
            )
        );
    }

    [Fact]
    public async Task ARestrictionAddedDuringTheRequestKeepsTheProof()
    {
        await using SessionFixture f = await StartAsync();
        var principals = new RestrictingOnSecondRead(f.Principals);
        var sessions = new InteractiveSessionService(
            f.Base.Store,
            principals,
            Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            f.Base.Clock
        );
        SessionGrant grant = await f.LoginAsync();
        string proof = await PrimaryProofAsync(f, grant);
        Assert.Equal(
            "Authentication.SessionRestricted",
            await CodeAsync(() =>
                sessions.ElevateAsync(grant.AccessToken, f.Client(grant), proof)
            )
        );
        Assert.Equal(2, principals.Reads);
        Assert.Equal(0, await AuditsAsync(f, "Authentication.SessionElevated"));
        await f.Primary.RedeemAsync(
            proof,
            f.Base.Subject,
            AuthenticationPurpose.StepUp
        );
    }

    [Fact]
    public async Task AProofElevatesOnceAndARetryReturnsTheSameWindow()
    {
        await using SessionFixture f = await StartAsync();
        SessionGrant grant = await f.LoginAsync();
        string proof = await PrimaryProofAsync(f, grant);
        SessionState first = await ElevateAsync(f, grant, proof);
        f.Base.Clock.Advance();
        SessionState retry = await ElevateAsync(f, grant, proof);
        Assert.Equal(first.Elevation, retry.Elevation);
        Assert.Equal(1, await AuditsAsync(f, "Authentication.SessionElevated"));
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() =>
                f.Primary.RedeemAsync(
                    proof,
                    f.Base.Subject,
                    AuthenticationPurpose.StepUp
                )
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() =>
                ElevateAsync(f, grant, AuthenticationRules.Token())
            )
        );

        SessionGrant other = await f.LoginAsync();
        string foreign = await PrimaryProofAsync(f, other);
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() => ElevateAsync(f, grant, foreign))
        );
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            SessionBinding = grant.Binding,
        };
        AuthenticationTicket login =
            await f.Primary.CompletePrimaryLoginAsync();
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() => ElevateAsync(f, grant, login.Token))
        );
    }

    [Fact]
    public async Task AWeakerProofNeitherReplacesTheWindowNorIsConsumed()
    {
        await using SessionFixture f = await StartAsync();
        TotpEnrollment totp = await f.Base.EnrollTotpAsync();
        SessionGrant grant = await f.LoginAsync();
        await ActAsync(f, grant);
        SessionElevation strong = (
            await ElevateAsync(
                f,
                grant,
                await TotpProofAsync(f, grant, totp.SharedSecret)
            )
        ).Elevation!;
        f.Base.Clock.Advance();
        string weaker = await PrimaryProofAsync(f, grant);
        Assert.Equal(strong, (await ElevateAsync(f, grant, weaker)).Elevation);
        await f.Primary.RedeemAsync(
            weaker,
            f.Base.Subject,
            AuthenticationPurpose.StepUp
        );

        f.Base.Clock.Advance();
        SessionElevation renewed = (
            await ElevateAsync(
                f,
                grant,
                await TotpProofAsync(f, grant, totp.SharedSecret)
            )
        ).Elevation!;
        Assert.True(renewed.ExpiresAt > strong.ExpiresAt);
        Assert.Equal(2, await AuditsAsync(f, "Authentication.SessionElevated"));
    }

    [Fact]
    public async Task AWindowThePolicyNoLongerAllowsDoesNotBlockANewProof()
    {
        await using SessionFixture f = await StartAsync();
        TotpEnrollment totp = await f.Base.EnrollTotpAsync();
        SessionGrant grant = await f.LoginAsync();
        await ActAsync(f, grant);
        await ElevateAsync(
            f,
            grant,
            await TotpProofAsync(f, grant, totp.SharedSecret)
        );
        f.Principals.Policy = f.Principals.Policy with
        {
            Methods =
                StrongAuthenticationMethods.Primary
                | StrongAuthenticationMethods.Passkey,
        };
        SessionElevation replaced = (
            await ElevateAsync(f, grant, await PrimaryProofAsync(f, grant))
        ).Elevation!;
        Assert.Equal(StrongAuthenticationMethods.Primary, replaced.Method);
        Assert.Equal(2, await AuditsAsync(f, "Authentication.SessionElevated"));
    }

    [Fact]
    public async Task ManagementLoginRevocationAndOptOutIgnoreTheElevation()
    {
        await using SessionFixture f = await StartAsync();
        TotpEnrollment totp = await f.Base.EnrollTotpAsync();
        SessionGrant grant = await f.LoginAsync();
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            AllowStepUpFromExistingSession = true,
        };
        f.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        grant = await RefreshAsync(f, grant);
        await ActAsync(f, grant);
        await ElevateAsync(
            f,
            grant,
            await TotpProofAsync(f, grant, totp.SharedSecret)
        );
        await ActAsync(f, grant);
        await f.Base.Service.RequireCurrentAssuranceAsync();
        string factor = (await f.Base.Service.ListFactorsAsync()).Single().Id;

        foreach (
            (string expected, Func<Task> action) in new (string, Func<Task>)[]
            {
                ("Authentication.ReauthenticationRequired", () =>
                    f.Base.Service.RequireCurrentAssuranceAsync(false)
                ),
                ("Authentication.ReauthenticationRequired", () =>
                    f.Base.Service.RemoveFactorAsync(factor)
                ),
                ("Authentication.ReauthenticationRequired", () =>
                    f.Base.Service.RegenerateRecoveryCodesAsync()
                ),
                ("Authentication.ReauthenticationRequired", () =>
                    f.Primary.CompletePrimaryLoginAsync()
                ),
                ("Authentication.StepUpRequired", () =>
                    f.Sessions.RevokeOtherSessionsAsync(
                        grant.AccessToken,
                        f.Client(grant)
                    )
                ),
                ("Authentication.InvalidProof", () =>
                    f.Base.Service.RedeemAsync(
                        AuthenticationRules.Token(),
                        f.Base.Subject,
                        AuthenticationPurpose.StepUp
                    )
                ),
            }
        )
        {
            Assert.Equal(expected, await CodeAsync(action));
        }
    }

    [Fact]
    public async Task RedeemingAProofStillSetsTheActorWhileElevated()
    {
        await using SessionFixture f = await StartAsync();
        TotpEnrollment totp = await f.Base.EnrollTotpAsync();
        SessionGrant grant = await f.LoginAsync();
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.MultiFactor,
            AllowStepUpFromExistingSession = true,
        };
        f.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        grant = await RefreshAsync(f, grant);
        await ActAsync(f, grant);
        string elevating = await TotpProofAsync(f, grant, totp.SharedSecret);
        string header = await TotpProofAsync(f, grant, totp.SharedSecret);
        await ElevateAsync(f, grant, elevating);

        await ActAsync(f, grant);
        VerifiedAuthentication proof = await f.Base.Service.RedeemAsync(
            header,
            f.Base.Subject,
            AuthenticationPurpose.StepUp
        );
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            AuthenticatedAt = proof.AuthenticatedAt,
            Assurance = proof.Assurance,
            SecurityVersion = proof.SecurityVersion,
        };
        await f.Base.Service.RequireCurrentAssuranceAsync();
        await f.Base.Service.RequireCurrentAssuranceAsync(false);
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            Elevation = null,
        };
        await f.Base.Service.RequireCurrentAssuranceAsync();
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() =>
                f.Base.Service.RedeemAsync(
                    header,
                    f.Base.Subject,
                    AuthenticationPurpose.StepUp
                )
            )
        );
    }

    [Fact]
    public async Task WithoutElevationTheBehaviorAndErrorsAreUnchanged()
    {
        await using SessionFixture f = await StartAsync();
        f.Principals.Policy = f.Principals.Policy with
        {
            ElevationLifetime = null,
        };
        SessionGrant grant = await f.LoginAsync();
        string proof = await PrimaryProofAsync(f, grant);
        Assert.Equal(
            "Authentication.ElevationUnavailable",
            await CodeAsync(() => ElevateAsync(f, grant, proof))
        );
        await f.Primary.RedeemAsync(
            proof,
            f.Base.Subject,
            AuthenticationPurpose.StepUp
        );
        Assert.Null((await ActAsync(f, grant)).Elevation);
        await f.Primary.RequireCurrentAssuranceAsync();
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.MultiFactor,
        };
        Assert.Equal(
            "Authentication.StepUpRequired",
            await CodeAsync(() => f.Primary.RequireCurrentAssuranceAsync())
        );
        f.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() => f.Primary.RequireCurrentAssuranceAsync())
        );

        foreach (
            TimeSpan invalid in new[]
            {
                TimeSpan.FromSeconds(30),
                TimeSpan.FromMinutes(16),
            }
        )
        {
            f.Principals.Policy = f.Principals.Policy with
            {
                ElevationLifetime = invalid,
            };
            Assert.Equal(
                "Authentication.InvalidPolicy",
                await CodeAsync(() => RefreshAsync(f, grant))
            );
        }
    }

    [Fact]
    public async Task ElevationSurvivesRefreshAndOldPayloadsReadWithout()
    {
        await using SessionFixture f = await StartAsync();
        SessionGrant grant = await f.LoginAsync();
        SessionElevation elevation = (
            await ElevateAsync(f, grant, await PrimaryProofAsync(f, grant))
        ).Elevation!;
        f.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        grant = await RefreshAsync(f, grant);
        Assert.Equal(elevation, grant.Session.Elevation);
        Assert.Equal(elevation, (await ActAsync(f, grant)).Elevation);

        string purpose = "session:" + grant.Session.Id.ToString("N");
        await using (
            StrongAuthenticationTests.AuthenticationContext context =
                f.Base.Factory.CreateDbContext()
        )
        {
            InteractiveSessionRecord row = await context
                .Set<InteractiveSessionRecord>()
                .SingleAsync(value => value.Id == grant.Session.Id);
            string json = f.Base.StateProtector.Unprotect(
                purpose,
                row.ProtectedAuthentication
            );
            Assert.Contains("\"Elevation\"", json, StringComparison.Ordinal);
            Version023Authentication legacy =
                JsonSerializer.Deserialize<Version023Authentication>(json)!;
            Assert.Equal(
                grant.Session.Authentication.AuthenticatedAt,
                legacy.AuthenticatedAt
            );
            row.ProtectedAuthentication = f.Base.StateProtector.Protect(
                purpose,
                JsonSerializer.Serialize(legacy)
            );
            await context.SaveChangesAsync();
        }
        Assert.Null((await ActAsync(f, grant)).Elevation);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresConcurrentRetriesOfOneProofWriteOnce()
    {
        await using SessionFixture f = await StartAsync(postgres: true);
        SessionGrant grant = await f.LoginAsync();
        string proof = await PrimaryProofAsync(f, grant);
        SessionState[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 4)
                .Select(_ => Task.Run(() => ElevateAsync(f, grant, proof)))
        );
        Assert.Single(results.Select(value => value.Elevation).Distinct());
        Assert.Equal(1, await AuditsAsync(f, "Authentication.SessionElevated"));
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresElevationRacingRevocationLeavesNoWindow()
    {
        await using SessionFixture f = await StartAsync(postgres: true);
        SessionGrant caller = await f.LoginAsync();
        SessionGrant other = await f.LoginAsync(SessionProfile.Native);
        string own = await PrimaryProofAsync(f, caller);
        string others = await PrimaryProofAsync(f, other);
        await Task.WhenAll(
            Attempt(() => ElevateAsync(f, caller, own)),
            Attempt(() => ElevateAsync(f, other, others)),
            f.Sessions.LogoutAsync(caller.RefreshToken, f.Client(caller))
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(caller.AccessToken, f.Client(caller))
        );

        SessionGrant survivor = await f.LoginAsync();
        string again = await PrimaryProofAsync(f, other);
        await Task.WhenAll(
            Attempt(() => ElevateAsync(f, other, again)),
            f.Sessions.RevokeOtherSessionsAsync(
                survivor.AccessToken,
                f.Client(survivor)
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Sessions.AuthenticateAsync(other.AccessToken, f.Client(other))
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresElevationRacingAFactorChangeNeverOutlivesIt()
    {
        await using SessionFixture f = await StartAsync(postgres: true);
        SessionGrant grant = await f.LoginAsync();
        string proof = await PrimaryProofAsync(f, grant);
        TotpEnrollment enrollment =
            await f.Base.Service.BeginTotpEnrollmentAsync("Authenticator");
        Task<bool> enrolled = Attempt(() =>
            f.Base.Service.CompleteTotpEnrollmentAsync(
                enrollment.ChallengeId,
                f.Base.Code(enrollment.SharedSecret)
            )
        );
        await Task.WhenAll(
            enrolled,
            Attempt(() => ElevateAsync(f, grant, proof))
        );
        SessionElevation? elevation = (await ActAsync(f, grant)).Elevation;
        Assert.True(await enrolled ? elevation is null : elevation is not null);
    }

    private static async Task<SessionFixture> StartAsync(bool postgres = false)
    {
        var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        f.Principals.Policy = f.Principals.Policy with
        {
            ElevationLifetime = Window,
        };
        return f;
    }

    private static Task<SessionState> ElevateAsync(
        SessionFixture f,
        SessionGrant grant,
        string proof
    ) => f.Sessions.ElevateAsync(grant.AccessToken, f.Client(grant), proof);

    // A fresh primary step-up, as the OIDC reauthentication bridge mints it.
    private static async Task<string> PrimaryProofAsync(
        SessionFixture f,
        SessionGrant grant,
        TimeSpan? age = null
    )
    {
        AuthenticationAccount account = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            SessionBinding = grant.Binding,
            AuthenticatedAt = f.Base.Clock.GetUtcNow() - (age ?? TimeSpan.Zero),
            Assurance = AuthenticationAssurance.Primary,
            SecurityVersion = account.SecurityVersion,
            Elevation = null,
        };
        return (
            await f.Primary.CompletePrimaryStepUpAsync(
                account.CredentialVersion,
                account.SessionVersion
            )
        ).Token;
    }

    private static async Task<string> TotpProofAsync(
        SessionFixture f,
        SessionGrant grant,
        string secret
    )
    {
        f.Base.Clock.Advance();
        f.Base.Authority.Actor = f.Base.Authority.Actor with
        {
            SessionBinding = grant.Binding,
        };
        AuthenticationOptions challenge =
            await f.Base.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        return (
            await f.Base.Service.CompleteVerificationAsync(
                challenge.ChallengeId,
                f.Base.Code(secret)
            )
        ).Token;
    }

    // What a host does per request: the actor comes from the validated
    // session, with its elevation copied and its login time left alone.
    private static async Task<SessionState> ActAsync(
        SessionFixture f,
        SessionGrant grant
    )
    {
        SessionState session = (
            await f.Sessions.AuthenticateAsync(
                grant.AccessToken,
                f.Client(grant)
            )
        ).Session;
        SessionAuthentication login = session.Authentication;
        f.Base.Authority.Actor = new(
            login.Subject,
            grant.Binding,
            login.AuthenticatedAt,
            login.Assurance,
            login.SecurityVersion
        )
        {
            Elevation = session.Elevation,
        };
        return session;
    }

    private static Task<SessionGrant> RefreshAsync(
        SessionFixture f,
        SessionGrant grant
    ) =>
        f.Sessions.RefreshAsync(
            grant.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(grant)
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

    private static async Task<bool> Attempt(Func<Task> action)
    {
        try
        {
            await action();
            return true;
        }
        catch (StrongAuthenticationException)
        {
            return false;
        }
    }

    // Unrestricted for AuthenticateAsync, restricted when ElevateAsync reads
    // the principal again.
    private sealed class RestrictingOnSecondRead(ISessionPrincipalSource inner)
        : ISessionPrincipalSource
    {
        public int Reads { get; private set; }

        public async Task<SessionPrincipal?> ResolveAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        )
        {
            SessionPrincipal? principal = await inner.ResolveAsync(
                subject,
                applicationId,
                cancellationToken
            );
            return ++Reads < 2 || principal is null
                ? principal
                : principal with
                {
                    Restriction = new(
                        SessionRestrictionKind.SetupRequired,
                        TimeSpan.FromMinutes(10)
                    ),
                };
        }
    }

    // The 0.23 shape of the protected session payload.
    private sealed record Version023Authentication(
        AuthenticationSubject Subject,
        StrongAuthenticationMethods Method,
        AuthenticationAssurance Assurance,
        DateTimeOffset AuthenticatedAt,
        long SecurityVersion,
        long SessionVersion
    )
    {
        public SessionRestriction? Restriction { get; init; }
    }
}
