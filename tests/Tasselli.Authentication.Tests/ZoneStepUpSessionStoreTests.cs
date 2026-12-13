using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Weaker: longer step-up inside a zone: the zone a login and an
// elevation window were recorded in, as the EF session store keeps it inside
// the protected authentication, with no column.
public sealed class ZoneStepUpSessionStoreTests
{
    [Fact]
    public Task TheZoneOfTheLoginIsStoredAndKeptThroughRefresh() =>
        LoginZoneAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheZoneOfTheLoginIsStoredAndKeptThroughRefresh() =>
        LoginZoneAsync(true);

    [Fact]
    public Task AnElevationWindowStoresTheZoneItWasOpenedIn() =>
        WindowZoneAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnElevationWindowStoresTheZoneItWasOpenedIn() =>
        WindowZoneAsync(true);

    [Theory]
    [InlineData("remembered")]
    [InlineData("recovery")]
    public async Task ARememberedLoginAndARecoveryLoginRecordNoZone(string kind)
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        if (kind == "recovery")
        {
            f.Principals.Policy = f.Principals.Policy with
            {
                RequiredAssurance = AuthenticationAssurance.Recovery,
            };
        }

        SessionGrant grant = await StartAsync(f, "office", kind);

        Assert.Null(grant.Session.Authentication.StepUpZoneId);
        Assert.Equal(
            kind == "remembered",
            grant.Session.Authentication.RememberedFactorId is not null
        );
        Assert.False(
            (await StoredAsync(f, grant)).AsObject().ContainsKey("StepUpZoneId")
        );
    }

    [Fact]
    public async Task ALoginWithNoZoneStoresTheBytesItAlwaysDid()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();

        SessionGrant none = await StartAsync(f, null);
        SessionGrant zoned = await StartAsync(f, "office");

        JsonObject plain = (await StoredAsync(f, none)).AsObject();
        Assert.False(plain.ContainsKey("StepUpZoneId"));
        Assert.Equal(
            "office",
            (await StoredAsync(f, zoned)).AsObject()[
                "StepUpZoneId"
            ]!.GetValue<string>()
        );
    }

    [Fact]
    public async Task AnElevationOpenedOutsideEveryListedZoneStoresNoZone()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        f.Principals.Policy = f.Principals.Policy with
        {
            ElevationLifetime = TimeSpan.FromMinutes(5),
        };
        TotpEnrollment totp = await f.Base.EnrollTotpAsync();
        SessionGrant grant = await StartAsync(f, "office");
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.MultiFactor,
            AllowStepUpFromExistingSession = true,
        };

        SessionState elevated = await f.Sessions.ElevateAsync(
            grant.AccessToken,
            f.Client(grant),
            await TotpProofAsync(f, grant, totp.SharedSecret)
        );

        Assert.Null(elevated.Elevation!.ZoneId);
        Assert.False(
            (await StoredAsync(f, grant)).AsObject()["Elevation"]!
                .AsObject()
                .ContainsKey("ZoneId")
        );
    }

    private static async Task LoginZoneAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();

        SessionGrant grant = await StartAsync(f, "office");

        Assert.Equal("office", grant.Session.Authentication.StepUpZoneId);
        f.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        SessionGrant refreshed = (
            await f.Base.Store.RefreshSessionAsync(Refresh(f, grant), default)
        )!;
        Assert.Equal("office", refreshed.Session.Authentication.StepUpZoneId);
        Assert.Equal(
            "office",
            (
                await f.Sessions.AuthenticateAsync(
                    refreshed.AccessToken,
                    f.Client(refreshed)
                )
            )
                .Session
                .Authentication
                .StepUpZoneId
        );
    }

    private static async Task WindowZoneAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        f.Principals.Policy = f.Principals.Policy with
        {
            ElevationLifetime = TimeSpan.FromMinutes(5),
        };
        TotpEnrollment totp = await f.Base.EnrollTotpAsync();
        SessionGrant grant = await StartAsync(f, null);
        f.Base.Authority.Policy = f.Base.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.MultiFactor,
            AllowStepUpFromExistingSession = true,
        };

        SessionState elevated = await f.Sessions.ElevateAsync(
            grant.AccessToken,
            f.Client(grant),
            await TotpProofAsync(f, grant, totp.SharedSecret),
            null,
            "office",
            default
        );

        Assert.Equal("office", elevated.Elevation!.ZoneId);
        JsonObject stored = (await StoredAsync(f, grant)).AsObject();
        Assert.Equal(
            "office",
            stored["Elevation"]!.AsObject()["ZoneId"]!.GetValue<string>()
        );
        // The window read back by the next request carries it too, through a
        // refresh that rotates the credentials.
        f.Base.Clock.Advance(TimeSpan.FromSeconds(10));
        SessionGrant refreshed = (
            await f.Base.Store.RefreshSessionAsync(Refresh(f, grant), default)
        )!;
        Assert.Equal("office", refreshed.Session.Elevation!.ZoneId);
    }

    // Starts a session whose login was recorded in zone; kind changes the
    // completion the session starts from.
    private static async Task<SessionGrant> StartAsync(
        SessionFixture f,
        string? zone,
        string kind = "live"
    )
    {
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        if (kind != "live")
        {
            AuthenticationAccount account = (
                await f.Base.Store.ReadAsync(f.Base.Subject, default)
            )!;
            Assert.True(
                await f.Base.Store.TryCommitAsync(
                    new(
                        account with
                        {
                            Completions =
                            [
                                .. account.Completions.Select(item =>
                                    kind == "remembered"
                                        ? item with
                                        {
                                            RememberedFactorId = Guid.NewGuid(),
                                            RememberedFactorZoneId = "office",
                                            RememberedFactorZoneFingerprint =
                                                new string('a', 64),
                                        }
                                        : item with
                                        {
                                            Assurance =
                                                AuthenticationAssurance.Recovery,
                                        }
                                ),
                            ],
                        },
                        account.Version,
                        null,
                        f.Base.Clock.GetUtcNow(),
                        1,
                        "Test.Seeded"
                    ),
                    default
                )
            );
        }
        return await f.Base.Store.StartSessionAsync(
            new SessionStart(
                f.Base.Subject,
                "test-product",
                client,
                AuthenticationRules.Hash(proof.Token),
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
                TimeSpan.FromDays(14),
                TimeSpan.FromDays(30),
                TimeSpan.FromSeconds(30),
                10
            )
            {
                StepUpZoneId = zone,
            },
            default
        );
    }

    private static SessionRefresh Refresh(
        SessionFixture f,
        SessionGrant grant
    ) =>
        new(
            AuthenticationRules.Hash(grant.RefreshToken),
            AuthenticationRules.Hash(InteractiveSessionService.NewRequestId()),
            "test-product",
            f.Client(grant),
            new(
                AuthenticationRules.Token(),
                AuthenticationRules.Token(),
                grant.Binding
            ),
            f.Principals.Policy,
            f.Base.Clock.GetUtcNow(),
            TimeSpan.FromMinutes(5),
            TimeSpan.FromDays(14),
            TimeSpan.FromSeconds(30)
        );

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

    // The protected authentication of the session row, opened.
    private static async Task<JsonNode> StoredAsync(
        SessionFixture f,
        SessionGrant grant
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            f.Base.Factory.CreateDbContext();
        InteractiveSessionRecord row = await context
            .Set<InteractiveSessionRecord>()
            .SingleAsync(value => value.Id == grant.Session.Id);
        return JsonNode.Parse(
            f.Base.StateProtector.Unprotect(
                "session:" + grant.Session.Id.ToString("N"),
                row.ProtectedAuthentication
            )
        )!;
    }
}
