using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace Fabricators.Integrations.Tests;

public sealed class SessionLoginInformationTests
{
    [Fact]
    public Task LoginInformationIsEncryptedAndSurvivesRetryAndRefresh() =>
        RoundTripAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresLoginInformationIsEncryptedAndTransactional() =>
        RoundTripAsync(true);

    [Fact]
    public async Task InvalidInformationCannotConsumeAProof()
    {
        await using var f = new SessionFixture();
        await f.InitializeAsync();
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        var location = new ClientReportedLocation(
            45,
            9,
            20,
            f.Base.Clock.GetUtcNow(),
            true
        );
        SessionLoginInformation[] invalid =
        [
            new(UserAgent: new string('a', 513)),
            new(DeviceName: "bad\nname"),
            new(IpAddress: "forged-host"),
            new(Location: location with { ConsentReported = false }),
            new(Location: location with { Latitude = double.NaN }),
            new(Location: location with { Longitude = 181 }),
            new(Location: location with { AccuracyMeters = -1 }),
            new(
                Location: location with
                {
                    CapturedAt = f.Base.Clock.GetUtcNow().AddDays(1),
                }
            ),
        ];
        foreach (SessionLoginInformation information in invalid)
        {
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Sessions.LoginWithInformationAsync(
                    f.Base.Subject,
                    proof.Token,
                    InteractiveSessionService.NewRequestId(),
                    client,
                    information
                )
            );
        }
        Assert.Single(
            (await f.Base.Store.ReadAsync(f.Base.Subject, default))!.Completions
        );
    }

    private static async Task RoundTripAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        SessionClient client = f.NewClient();
        AuthenticationTicket proof = await f.ProofAsync(client);
        string requestId = InteractiveSessionService.NewRequestId();
        var information = new SessionLoginInformation(
            "fixture-agent",
            "192.0.2.12",
            "test device",
            "1.2.3",
            new(45, 9, 20, f.Base.Clock.GetUtcNow(), true)
        );
        f.Base.Failure.Enabled = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Sessions.LoginWithInformationAsync(
                f.Base.Subject,
                proof.Token,
                requestId,
                client,
                information
            )
        );
        f.Base.Failure.Enabled = false;
        SessionGrant first = await f.Sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            requestId,
            client,
            information
        );
        SessionGrant retry = await f.Sessions.LoginWithInformationAsync(
            f.Base.Subject,
            proof.Token,
            requestId,
            client,
            information with
            {
                DeviceName = "changed retry",
            }
        );
        Assert.Equal(first, retry);
        SessionGrant refreshed = await f.Sessions.RefreshAsync(
            first.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            f.Client(first)
        );
        SessionIdentity read = await f.Sessions.AuthenticateAsync(
            refreshed.AccessToken,
            f.Client(refreshed)
        );
        Assert.Equal(information, read.Session.LoginInformation);
        await using StrongAuthenticationTests.AuthenticationContext db =
            f.Base.Factory.CreateDbContext();
        string stored = (
            await db.Set<InteractiveSessionRecord>().SingleAsync()
        ).ProtectedLoginInformation!;
        Assert.DoesNotContain("fixture-agent", stored);
        Assert.DoesNotContain("192.0.2.12", stored);
        Assert.DoesNotContain("test device", read.Session.ToString());
    }
}
