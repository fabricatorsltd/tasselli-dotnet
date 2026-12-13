using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Weaker: longer step-up inside a zone, on an action endpoint: the
// longer age never lengthens an action's Assurance age or the life of its
// ticket. The session is recorded in the listed zone and the request comes
// from inside it, so only the action's own ages decide.
public sealed partial class SessionHttpTests
{
    [Fact]
    public async Task TheLongerStepUpAgeNeverLengthensTheAssuranceAgeOfAnAction()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartZoneActionAsync(host, projects, peer);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await RecordStepUpZoneAsync(host);
        // Six minutes against the five of the action, one hour of the zone.
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        KeepBlocksFresh(host);
        await caller.RefreshAsync();
        string path = "/projects/" + id + "/export";

        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { }, (KeyHeader, OperationKey))
        );

        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Verify,
                    new
                    {
                        challengeId = challenge
                            .GetProperty("challengeId")
                            .GetString(),
                        phrase = "EXPORT Billing API",
                    }
                ),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Empty(await ZoneRowsAsync(host));
    }

    [Fact]
    public async Task TheLongerStepUpAgeNeverLengthensTheLifeOfATicket()
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartZoneActionAsync(host, projects, peer);
        Guid id = projects.Add("Billing API");
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await RecordStepUpZoneAsync(host);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(6));
        KeepBlocksFresh(host);
        await caller.RefreshAsync();
        string path = "/projects/" + id + "/export";
        JsonElement challenge = await ChallengeAsync(
            await caller.SendAsync(path, new { }, (KeyHeader, OperationKey))
        );
        string proof = await PasswordProofAsync(caller);
        string ticket = await TicketAsync(
            caller,
            challenge,
            "EXPORT Billing API",
            (StepUpHeader, proof)
        );

        // The ticket lasts two minutes, and the zone does not stretch it.
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(3));
        KeepBlocksFresh(host);
        await caller.RefreshAsync();

        await ChallengeAsync(
            await caller.SendAsync(
                path,
                new { },
                (KeyHeader, OperationKey),
                (TicketHeader, ticket)
            )
        );
        Assert.Empty(await ZoneRowsAsync(host));
    }

    private static Task StartZoneActionAsync(
        HttpFixture host,
        Projects projects,
        AccessPeer peer
    ) =>
        StartActionAccessAsync(host, projects, peer, null, options =>
            options.ZoneStepUp = new ZoneStepUpOptions
            {
                AcknowledgeWeakerStepUp = true,
                Zones = ["office"],
                MaximumAge = TimeSpan.FromHours(1),
            }
        );

    // The login of the only session is recorded in the listed zone, as a login
    // through the flow of a host inside it would be.
    private static async Task RecordStepUpZoneAsync(HttpFixture host)
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            host.State.Base.Factory.CreateDbContext();
        InteractiveSessionRecord row = await context
            .Set<InteractiveSessionRecord>()
            .SingleAsync();
        string purpose = "session:" + row.Id.ToString("N");
        JsonNode stored = JsonNode.Parse(
            host.State.Base.StateProtector.Unprotect(
                purpose,
                row.ProtectedAuthentication
            )
        )!;
        stored["StepUpZoneId"] = "office";
        row.ProtectedAuthentication = host.State.Base.StateProtector.Protect(
            purpose,
            stored.ToJsonString()
        );
        await context.SaveChangesAsync();
    }
}
