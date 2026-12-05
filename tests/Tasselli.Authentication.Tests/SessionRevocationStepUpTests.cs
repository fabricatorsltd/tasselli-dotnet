using System.Net;
using System.Text.Json;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Integrations.Tests;

// Past SessionRevocationPolicy's age (10 minutes by default) a revocation
// needs a recent sign-in or a step-up proof in the step-up header, never an
// elevation window; the route redeems it without AcceptTasselliStepUp.
public sealed partial class SessionHttpTests
{
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ARevocationPastTheSignInAgeTakesAStepUpProofOnce(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await host.StartAsync();
        Caller first = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller caller = await Caller.LoginAsync(host, profile);
        string prefix = "/auth/session/" + caller.Path;

        // A recent sign-in needs no proof.
        Assert.Equal(
            HttpStatusCode.NoContent,
            await StatusAsync(
                caller.SendAsync(
                    prefix + "/revoke/" + SessionId(first.Login),
                    new { }
                )
            )
        );

        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        await caller.RefreshAsync();
        Caller other = await Caller.LoginAsync(host, SessionProfile.Native);
        string foreign = await StepUpAsync(other);

        foreach (
            string route in new[]
            {
                "/revoke/" + SessionId(other.Login),
                "/revoke-others",
                "/revoke-all",
            }
        )
        {
            Assert.Equal(
                (HttpStatusCode.Unauthorized, "Authentication.StepUpRequired"),
                await CodeAsync(caller.SendAsync(prefix + route, new { }))
            );
            // Another session's proof is bound to that session.
            Assert.Equal(
                (HttpStatusCode.BadRequest, "Authentication.InvalidProof"),
                await CodeAsync(
                    caller.SendAsync(
                        prefix + route,
                        new { },
                        (StepUpHeader, foreign)
                    )
                )
            );
            string proof = await StepUpAsync(caller);
            Assert.Equal(
                HttpStatusCode.NoContent,
                await StatusAsync(
                    caller.SendAsync(
                        prefix + route,
                        new { },
                        (StepUpHeader, proof)
                    )
                )
            );
            if (route == "/revoke-all")
            {
                break;
            }
            // Single use.
            Assert.Equal(
                (HttpStatusCode.BadRequest, "Authentication.InvalidProof"),
                await CodeAsync(
                    caller.SendAsync(
                        prefix + route,
                        new { },
                        (StepUpHeader, proof)
                    )
                )
            );
            if (route != "/revoke-others")
            {
                other = await Caller.LoginAsync(host, SessionProfile.Native);
                foreign = await StepUpAsync(other);
            }
        }
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await StatusAsync(caller.SendAsync("/auth/session/me"))
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AStepUpProofIsRefusedOnARevocationInsideImpersonation(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer());
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(host, profile, device);
        Assert.Equal(
            (HttpStatusCode.Conflict, "Impersonation.ActorRefused"),
            await CodeAsync(
                caller.SendAsync(
                    "/auth/session/"
                        + caller.Path
                        + "/revoke/"
                        + SessionId(caller.Login),
                    new { },
                    (StepUpHeader, new string('a', 43))
                )
            )
        );
    }

    private static async Task<HttpStatusCode> StatusAsync(
        Task<HttpResponseMessage> request
    )
    {
        using HttpResponseMessage response = await request;
        return response.StatusCode;
    }

    private static async Task<(HttpStatusCode, string?)> CodeAsync(
        Task<HttpResponseMessage> request
    )
    {
        using HttpResponseMessage response = await request;
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return (
            response.StatusCode,
            json.RootElement.GetProperty("code").GetString()
        );
    }
}
