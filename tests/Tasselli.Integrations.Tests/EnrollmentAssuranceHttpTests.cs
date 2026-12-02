using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// A factor enrollment completed in a Primary session raises it to
// MultiFactor and answers the new credentials in the login shape.
public sealed partial class SessionHttpTests
{
    private const string AccessCookieName = "__Host-tasselli-access";
    private const string ClientCookieName = "__Host-tasselli-client";

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task TotpEnrollmentRaisesTheSessionAndRotatesItsCredentials(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host), options =>
            options.Mfa.Required = true
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        string? oldAccess =
            profile == SessionProfile.Browser
                ? caller.BrowserCookie(AccessCookieName)
                : caller.Login.GetProperty("accessToken").GetString();
        string? oldClient =
            profile == SessionProfile.Browser
                ? caller.BrowserCookie(ClientCookieName)
                : caller.Login.GetProperty("binding").GetString();
        string? oldRefresh =
            profile == SessionProfile.Native
                ? caller.Login.GetProperty("refreshToken").GetString()
                : null;

        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        JsonElement enrolled = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = host.State.Base.Code(
                        totp.GetProperty("sharedSecret").GetString()!
                    ),
                }
            )
        );
        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.True(enrolled.TryGetProperty("session", out _));
        if (profile == SessionProfile.Browser)
        {
            Assert.False(enrolled.TryGetProperty("accessToken", out _));
            Assert.NotEqual(oldAccess, caller.BrowserCookie(AccessCookieName));
        }
        else
        {
            Assert.NotEqual(
                oldAccess,
                enrolled.GetProperty("accessToken").GetString()
            );
            Assert.NotEqual(
                oldRefresh,
                enrolled.GetProperty("refreshToken").GetString()
            );
        }
        caller.AdoptRaised(enrolled);

        JsonElement state = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        Assert.Equal(
            "multiFactor",
            state.GetProperty("session").GetProperty("assurance").GetString()
        );
        // The SetupRequired restriction is lifted as before.
        Assert.Equal(
            JsonValueKind.Null,
            state.GetProperty("session").GetProperty("restriction").ValueKind
        );
        Assert.Equal(
            1,
            await EventCountAsync(host, "Authentication.SessionAssuranceRaised")
        );
        Assert.Equal(
            1,
            await EventCountAsync(
                host,
                "Authentication.SessionRestrictionLifted"
            )
        );

        // The credentials issued before the raise no longer work.
        using (
            HttpResponseMessage old =
                profile == SessionProfile.Browser
                    ? await host.SendAsync(
                        Identity + "/state",
                        cookie: AccessCookieName
                            + "="
                            + oldAccess
                            + "; "
                            + ClientCookieName
                            + "="
                            + oldClient,
                        origin: "https://example.test"
                    )
                    : await host.SendAsync(
                        Identity + "/state",
                        binding: oldClient,
                        access: oldAccess
                    )
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, old.StatusCode);
        }
        if (oldRefresh is not null)
        {
            using HttpResponseMessage stale = await host.SendAsync(
                "/auth/session/native/refresh",
                new
                {
                    refreshToken = oldRefresh,
                    requestId = InteractiveSessionService.NewRequestId(),
                },
                oldClient
            );
            Assert.Equal(HttpStatusCode.Unauthorized, stale.StatusCode);
        }
        await caller.RefreshAsync();
        Assert.Equal(
            "multiFactor",
            (await ValueAsync(await caller.SendAsync(Identity + "/state")))
                .GetProperty("session")
                .GetProperty("assurance")
                .GetString()
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task PasskeyEnrollmentRaisesTheSession(SessionProfile profile)
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host), options =>
            options.Mfa.Required = true
        );
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        await EnrollPasskeyAsync(caller, device);
        Assert.False(
            caller.Login.GetProperty("signInAgainForMfa").GetBoolean()
        );

        JsonElement state = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        Assert.Equal(
            "multiFactor",
            state.GetProperty("session").GetProperty("assurance").GetString()
        );
        Assert.Equal(
            1,
            await EventCountAsync(host, "Authentication.SessionAssuranceRaised")
        );
    }

    // With RevokeAll the enrollment ends the session it ran in: the raise
    // cannot happen, the enrollment still succeeds and the client is told
    // to sign in again.
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AnEnrollmentThatEndsTheSessionFallsBackToSignInAgain(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host), options =>
        {
            options.Mfa.Required = true;
            options.FactorChangeEffect = FactorChangeSessionEffect.RevokeAll;
        });
        Caller caller = await Caller.LoginAsync(host, profile);
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        JsonElement enrolled = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = host.State.Base.Code(
                        totp.GetProperty("sharedSecret").GetString()!
                    ),
                }
            )
        );
        Assert.True(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.False(enrolled.TryGetProperty("session", out _));
        Assert.Equal(
            0,
            await EventCountAsync(host, "Authentication.SessionAssuranceRaised")
        );
    }

    private static async Task<int> EventCountAsync(
        HttpFixture host,
        string code
    )
    {
        await using StrongAuthenticationTests.AuthenticationContext context =
            host.State.Base.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(value => value.EventCode == code);
    }
}
