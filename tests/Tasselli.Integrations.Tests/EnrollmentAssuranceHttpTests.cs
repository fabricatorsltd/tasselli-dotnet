using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// A factor enrollment completed in a Primary session under a fresh primary
// proof raises it to MultiFactor and answers the new credentials in the
// login shape; without that proof the session stays as it was.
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
        await StartRaisingAsync(host);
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
                },
                (StepUpHeader, await PasswordProofAsync(caller))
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
    public async Task PasskeyEnrollmentBegunUnderAPrimaryProofRaisesTheSession(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartRaisingAsync(host);
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        // The proof goes with the begin; the challenge carries it to the
        // completion, which sends none.
        JsonElement registration = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/passkeys/enrollment",
                new { },
                (StepUpHeader, await PasswordProofAsync(caller))
            )
        );
        JsonElement enrolled = await CompletePasskeyAsync(
            caller,
            device,
            registration
        );
        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        caller.AdoptRaised(enrolled);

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

    // A session alone, stolen while fresh, enrolls a factor but is not
    // raised: neither by its own enrollment, nor by a second enrollment
    // under a step-up proof of the factor it just enrolled.
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AnEnrollmentWithoutAPrimaryProofKeepsTheSession(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartRaisingAsync(host);
        Caller caller = await Caller.LoginAsync(host, profile);
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        string secret = totp.GetProperty("sharedSecret").GetString()!;
        JsonElement enrolled = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = host.State.Base.Code(secret),
                }
            )
        );
        Assert.True(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.False(enrolled.TryGetProperty("session", out _));

        host.State.Base.Clock.Advance();
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        JsonElement registration = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/passkeys/enrollment",
                new { },
                (StepUpHeader, await TotpStepUpAsync(caller, host, secret))
            )
        );
        enrolled = await CompletePasskeyAsync(caller, device, registration);
        Assert.True(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.False(enrolled.TryGetProperty("session", out _));

        // The credentials still work and the session is still Primary.
        Assert.Equal(
            "primary",
            (await ValueAsync(await caller.SendAsync(Identity + "/state")))
                .GetProperty("session")
                .GetProperty("assurance")
                .GetString()
        );
        Assert.Equal(
            0,
            await EventCountAsync(host, "Authentication.SessionAssuranceRaised")
        );
    }

    // A primary proof of another session is refused before the route runs;
    // the enrollment then completes without a raise.
    [Fact]
    public async Task APrimaryProofOfAnotherSessionIsRefused()
    {
        await using var host = new HttpFixture();
        await StartRaisingAsync(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller other = await Caller.LoginAsync(host, SessionProfile.Native);
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        object completion = new
        {
            challengeId = totp.GetProperty("challengeId").GetString(),
            code = host.State.Base.Code(
                totp.GetProperty("sharedSecret").GetString()!
            ),
        };
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/totp/enrollment/complete",
                    completion,
                    (StepUpHeader, await PasswordProofAsync(other))
                ),
                HttpStatusCode.BadRequest
            )
        );
        JsonElement enrolled = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment/complete",
                completion
            )
        );
        Assert.True(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.False(enrolled.TryGetProperty("session", out _));
        Assert.Equal(
            0,
            await EventCountAsync(host, "Authentication.SessionAssuranceRaised")
        );
    }

    // A proof redeemed by the begin is recorded on the challenge: resent with
    // the completion it is refused as spent, and the completion without it
    // raises once.
    [Fact]
    public async Task AProofRecordedAtTheBeginCannotBeReplayed()
    {
        await using var host = new HttpFixture();
        await StartRaisingAsync(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string proof = await PasswordProofAsync(caller);
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" },
                (StepUpHeader, proof)
            )
        );
        object completion = new
        {
            challengeId = totp.GetProperty("challengeId").GetString(),
            code = host.State.Base.Code(
                totp.GetProperty("sharedSecret").GetString()!
            ),
        };
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/totp/enrollment/complete",
                    completion,
                    (StepUpHeader, proof)
                ),
                HttpStatusCode.BadRequest
            )
        );
        JsonElement enrolled = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment/complete",
                completion
            )
        );
        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.True(enrolled.TryGetProperty("session", out _));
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
        await StartRaisingAsync(host, options =>
            options.FactorChangeEffect = FactorChangeSessionEffect.RevokeAll
        );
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
                },
                (StepUpHeader, await PasswordProofAsync(caller))
            )
        );
        Assert.True(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.False(enrolled.TryGetProperty("session", out _));
        Assert.Equal(
            0,
            await EventCountAsync(host, "Authentication.SessionAssuranceRaised")
        );
    }

    // MFA required, with the fixture subject's password.
    private static Task StartRaisingAsync(
        HttpFixture host,
        Action<TasselliIdentityOptions>? configure = null
    )
    {
        var passwords = new MemoryPasswords();
        passwords.Set(host.State.Base.Subject, StoredPassword);
        return StartIdentityAsync(
            host,
            Admitted(host),
            options =>
            {
                options.Mfa.Required = true;
                configure?.Invoke(options);
            },
            services =>
                services.AddSingleton<IPasswordCredentialStore>(passwords)
        );
    }

    private static async Task<JsonElement> CompletePasskeyAsync(
        Caller caller,
        PasskeyTests.SoftwareAuthenticator device,
        JsonElement registration
    )
    {
        using var credential = JsonDocument.Parse(
            device.Register(registration.GetProperty("publicKey").GetRawText())
        );
        return await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/passkeys/enrollment/complete",
                new
                {
                    challengeId = registration
                        .GetProperty("challengeId")
                        .GetString(),
                    credential = credential.RootElement.Clone(),
                    name = "Laptop",
                }
            )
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
