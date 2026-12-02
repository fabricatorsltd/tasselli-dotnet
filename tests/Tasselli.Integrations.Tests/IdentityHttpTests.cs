using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// The Tasselli identity routes with the Tasselli defaults: the session
// authority and principal source come from AddTasselliIdentity, not from
// the HTTP fixture.
public sealed partial class SessionHttpTests
{
    private const string Identity = "/auth/identity";
    private const string StoredPassword = "correct horse battery";

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task IdentityRoutesManageFactorsAndStepUpWithTasselliDefaults(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host));
        Caller caller = await Caller.LoginAsync(host, profile);

        JsonElement state = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        Assert.Equal(2, state.GetProperty("version").GetInt32());
        Assert.Equal(
            TestUserIds.Text("user-1"),
            state.GetProperty("userId").GetString()
        );
        Assert.Equal(
            "primary",
            state.GetProperty("session").GetProperty("assurance").GetString()
        );
        Assert.Equal(
            ["password", "passkey"],
            Strings(state.GetProperty("loginMethods"))
        );
        Assert.Equal(
            ["primary"],
            Strings(state.GetProperty("stepUp").GetProperty("methods"))
        );
        Assert.False(
            state.GetProperty("factors").GetProperty("totp").GetBoolean()
        );
        Assert.Equal(
            0,
            (
                await ValueAsync(await caller.SendAsync(Identity + "/factors"))
            ).GetArrayLength()
        );

        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        string secret = totp.GetProperty("sharedSecret").GetString()!;
        Assert.StartsWith(
            "otpauth://totp/",
            totp.GetProperty("provisioningUri").GetString()
        );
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
        // MFA is optional here; the session is raised all the same, with new
        // credentials, as a sign-in with the new factor would give.
        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.Equal(
            (int)AuthenticationAssurance.MultiFactor,
            enrolled.GetProperty("session").GetProperty("assurance").GetInt32()
        );
        caller.AdoptRaised(enrolled);
        JsonElement factor = (
            await ValueAsync(await caller.SendAsync(Identity + "/factors"))
        )[0];
        Assert.Equal("totp", factor.GetProperty("method").GetString());
        Assert.Equal("Phone", factor.GetProperty("name").GetString());

        // With a factor, management needs a recent MultiFactor sign-in; the
        // raise kept the sign-in time, so once it is older than the step-up
        // age a TOTP step-up proof sent in the header covers one request.
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        await caller.RefreshAsync();
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { }
                ),
                HttpStatusCode.Unauthorized
            )
        );
        host.State.Base.Clock.Advance();
        string proof = await TotpStepUpAsync(caller, host, secret);
        JsonElement codes = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, proof)
            )
        );
        Assert.Equal(10, codes.GetProperty("codes").GetArrayLength());

        host.State.Base.Clock.Advance();
        proof = await TotpStepUpAsync(caller, host, secret);
        using (
            HttpResponseMessage removed = await caller.DeleteAsync(
                Identity
                    + "/factors/"
                    + Uri.EscapeDataString(
                        factor.GetProperty("id").GetString()!
                    ),
                (StepUpHeader, proof)
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        }
        Assert.Equal(
            0,
            (
                await ValueAsync(await caller.SendAsync(Identity + "/factors"))
            ).GetArrayLength()
        );
    }

    [Fact]
    public async Task IdentityWritesNeedTheSessionCsrfAndBinding()
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host));
        var browser = new Browser(host);
        await browser.BeginAsync();
        await browser.JsonAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = await browser.PrimaryProofAsync(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
        Assert.Equal(
            "Authentication.InvalidSession",
            await EnvelopeAsync(
                await browser.SendAsync(
                    Identity + "/step-up/totp",
                    new { },
                    csrf: false
                ),
                HttpStatusCode.Unauthorized
            )
        );

        Caller native = await Caller.LoginAsync(host, SessionProfile.Native);
        string other = await host.NativeContextAsync("ios");
        using HttpResponseMessage unbound = await host.SendAsync(
            Identity + "/factors",
            binding: other,
            access: native.Login.GetProperty("accessToken").GetString()
        );
        Assert.Equal(HttpStatusCode.Unauthorized, unbound.StatusCode);
        using HttpResponseMessage anonymous = await host.SendAsync(
            Identity + "/state"
        );
        Assert.Equal("no-store", anonymous.Headers.CacheControl?.ToString());
        Assert.Equal(
            "Authentication.Unauthorized",
            await EnvelopeAsync(anonymous, HttpStatusCode.Unauthorized)
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task SetupFlowNeedsFreshProofsAndLiftsTheRestriction(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        var passwords = new MemoryPasswords();
        passwords.Set(host.State.Base.Subject, StoredPassword);
        await StartIdentityAsync(
            host,
            Admitted(host),
            options => options.Mfa.Required = true,
            services =>
                services.AddSingleton<IPasswordCredentialStore>(passwords)
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        JsonElement state = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        Assert.True(
            state.GetProperty("mfa").GetProperty("setupRequired").GetBoolean()
        );
        Assert.Equal(
            "setupRequired",
            state
                .GetProperty("session")
                .GetProperty("restriction")
                .GetProperty("kind")
                .GetString()
        );
        Assert.True(
            state
                .GetProperty("reauthentication")
                .GetProperty("password")
                .GetBoolean()
        );
        using (
            HttpResponseMessage blocked = await caller.SendAsync(
                "/protected-write",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.Forbidden, blocked.StatusCode);
        }

        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        await caller.RefreshAsync();
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/totp/enrollment",
                    new { name = "Phone" }
                ),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            "Authentication.InvalidCredentials",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/reauthentication/password",
                    new { password = "wrong password" }
                ),
                HttpStatusCode.BadRequest
            )
        );

        // A completion may still send a proof of its own.
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" },
                (StepUpHeader, await PasswordProofAsync(caller))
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
        caller.AdoptRaised(enrolled);

        using (
            HttpResponseMessage allowed = await caller.SendAsync(
                "/protected-write",
                new { }
            )
        )
        {
            allowed.EnsureSuccessStatusCode();
        }
        state = await ValueAsync(await caller.SendAsync(Identity + "/state"));
        Assert.False(
            state.GetProperty("mfa").GetProperty("setupRequired").GetBoolean()
        );
        Assert.Equal(
            JsonValueKind.Null,
            state.GetProperty("session").GetProperty("restriction").ValueKind
        );
        Assert.Equal(
            "multiFactor",
            state.GetProperty("stepUp").GetProperty("assurance").GetString()
        );
        Assert.Equal(
            "multiFactor",
            state.GetProperty("session").GetProperty("assurance").GetString()
        );
        // The sign-in is 11 minutes old: the raise did not make it recent.
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { }
                ),
                HttpStatusCode.Unauthorized
            )
        );
    }

    [Fact]
    public async Task EnrollmentDuringAProductRestrictionSucceedsWithoutLift()
    {
        await using var host = new HttpFixture();
        var facts = new IdentityFactsSource();
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = new(
                SessionRestrictionKind.EnrollmentOnly,
                TimeSpan.FromHours(1)
            ),
        };
        await StartIdentityAsync(host, facts);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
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
        // A product restriction keeps the session as it was, credentials too.
        Assert.False(enrolled.TryGetProperty("session", out _));
        using (
            HttpResponseMessage blocked = await caller.SendAsync(
                "/protected-write",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.Forbidden, blocked.StatusCode);
        }
        Assert.Equal(
            "enrollmentOnly",
            (await ValueAsync(await caller.SendAsync(Identity + "/state")))
                .GetProperty("session")
                .GetProperty("restriction")
                .GetProperty("kind")
                .GetString()
        );
    }

    // The product restriction carries a 10 minute authentication age: the
    // refresh keeps the restriction and applies the policy again, so the
    // session ends once the age passes, and a looser policy denies login.
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ARestrictionPolicyAppliesAtLoginAndAtEveryRefresh(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        var facts = new IdentityFactsSource();
        static SessionRestrictionPolicy restriction(TimeSpan age) =>
            new(SessionRestrictionKind.EnrollmentOnly, TimeSpan.FromHours(1))
            {
                Policy = new(
                    AuthenticationAssurance.Primary,
                    StrongAuthenticationMethods.Primary,
                    age
                ),
            };
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = restriction(TimeSpan.FromMinutes(10)),
        };
        await StartIdentityAsync(host, facts);
        Caller caller = await Caller.LoginAsync(host, profile);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(9));
        await caller.RefreshAsync();
        Assert.Equal(
            "enrollmentOnly",
            (await ValueAsync(await caller.SendAsync(Identity + "/state")))
                .GetProperty("session")
                .GetProperty("restriction")
                .GetProperty("kind")
                .GetString()
        );

        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(2));
        using (HttpResponseMessage refresh = await caller.SendRefreshAsync())
        {
            Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
        }

        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = restriction(TimeSpan.FromDays(31)),
        };
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            Caller.LoginAsync(host, profile)
        );
    }

    // A TOTP user restricted to EnrollmentOnly, signed in 20 minutes ago,
    // steps up with TOTP to add a passkey: the proof works only where the
    // restriction already admits the session, and one proof covers the
    // passkey enrollment begin and complete.
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task RestrictedSessionStepsUpAndOneProofCoversAnEnrollment(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        var facts = new IdentityFactsSource();
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = new(
                SessionRestrictionKind.EnrollmentOnly,
                TimeSpan.FromHours(1)
            ),
        };
        var passwords = new MemoryPasswords();
        passwords.Set(host.State.Base.Subject, StoredPassword);
        await StartIdentityAsync(
            host,
            facts,
            options => options.ElevationLifetime = TimeSpan.FromMinutes(5),
            services =>
                services.AddSingleton<IPasswordCredentialStore>(passwords),
            map: app =>
            {
                app.MapPost("/identity-test/multi-factor", () => Results.Ok())
                    .RequireTasselliAssurance(
                        AuthenticationAssurance.MultiFactor,
                        TimeSpan.FromMinutes(10)
                    );
                app.MapPost(
                        "/identity-test/lift",
                        async (
                            HttpContext http,
                            InteractiveSessionService sessions,
                            SessionHttpTransport transport
                        ) =>
                        {
                            SessionClient client = transport.ReadCurrent(http);
                            return Results.Ok(
                                await sessions.LiftRestrictionAsync(
                                    transport.AccessToken(http, client),
                                    client
                                )
                            );
                        }
                    )
                    .RequireAuthorization(
                        new Microsoft.AspNetCore.Authorization.AuthorizeAttribute
                        {
                            AuthenticationSchemes =
                                InteractiveSessionDefaults.Scheme,
                        }
                    )
                    .AllowRestrictedSession();
            }
        );
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        string secret = totp.GetProperty("sharedSecret").GetString()!;
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = host.State.Base.Code(secret),
                }
            )
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(20));
        await caller.RefreshAsync();

        JsonElement state = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        Assert.Equal(
            "enrollmentOnly",
            state
                .GetProperty("session")
                .GetProperty("restriction")
                .GetProperty("kind")
                .GetString()
        );
        Assert.Equal(
            ["totp"],
            Strings(state.GetProperty("stepUp").GetProperty("methods"))
        );
        Assert.False(
            state
                .GetProperty("reauthentication")
                .GetProperty("password")
                .GetBoolean()
        );
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/reauthentication/password",
                    new { password = StoredPassword }
                ),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { }
                ),
                HttpStatusCode.Unauthorized
            )
        );

        host.State.Base.Clock.Advance();
        string proof = await TotpStepUpAsync(caller, host, secret);
        // Routes that do not admit the restriction reject the session before
        // the proof is read, so it stays unused.
        foreach (
            string path in new[]
            {
                "/identity-test/multi-factor",
                "/auth/session/" + caller.Path + "/elevate",
            }
        )
        {
            using HttpResponseMessage blocked = await caller.SendAsync(
                path,
                new { proof },
                (StepUpHeader, proof)
            );
            Assert.Equal(HttpStatusCode.Forbidden, blocked.StatusCode);
            Assert.Contains(
                "Authentication.SessionRestricted",
                await blocked.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
        }
        Assert.Equal(
            10,
            (
                await ValueAsync(
                    await caller.SendAsync(
                        Identity + "/factors/recovery-codes",
                        new { },
                        (StepUpHeader, proof)
                    )
                )
            )
                .GetProperty("codes")
                .GetArrayLength()
        );

        host.State.Base.Clock.Advance();
        JsonElement registration = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/passkeys/enrollment",
                new { },
                (StepUpHeader, await TotpStepUpAsync(caller, host, secret))
            )
        );
        string challengeId = registration
            .GetProperty("challengeId")
            .GetString()!;
        // The begin's proof stands in only for the completion of its own
        // challenge.
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/recovery-codes",
                    new { }
                ),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/totp/enrollment/complete",
                    new { challengeId, code = "000000" }
                ),
                HttpStatusCode.Unauthorized
            )
        );
        // A refresh keeps the session binding, so the begin's proof still
        // stands in for the completion.
        await caller.RefreshAsync();
        using var credential = JsonDocument.Parse(
            device.Register(registration.GetProperty("publicKey").GetRawText())
        );
        object completion = new
        {
            challengeId,
            credential = credential.RootElement.Clone(),
            name = "Laptop",
        };
        JsonElement enrolled = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/passkeys/enrollment/complete",
                completion
            )
        );
        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + "/factors/passkeys/enrollment/complete",
                    completion
                ),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            2,
            (
                await ValueAsync(await caller.SendAsync(Identity + "/factors"))
            ).GetArrayLength()
        );

        // A proof issued while restricted and still unexpired works once the
        // restriction is lifted.
        host.State.Base.Clock.Advance();
        proof = await TotpStepUpAsync(caller, host, secret);
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        );
        using (
            HttpResponseMessage lifted = await caller.SendAsync(
                "/identity-test/lift",
                new { }
            )
        )
        {
            Assert.Equal("true", await lifted.Content.ReadAsStringAsync());
        }
        using HttpResponseMessage allowed = await caller.SendAsync(
            "/identity-test/multi-factor",
            new { },
            (StepUpHeader, proof)
        );
        allowed.EnsureSuccessStatusCode();
    }

    // A passkey user signed in 20 minutes ago adds TOTP with one passkey
    // step-up; another session of the same user cannot use that proof.
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task OneStepUpProofCoversTotpEnrollmentOnItsSessionOnly(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host));
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        Caller other = await Caller.LoginAsync(host, profile);
        await EnrollPasskeyAsync(caller, device);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(20));
        await caller.RefreshAsync();
        await other.RefreshAsync();

        JsonElement options = await ValueAsync(
            await caller.SendAsync(Identity + "/step-up/passkey", new { })
        );
        using var assertion = JsonDocument.Parse(
            device.Assert(options.GetProperty("publicKey").GetRawText())
        );
        string proof = (
            await ValueAsync(
                await caller.SendAsync(
                    Identity + "/step-up/passkey/complete",
                    new
                    {
                        challengeId = options
                            .GetProperty("challengeId")
                            .GetString(),
                        credential = assertion.RootElement.Clone(),
                    }
                )
            )
        )
            .GetProperty("proof")
            .GetString()!;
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
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await other.SendAsync(
                    Identity + "/factors/totp/enrollment/complete",
                    completion
                ),
                HttpStatusCode.Unauthorized
            )
        );
        // The begin consumed the proof: resent, the wrapper rejects it before
        // the route runs, and the challenge stays usable.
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
        Assert.Equal(
            "totp",
            (await ValueAsync(await caller.SendAsync(Identity + "/factors")))
                .EnumerateArray()
                .Last()
                .GetProperty("method")
                .GetString()
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task DiscoverablePasskeyLoginIssuesASession(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host));
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            await Caller.LoginAsync(host, profile),
            device
        );

        if (profile == SessionProfile.Browser)
        {
            var browser = new Browser(host);
            await browser.BeginAsync();
            JsonElement options = await ValueAsync(
                await browser.SendAsync(
                    Identity + "/passkey-login/browser/begin",
                    new { }
                )
            );
            JsonElement grant = await ValueAsync(
                await browser.SendAsync(
                    Identity + "/passkey-login/browser/complete",
                    PasskeyLogin(options, device)
                )
            );
            Assert.Equal(
                (int)AuthenticationAssurance.PhishingResistant,
                grant.GetProperty("session").GetProperty("assurance").GetInt32()
            );
            browser.Csrf = grant.GetProperty("csrfToken").GetString()!;
            using HttpResponseMessage write = await browser.SendAsync(
                "/protected-write",
                new { }
            );
            write.EnsureSuccessStatusCode();
        }
        else
        {
            string binding = await host.NativeContextAsync("ios");
            JsonElement options = await ValueAsync(
                await host.SendAsync(
                    Identity + "/passkey-login/native/begin",
                    new { },
                    binding
                )
            );
            Assert.Equal(
                "Authentication.InvalidInput",
                await EnvelopeAsync(
                    await host.SendAsync(
                        Identity + "/passkey-login/native/complete",
                        new
                        {
                            challengeId = options
                                .GetProperty("challengeId")
                                .GetString(),
                            credential = "not an object",
                            requestId = InteractiveSessionService.NewRequestId(),
                        },
                        binding
                    ),
                    HttpStatusCode.BadRequest
                )
            );
            JsonElement grant = await ValueAsync(
                await host.SendAsync(
                    Identity + "/passkey-login/native/complete",
                    PasskeyLogin(options, device),
                    binding
                )
            );
            using HttpResponseMessage write = await host.SendAsync(
                "/protected-write",
                new { },
                grant.GetProperty("binding").GetString(),
                grant.GetProperty("accessToken").GetString()
            );
            write.EnsureSuccessStatusCode();
        }
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task DiscoverablePasskeyLoginRunsThePostLoginHookOnce(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        var hook = new EmailLinkLoginTests.RecordingHook();
        await StartIdentityAsync(host, Admitted(host), more: services =>
            services.AddSingleton<IPostLoginHook>(hook)
        );
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            await Caller.LoginAsync(host, profile),
            device
        );
        // The enrolling login ran the hook too.
        int before = hook.Logins.Count;

        if (profile == SessionProfile.Browser)
        {
            var browser = new Browser(host);
            await browser.BeginAsync();
            JsonElement options = await ValueAsync(
                await browser.SendAsync(
                    Identity + "/passkey-login/browser/begin",
                    new { }
                )
            );
            await ValueAsync(
                await browser.SendAsync(
                    Identity + "/passkey-login/browser/complete",
                    PasskeyLogin(options, device)
                )
            );
        }
        else
        {
            string binding = await host.NativeContextAsync("ios");
            JsonElement options = await ValueAsync(
                await host.SendAsync(
                    Identity + "/passkey-login/native/begin",
                    new { },
                    binding
                )
            );
            await ValueAsync(
                await host.SendAsync(
                    Identity + "/passkey-login/native/complete",
                    PasskeyLogin(options, device),
                    binding
                )
            );
        }

        PostLoginContext login = Assert.Single(hook.Logins.Skip(before));
        Assert.Equal(LoginMethods.Passkey, login.Method);
        Assert.Equal(profile, login.Session.Profile);
    }

    [Fact]
    public async Task TotpEnrollmentRouteNamesTheAccountFromTheSource()
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host), more: services =>
            services.AddScoped<IAccountDisplayNameSource>(
                _ => new PasskeyTests.FixedEntitySource(
                    new("Jos\u00E9 \u00DC", "Jos\u00E9")
                )
            )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );

        Assert.StartsWith(
            "otpauth://totp/Test%3AJos%C3%A9%20%C3%9C?secret=",
            totp.GetProperty("provisioningUri").GetString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task PasskeyLoginWithoutUserVerificationIsInsufficientForASubjectWithFactors()
    {
        await using var host = new HttpFixture();
        var downgrade = new VerificationSwitch();
        await StartIdentityAsync(host, Admitted(host), more: services =>
        {
            services.RemoveAll<IPasskeyVerifier>();
            services.AddScoped<IPasskeyVerifier>(
                provider => new DowngradingVerifier(
                    ActivatorUtilities.CreateInstance<NativePasskeyVerifier>(
                        provider
                    ),
                    downgrade
                )
            );
        });
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            await Caller.LoginAsync(host, SessionProfile.Native),
            device
        );
        downgrade.On = true;
        string binding = await host.NativeContextAsync("ios");
        JsonElement options = await ValueAsync(
            await host.SendAsync(
                Identity + "/passkey-login/native/begin",
                new { },
                binding
            )
        );
        Assert.Equal(
            "Authentication.AssuranceInsufficient",
            await EnvelopeAsync(
                await host.SendAsync(
                    Identity + "/passkey-login/native/complete",
                    PasskeyLogin(options, device),
                    binding
                ),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Fact]
    public async Task PasskeyLoginRevealsABlockedSubjectOnlyAfterTheAssertion()
    {
        await using var host = new HttpFixture();
        var resolver = new BlockingResolver(host.State.Base.Subject);
        var hook = new EmailLinkLoginTests.RecordingHook();
        // The host's password store writes no audit; the block is audited
        // through the strong authentication store.
        await StartIdentityAsync(host, Admitted(host), more: services =>
        {
            services.AddSingleton<IAuthenticationAccountResolver>(resolver);
            services.AddSingleton<IPostLoginHook>(hook);
        });
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            await Caller.LoginAsync(host, SessionProfile.Native),
            device
        );
        int before = hook.Logins.Count;
        resolver.Blocked = "suspended";
        string binding = await host.NativeContextAsync("ios");

        // The begin names no subject, so it is the same for every caller.
        JsonElement options = await ValueAsync(
            await host.SendAsync(
                Identity + "/passkey-login/native/begin",
                new { },
                binding
            )
        );
        object assertion = PasskeyLogin(options, device);
        using HttpResponseMessage blocked = await host.SendAsync(
            Identity + "/passkey-login/native/complete",
            assertion,
            binding
        );
        string body = await blocked.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.Forbidden, blocked.StatusCode);
        using (var json = JsonDocument.Parse(body))
        {
            JsonElement error = json.RootElement.GetProperty("error");
            Assert.Equal(
                "Authentication.AccountBlocked",
                error.GetProperty("code").GetString()
            );
            Assert.Equal("suspended", error.GetProperty("reason").GetString());
        }
        // No proof was minted and the assertion is spent: replayed, it
        // starts nothing.
        using HttpResponseMessage replayed = await host.SendAsync(
            Identity + "/passkey-login/native/complete",
            assertion,
            binding
        );
        Assert.False(replayed.IsSuccessStatusCode);
        Assert.Equal(before, hook.Logins.Count);
        Assert.Equal(1, await LoginBlockedAuditsAsync(host));

        // Unblocked, the same passkey signs in and the hook runs.
        resolver.Blocked = null;
        JsonElement fresh = await ValueAsync(
            await host.SendAsync(
                Identity + "/passkey-login/native/begin",
                new { },
                binding
            )
        );
        await ValueAsync(
            await host.SendAsync(
                Identity + "/passkey-login/native/complete",
                PasskeyLogin(fresh, device),
                binding
            )
        );
        Assert.Equal(before + 1, hook.Logins.Count);
    }

    [Fact]
    public async Task PasskeyLoginFailsWhenTheResolverNamesAnotherSubject()
    {
        await using var host = new HttpFixture();
        var hook = new EmailLinkLoginTests.RecordingHook();
        await StartIdentityAsync(host, Admitted(host), more: services =>
        {
            services.AddSingleton<IAuthenticationAccountResolver>(
                new ForeignResolver(
                    new("cloud", TestUserIds.Of("someone-else"))
                )
            );
            services.AddSingleton<IPostLoginHook>(hook);
        });
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            await Caller.LoginAsync(host, SessionProfile.Native),
            device
        );
        int before = hook.Logins.Count;
        string binding = await host.NativeContextAsync("ios");
        JsonElement options = await ValueAsync(
            await host.SendAsync(
                Identity + "/passkey-login/native/begin",
                new { },
                binding
            )
        );

        // A resolver fault, never an active subject.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.SendAsync(
                Identity + "/passkey-login/native/complete",
                PasskeyLogin(options, device),
                binding
            )
        );
        Assert.Equal(before, hook.Logins.Count);
        Assert.Equal(0, await LoginBlockedAuditsAsync(host));
    }

    [Fact]
    public async Task PasskeyLoginRefusesAResolverOverridingOnlyResolveLoginAsync()
    {
        await using var host = new HttpFixture();
        var hook = new EmailLinkLoginTests.RecordingHook();
        await StartIdentityAsync(host, Admitted(host), more: services =>
        {
            // A factory hides the type from the start check (0.29.0), so
            // the first use still refuses it.
            services.AddSingleton<IAuthenticationAccountResolver>(
                _ => new LoginOnlyResolver()
            );
            services.AddSingleton<IPostLoginHook>(hook);
        });
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            await Caller.LoginAsync(host, SessionProfile.Native),
            device
        );
        int before = hook.Logins.Count;
        string binding = await host.NativeContextAsync("ios");
        JsonElement options = await ValueAsync(
            await host.SendAsync(
                Identity + "/passkey-login/native/begin",
                new { },
                binding
            )
        );

        // Refused before the default ResolveSubjectAsync could answer Active.
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.SendAsync(
                    Identity + "/passkey-login/native/complete",
                    PasskeyLogin(options, device),
                    binding
                )
            );
        Assert.Contains("ResolveLoginAsync", error.Message);
        Assert.Contains("ResolveSubjectAsync", error.Message);
        Assert.Equal(before, hook.Logins.Count);
    }

    [Fact]
    public async Task PasskeyLoginOfABlockedSubjectNeedingMoreAnswersAsForAnActiveOne()
    {
        await using var host = new HttpFixture();
        var downgrade = new VerificationSwitch();
        var resolver = new BlockingResolver(host.State.Base.Subject);
        var hook = new EmailLinkLoginTests.RecordingHook();
        await StartIdentityAsync(host, Admitted(host), more: services =>
        {
            services.RemoveAll<IPasskeyVerifier>();
            services.AddScoped<IPasskeyVerifier>(
                provider => new DowngradingVerifier(
                    ActivatorUtilities.CreateInstance<NativePasskeyVerifier>(
                        provider
                    ),
                    downgrade
                )
            );
            services.AddSingleton<IAuthenticationAccountResolver>(resolver);
            services.AddSingleton<IPostLoginHook>(hook);
        });
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            await Caller.LoginAsync(host, SessionProfile.Native),
            device
        );
        int before = hook.Logins.Count;
        downgrade.On = true;
        string binding = await host.NativeContextAsync("ios");
        List<string> bodies = [];

        // Without user verification the passkey is not enough for a subject
        // with factors, and discoverable login has no further step: active
        // and blocked get the same answer, and the block stays hidden.
        foreach (string? reason in new[] { null, "suspended" })
        {
            resolver.Blocked = reason;
            JsonElement options = await ValueAsync(
                await host.SendAsync(
                    Identity + "/passkey-login/native/begin",
                    new { },
                    binding
                )
            );
            using HttpResponseMessage response = await host.SendAsync(
                Identity + "/passkey-login/native/complete",
                PasskeyLogin(options, device),
                binding
            );
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            // The envelope less its per-request trace id.
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            bodies.Add(json.RootElement.GetProperty("error").GetRawText());
        }

        Assert.Equal(bodies[0], bodies[1]);
        Assert.Contains("Authentication.AssuranceInsufficient", bodies[1]);
        Assert.Equal(before, hook.Logins.Count);
        Assert.Equal(0, await LoginBlockedAuditsAsync(host));
    }

    [Fact]
    public async Task PasskeyLoginIsLimitedPerNetworkAndNeedsTheMethod()
    {
        await using (var host = new HttpFixture())
        {
            await StartIdentityAsync(host, Admitted(host), options =>
                options.PasskeyLoginNetworkLimit = new(
                    TimeSpan.FromMinutes(1),
                    2
                )
            );
            string binding = await host.NativeContextAsync("ios");
            // A rejected client spends no attempt.
            for (int attempt = 0; attempt < 3; attempt++)
            {
                Assert.Equal(
                    "Authentication.ClientRejected",
                    await EnvelopeAsync(
                        await host.SendAsync(
                            Identity + "/passkey-login/native/begin",
                            new { },
                            "not-a-binding"
                        ),
                        HttpStatusCode.Forbidden
                    )
                );
            }
            for (int attempt = 0; attempt < 2; attempt++)
            {
                await ValueAsync(
                    await host.SendAsync(
                        Identity + "/passkey-login/native/begin",
                        new { },
                        binding
                    )
                );
            }
            using HttpResponseMessage limited = await host.SendAsync(
                Identity + "/passkey-login/native/begin",
                new { },
                binding
            );
            Assert.NotNull(limited.Headers.RetryAfter);
            Assert.Equal(
                "Authentication.AttemptsExceeded",
                await EnvelopeAsync(limited, HttpStatusCode.TooManyRequests)
            );
        }

        await using (var host = new HttpFixture())
        {
            await StartIdentityAsync(host, Admitted(host), options =>
                options.LoginMethods = LoginMethods.Password
            );
            Assert.Equal(
                "Authentication.MethodUnavailable",
                await EnvelopeAsync(
                    await host.SendAsync(
                        Identity + "/passkey-login/native/begin",
                        new { },
                        await host.NativeContextAsync("ios")
                    ),
                    HttpStatusCode.Forbidden
                )
            );
        }
    }

    [Fact]
    public async Task PasskeyStepUpIssuesAPhishingResistantProof()
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host));
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Browser);
        await EnrollPasskeyAsync(caller, device);
        JsonElement options = await ValueAsync(
            await caller.SendAsync(Identity + "/step-up/passkey", new { })
        );
        using var credential = JsonDocument.Parse(
            device.Assert(options.GetProperty("publicKey").GetRawText())
        );
        JsonElement proof = await ValueAsync(
            await caller.SendAsync(
                Identity + "/step-up/passkey/complete",
                new
                {
                    challengeId = options
                        .GetProperty("challengeId")
                        .GetString(),
                    credential = credential.RootElement.Clone(),
                }
            )
        );
        Assert.Equal(
            "phishingResistant",
            proof.GetProperty("assurance").GetString()
        );
        Assert.Equal(
            10,
            (
                await ValueAsync(
                    await caller.SendAsync(
                        Identity + "/factors/recovery-codes",
                        new { },
                        (StepUpHeader, proof.GetProperty("proof").GetString()!)
                    )
                )
            )
                .GetProperty("codes")
                .GetArrayLength()
        );
    }

    [Fact]
    public async Task PasskeyLoginAtTheSessionLimitIsAConflict()
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host), more: services =>
            services.Configure<InteractiveSessionOptions>(options =>
                options.MaximumSessions = 1
            )
        );
        using var device = new PasskeyTests.SoftwareAuthenticator(
            "https://example.test"
        );
        await EnrollPasskeyAsync(
            await Caller.LoginAsync(host, SessionProfile.Native),
            device
        );
        string binding = await host.NativeContextAsync("ios");
        JsonElement options = await ValueAsync(
            await host.SendAsync(
                Identity + "/passkey-login/native/begin",
                new { },
                binding
            )
        );
        Assert.Equal(
            "Authentication.SessionLimit",
            await EnvelopeAsync(
                await host.SendAsync(
                    Identity + "/passkey-login/native/complete",
                    PasskeyLogin(options, device),
                    binding
                ),
                HttpStatusCode.Conflict
            )
        );
    }

    [Fact]
    public async Task AuthenticationStateReportsTenantsProvidersAndProduct()
    {
        await using var host = new HttpFixture();
        using var product = JsonDocument.Parse("""{"plan":"pro"}""");
        AuthenticationSubject subject = host.State.Base.Subject;
        var facts = new StateFacts(
            new AuthenticationFacts(new(subject, []))
            {
                Tenants =
                [
                    .. Enumerable
                        .Range(0, 101)
                        .Select(index => new AuthenticationTenantFacts(
                            "t" + index,
                            []
                        )
                        {
                            Mfa =
                                index == 1
                                    ? TenantMfaMode.RequiredForEveryone
                                    : TenantMfaMode.Optional,
                        }),
                ],
                Product = product.RootElement.Clone(),
            }
        );
        await StartIdentityAsync(host, facts, more: services =>
        {
            services.AddSingleton<IReauthenticationProviderCatalog>(
                new Catalog(["corp", "other"])
            );
#pragma warning disable CS0618 // the 0.25 port stays supported until 0.28
            services.AddSingleton<IExternalAccountLinks>(
                new Links(["legacy", "corp"])
            );
#pragma warning restore CS0618
        });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        JsonElement state = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        Assert.Equal("version", state.EnumerateObject().First().Name);
        Assert.Equal(100, state.GetProperty("tenants").GetArrayLength());
        Assert.True(state.GetProperty("tenantsTruncated").GetBoolean());
        JsonElement strict = state.GetProperty("tenants")[1];
        Assert.Equal("t1", strict.GetProperty("tenantId").GetString());
        Assert.True(strict.GetProperty("setupRequired").GetBoolean());
        Assert.False(strict.GetProperty("compliant").GetBoolean());
        Assert.Equal(
            ["corp"],
            Strings(
                state.GetProperty("reauthentication").GetProperty("providers")
            )
        );
        Assert.False(
            state
                .GetProperty("reauthentication")
                .GetProperty("password")
                .GetBoolean()
        );
        Assert.Equal(
            "pro",
            state.GetProperty("product").GetProperty("plan").GetString()
        );
        Assert.False(state.GetProperty("degradedRecovery").GetBoolean());

        JsonElement one = await ValueAsync(
            await caller.SendAsync(Identity + "/state?tenantId=t1")
        );
        Assert.Equal(
            "t1",
            Assert
                .Single(one.GetProperty("tenants").EnumerateArray())
                .GetProperty("tenantId")
                .GetString()
        );
        Assert.False(one.GetProperty("tenantsTruncated").GetBoolean());
        Assert.Equal(
            100,
            (
                await ValueAsync(
                    await caller.SendAsync(Identity + "/state?tenantId=")
                )
            )
                .GetProperty("tenants")
                .GetArrayLength()
        );
        Assert.Equal(
            "Authentication.AccessDenied",
            await EnvelopeAsync(
                await caller.SendAsync(Identity + "/state?tenantId=missing"),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StateListsProvidersFromOnlyTheLoginProviderLinksPort(
        bool passwords
    )
    {
        Assert.Equal(
            ["corp"],
            await StateProvidersAsync(passwords, before: services =>
                services.AddSingleton<ILoginProviderLinks>(
                    new LoginLinks(["legacy", "corp"])
                )
            )
        );
    }

    [Fact]
    public async Task StateListsProvidersFromTheOldPortRegisteredBeforeOrAfterIdentity()
    {
#pragma warning disable CS0618 // the 0.25 port stays supported until 0.28
        Assert.Equal(
            ["corp"],
            await StateProvidersAsync(true, before: services =>
                services.AddSingleton<IExternalAccountLinks>(
                    new Links(["legacy", "corp"])
                )
            )
        );
        Assert.Equal(
            ["corp"],
            await StateProvidersAsync(true, after: services =>
                services.AddSingleton<IExternalAccountLinks>(
                    new Links(["legacy", "corp"])
                )
            )
        );
#pragma warning restore CS0618
    }

    [Fact]
    public async Task StateUsesTheLoginProviderLinksPortWhenBothPortsAreRegistered()
    {
        Assert.Equal(
            ["other"],
            await StateProvidersAsync(true, before: services =>
            {
#pragma warning disable CS0618 // the 0.25 port stays supported until 0.28
                services.AddSingleton<IExternalAccountLinks>(
                    new Links(["corp"])
                );
#pragma warning restore CS0618
                services.AddSingleton<ILoginProviderLinks>(
                    new LoginLinks(["other"])
                );
            })
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task UnlinkingKeepsTheLastLoginMethodWithoutAPasswordOrPasskey(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        var links = new UnlinkLinks(["corp", "other"]);
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services => services.AddSingleton<ILoginProviderLinks>(links),
            map: app => app.MapTasselliLoginProviders()
        );
        Caller caller = await Caller.LoginAsync(host, profile);

        using (
            HttpResponseMessage first = await caller.DeleteAsync(
                Identity + "/login-providers/corp"
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        }
        // No password and no passkey: the port refuses the last link.
        Assert.Equal(
            "Authentication.LastLoginMethod",
            await EnvelopeAsync(
                await caller.DeleteAsync(Identity + "/login-providers/other"),
                HttpStatusCode.Conflict
            )
        );
        Assert.Equal([true, true], links.KeepAtLeastOne);
        Assert.Equal(["other"], links.Linked);
        Assert.All(links.Actors, actor =>
            Assert.Equal(
                AuthenticationRules.SubjectKey(host.State.Base.Subject),
                actor
            )
        );
    }

    [Fact]
    public async Task TwoConcurrentUnlinksOfTheLastTwoLinksLeaveOne()
    {
        await using var host = new HttpFixture();
        var links = new UnlinkLinks(["corp", "other"]);
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services => services.AddSingleton<ILoginProviderLinks>(links),
            map: app => app.MapTasselliLoginProviders()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        HttpResponseMessage[] responses = await Task.WhenAll(
            caller.DeleteAsync(Identity + "/login-providers/corp"),
            caller.DeleteAsync(Identity + "/login-providers/other")
        );

        try
        {
            Assert.Equal(
                [HttpStatusCode.NoContent, HttpStatusCode.Conflict],
                responses.Select(response => response.StatusCode).Order()
            );
            Assert.Equal([true, true], links.KeepAtLeastOne);
            Assert.Single(links.Linked);
        }
        finally
        {
            foreach (HttpResponseMessage response in responses)
            {
                response.Dispose();
            }
        }
    }

    [Fact]
    public async Task UnlinkingFromABrowserNeedsTheSessionCsrf()
    {
        await using var host = new HttpFixture();
        var links = new UnlinkLinks(["corp", "other"]);
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services => services.AddSingleton<ILoginProviderLinks>(links),
            map: app => app.MapTasselliLoginProviders()
        );
        var browser = new Browser(host);
        await browser.BeginAsync();
        await browser.JsonAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = await browser.PrimaryProofAsync(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );

        Assert.Equal(
            "Authentication.InvalidSession",
            await EnvelopeAsync(
                await browser.SendAsync(
                    Identity + "/login-providers/corp",
                    csrf: false,
                    method: HttpMethod.Delete
                ),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Empty(links.KeepAtLeastOne);
        Assert.Equal(["corp", "other"], links.Linked);
    }

    [Fact]
    public async Task UnlinkingTheLastLinkWithAPasswordAnswers204()
    {
        await using var host = new HttpFixture();
        var passwords = new MemoryPasswords();
        passwords.Set(host.State.Base.Subject, StoredPassword);
        var links = new UnlinkLinks(["corp"]);
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services =>
            {
                services.AddSingleton<IPasswordCredentialStore>(passwords);
                services.AddSingleton<ILoginProviderLinks>(links);
            },
            map: app => app.MapTasselliLoginProviders()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        using HttpResponseMessage response = await caller.DeleteAsync(
            Identity + "/login-providers/corp"
        );

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal([false], links.KeepAtLeastOne);
        Assert.Empty(links.Linked);
    }

    [Fact]
    public async Task UnlinkingNeedsACurrentStepUp()
    {
        await using var host = new HttpFixture();
        var links = new UnlinkLinks(["corp", "other"]);
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services => services.AddSingleton<ILoginProviderLinks>(links),
            map: app => app.MapTasselliLoginProviders()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        await caller.RefreshAsync();

        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await EnvelopeAsync(
                await caller.DeleteAsync(Identity + "/login-providers/corp"),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Empty(links.KeepAtLeastOne);
    }

    [Fact]
    public async Task MapTasselliLoginProvidersNeedsTheNewPort()
    {
        await using var host = new HttpFixture();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                StartIdentityAsync(
                    host,
                    Admitted(host),
                    more: services =>
                    {
#pragma warning disable CS0618 // the 0.25 port stays supported until 0.28
                        services.AddSingleton<IExternalAccountLinks>(
                            new Links(["corp"])
                        );
#pragma warning restore CS0618
                    },
                    map: app => app.MapTasselliLoginProviders()
                )
            );
        Assert.Contains("ILoginProviderLinks", error.Message);
    }

    [Fact]
    public void TheZeroTwentyFiveStateServiceConstructorStillExists()
    {
#pragma warning disable CS0618 // the 0.25 port stays supported until 0.28
        Assert.NotNull(
            typeof(AuthenticationStateService).GetConstructor([
                typeof(IAuthenticationFactsSource),
                typeof(AuthenticationPolicyEvaluator),
                typeof(PasswordCredentialService),
                typeof(IReauthenticationProviderCatalog),
                typeof(IExternalAccountLinks),
            ])
        );
#pragma warning restore CS0618
    }

    [Fact]
    public async Task PasswordPolicyRouteIsAnonymousAndOnlyMappedByPasswordRoutes()
    {
        await using var plain = new HttpFixture();
        await StartIdentityAsync(plain, Admitted(plain));
        // MapTasselliIdentity alone maps none of the 0.26 routes.
        foreach (
            (string path, object? body) in new (string, object?)[]
            {
                (Identity + "/password-policy", null),
                (Identity + "/password", new { }),
                (Identity + "/login/browser/password", new { }),
                (Identity + "/password-reset/browser/request", new { }),
            }
        )
        {
            using HttpResponseMessage absent = await plain.SendAsync(
                path,
                body
            );
            Assert.Equal(HttpStatusCode.NotFound, absent.StatusCode);
        }

        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host), map: app =>
            app.MapTasselliPasswordRoutes()
        );
        using HttpResponseMessage response = await host.SendAsync(
            Identity + "/password-policy"
        );
        Assert.Contains("Origin", Header(response, "Vary"));
        JsonElement value = await ValueAsync(response);
        Assert.Equal(
            [
                "maximumLength",
                "minimumCharacterClasses",
                "minimumLength",
                "minimumLengthWithSecondFactor",
            ],
            value
                .EnumerateObject()
                .Select(member => member.Name)
                .Order(StringComparer.Ordinal)
        );
        Assert.Equal(12, value.GetProperty("minimumLength").GetInt32());
        Assert.Equal(128, value.GetProperty("maximumLength").GetInt32());
        Assert.Equal(
            0,
            value.GetProperty("minimumCharacterClasses").GetInt32()
        );
        Assert.Equal(
            8,
            value.GetProperty("minimumLengthWithSecondFactor").GetInt32()
        );
    }

    [Theory]
    [InlineData(10, 10)]
    [InlineData(16, 12)]
    public async Task PasswordPolicyRouteReportsTheMinimumWithASecondFactor(
        int configured,
        int reported
    )
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(
            host,
            Admitted(host),
            options =>
            {
                options.Password.MinimumLengthWithSecondFactor = configured;
                options.Mfa.AllowedFactors =
                    StrongAuthenticationMethods.Passkey;
            },
            map: app => app.MapTasselliPasswordRoutes()
        );

        JsonElement value = await ValueAsync(
            await host.SendAsync(Identity + "/password-policy")
        );

        Assert.Equal(12, value.GetProperty("minimumLength").GetInt32());
        Assert.Equal(
            reported,
            value.GetProperty("minimumLengthWithSecondFactor").GetInt32()
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task StateReportsThePasswordMembersOnlyWithPasswordsAndTheAllowedFactors(
        bool passwords
    )
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(
            host,
            Admitted(host),
            options =>
            {
                options.Password.MinimumCharacterClasses = 2;
                options.Mfa.AllowedFactors =
                    StrongAuthenticationMethods.Passkey;
            },
            passwords: passwords
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        JsonElement state = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );

        Assert.Equal(
            ["passkey"],
            Strings(state.GetProperty("mfa").GetProperty("allowedFactors"))
        );
        if (!passwords)
        {
            Assert.False(state.TryGetProperty("password", out _));
            return;
        }
        JsonElement password = state.GetProperty("password");
        Assert.False(password.GetProperty("changeRequired").GetBoolean());
        JsonElement policy = password.GetProperty("policy");
        Assert.Equal(12, policy.GetProperty("minimumLength").GetInt32());
        Assert.Equal(128, policy.GetProperty("maximumLength").GetInt32());
        Assert.Equal(
            2,
            policy.GetProperty("minimumCharacterClasses").GetInt32()
        );
    }

    [Fact]
    public async Task StateAllowsBothFactorKindsByDefault()
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host));
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);

        JsonElement state = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );

        Assert.Equal(
            ["totp", "passkey"],
            Strings(state.GetProperty("mfa").GetProperty("allowedFactors"))
        );
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ARejectedPasswordIs422WithTheFieldAndTheReason(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        var passwords = new MemoryPasswords();
        passwords.Set(host.State.Base.Subject, StoredPassword);
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services =>
                services.AddSingleton<IPasswordCredentialStore>(passwords),
            map: app => app.MapTasselliPasswordRoutes()
        );
        Caller caller = await Caller.LoginAsync(host, profile);

        async Task<JsonElement> ChangeAsync(string newPassword)
        {
            using HttpResponseMessage response = await caller.SendAsync(
                Identity + "/password",
                new { currentPassword = StoredPassword, newPassword }
            );
            Assert.Equal(
                HttpStatusCode.UnprocessableEntity,
                response.StatusCode
            );
            using var json = JsonDocument.Parse(
                await response.Content.ReadAsStringAsync()
            );
            return json.RootElement.GetProperty("error").Clone();
        }

        JsonElement tooShort = await ChangeAsync("short");
        Assert.Equal(
            "Authentication.PasswordPolicy",
            tooShort.GetProperty("code").GetString()
        );
        Assert.Equal("newPassword", tooShort.GetProperty("field").GetString());
        Assert.Equal(
            "The password is too short.",
            tooShort.GetProperty("description").GetString()
        );
        Assert.True(
            !tooShort.TryGetProperty("max", out JsonElement none)
                || none.ValueKind == JsonValueKind.Null
        );
        JsonElement tooLong = await ChangeAsync(new string('x', 200));
        Assert.Equal(128, tooLong.GetProperty("max").GetInt32());
        Assert.Equal(
            "The password is too long.",
            tooLong.GetProperty("description").GetString()
        );
    }

    [Fact]
    public async Task TheExceptionHandlerKeepsTheZeroTwentyFiveBodyForPasswordPolicy()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        await using WebApplication app = builder.Build();
        app.UseTasselliExceptionHandler();
        app.MapGet("/policy", IResult () =>
            throw new StrongAuthenticationException(
                "Authentication.PasswordPolicy"
            )
        );
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();

        using HttpResponseMessage response = await client.GetAsync("/policy");

        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        JsonElement error = json.RootElement.GetProperty("error");
        Assert.Equal(
            "Authentication.PasswordPolicy",
            error.GetProperty("code").GetString()
        );
        Assert.False(error.TryGetProperty("field", out _));
        Assert.False(error.TryGetProperty("max", out _));
    }

    [Theory]
    [InlineData(SessionProfile.Browser, StrongAuthenticationMethods.Passkey)]
    [InlineData(SessionProfile.Native, StrongAuthenticationMethods.Totp)]
    public async Task EnrollingAKindOutsideAllowedFactorsIs403(
        SessionProfile profile,
        StrongAuthenticationMethods allowed
    )
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(host, Admitted(host), options =>
            options.Mfa.AllowedFactors = allowed
        );
        Caller caller = await Caller.LoginAsync(host, profile);
        bool totpAllowed = allowed == StrongAuthenticationMethods.Totp;
        string refused = totpAllowed
            ? "/factors/passkeys/enrollment"
            : "/factors/totp/enrollment";
        string admitted = totpAllowed
            ? "/factors/totp/enrollment"
            : "/factors/passkeys/enrollment";

        Assert.Equal(
            "Authentication.MethodUnavailable",
            await EnvelopeAsync(
                await caller.SendAsync(
                    Identity + refused,
                    totpAllowed ? new { } : new { name = "Phone" }
                ),
                HttpStatusCode.Forbidden
            )
        );
        await ValueAsync(
            await caller.SendAsync(
                Identity + admitted,
                totpAllowed ? new { name = "Phone" } : new { }
            )
        );
    }

    [Fact]
    public async Task IdentityRoutesDeclareTheirRequirements()
    {
        await using (var host = new HttpFixture())
        {
            await StartIdentityAsync(host, Admitted(host));
            RouteEndpoint[] routes = IdentityRoutes(host);
            Assert.Equal(
                [
                    "DELETE /auth/identity/factors/{factorId}",
                    "GET /auth/identity/factors",
                    "GET /auth/identity/state",
                    "POST /auth/identity/factors/passkeys/enrollment",
                    "POST /auth/identity/factors/passkeys/enrollment/complete",
                    "POST /auth/identity/factors/recovery-codes",
                    "POST /auth/identity/factors/totp/enrollment",
                    "POST /auth/identity/factors/totp/enrollment/complete",
                    "POST /auth/identity/passkey-login/browser/begin",
                    "POST /auth/identity/passkey-login/browser/complete",
                    "POST /auth/identity/passkey-login/native/begin",
                    "POST /auth/identity/passkey-login/native/complete",
                    "POST /auth/identity/reauthentication/password",
                    "POST /auth/identity/step-up/passkey",
                    "POST /auth/identity/step-up/passkey/complete",
                    "POST /auth/identity/step-up/totp",
                    "POST /auth/identity/step-up/totp/complete",
                ],
                routes.Select(Describe).Order(StringComparer.Ordinal)
            );
            Assert.All(routes, route =>
                Assert.NotNull(
                    route.Metadata.GetMetadata<TasselliDenialMetadata>()
                )
            );
            Assert.Equal(
                [
                    "/auth/identity/factors",
                    "/auth/identity/factors/passkeys/enrollment",
                    "/auth/identity/factors/passkeys/enrollment/complete",
                    "/auth/identity/factors/recovery-codes",
                    "/auth/identity/factors/totp/enrollment",
                    "/auth/identity/factors/totp/enrollment/complete",
                    "/auth/identity/reauthentication/password",
                    "/auth/identity/state",
                    "/auth/identity/step-up/passkey",
                    "/auth/identity/step-up/passkey/complete",
                    "/auth/identity/step-up/totp",
                    "/auth/identity/step-up/totp/complete",
                ],
                routes
                    .Where(route =>
                        route.Metadata.GetMetadata<IAllowRestrictedSessionMetadata>()
                            is not null
                    )
                    .Select(route => route.RoutePattern.RawText!)
                    .Order(StringComparer.Ordinal)
            );
            // Only /state admits every kind; step-up admits the setup kinds
            // and the credential-repair routes also PasswordChangeRequired.
            Assert.All(
                routes.Where(route =>
                    route.Metadata.GetMetadata<IAllowRestrictedSessionMetadata>()
                        is not null
                    && route.RoutePattern.RawText != Identity + "/state"
                ),
                route =>
                    Assert.Equal(
                        route.RoutePattern.RawText!.StartsWith(
                            Identity + "/step-up/",
                            StringComparison.Ordinal
                        )
                            ?
                            [
                                SessionRestrictionKind.SetupRequired,
                                SessionRestrictionKind.EnrollmentOnly,
                            ]
                            :
                            [
                                SessionRestrictionKind.SetupRequired,
                                SessionRestrictionKind.EnrollmentOnly,
                                SessionRestrictionKind.PasswordChangeRequired,
                            ],
                        route
                            .Metadata.GetMetadata<IAllowRestrictedSessionMetadata>()!
                            .Kinds
                    )
            );
            Assert.Equal(
                [
                    "/auth/identity/factors/passkeys/enrollment",
                    "/auth/identity/factors/passkeys/enrollment/complete",
                    "/auth/identity/factors/recovery-codes",
                    "/auth/identity/factors/totp/enrollment",
                    "/auth/identity/factors/totp/enrollment/complete",
                    "/auth/identity/factors/{factorId}",
                ],
                routes
                    .Where(route =>
                        route.Metadata.GetMetadata<TasselliAssuranceMetadata>()
                            is not null
                    )
                    .Select(route => route.RoutePattern.RawText!)
                    .Order(StringComparer.Ordinal)
            );
        }

        await using (var host = new HttpFixture())
        {
            var stored = new MemoryPasswords();
            stored.Set(host.State.Base.Subject, StoredPassword);
            await StartIdentityAsync(
                host,
                Admitted(host),
                more: services =>
                    services.AddSingleton<IPasswordCredentialStore>(stored),
                passwords: false
            );
            Assert.DoesNotContain(IdentityRoutes(host), route =>
                route.RoutePattern.RawText
                == Identity + "/reauthentication/password"
            );
            // A stored password is not offered without the password routes.
            Caller caller = await Caller.LoginAsync(
                host,
                SessionProfile.Native
            );
            JsonElement state = await ValueAsync(
                await caller.SendAsync(Identity + "/state")
            );
            Assert.False(
                state
                    .GetProperty("factors")
                    .GetProperty("password")
                    .GetBoolean()
            );
            Assert.False(
                state
                    .GetProperty("reauthentication")
                    .GetProperty("password")
                    .GetBoolean()
            );
        }

        await using (var host = new HttpFixture())
        {
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    host.StartAsync(map: app => app.MapTasselliIdentity())
                );
            Assert.Contains("AddTasselliIdentity", error.Message);
        }
    }

    [Fact]
    public async Task IdentityRouteOptionsSetTheRestrictionKindsEachRouteAdmits()
    {
        const string Custom = "/custom/identity";
        await using (var host = new HttpFixture())
        {
            var facts = new IdentityFactsSource();
            facts.Principals[host.State.Base.Subject] = new(
                host.State.Base.Subject,
                []
            )
            {
                Restriction = new(
                    SessionRestrictionKind.EnrollmentOnly,
                    TimeSpan.FromHours(1)
                ),
            };
            await StartIdentityAsync(host, facts, map: app =>
            {
                app.MapTasselliIdentity(
                    routes =>
                    {
                        routes.RepairKinds =
                        [
                            SessionRestrictionKind.PasswordChangeRequired,
                            SessionRestrictionKind.SetupRequired,
                        ];
                        routes.SetupKinds = [];
                    },
                    Custom
                );
                app.MapTasselliPasswordRoutes(
                    routes =>
                        routes.RepairKinds = [
                            SessionRestrictionKind.PasswordChangeRequired,
                        ],
                    Custom
                );
            });
            RouteEndpoint[] routes =
            [
                .. host
                    .App.Services.GetRequiredService<EndpointDataSource>()
                    .Endpoints.OfType<RouteEndpoint>()
                    .Where(route =>
                        route.RoutePattern.RawText?.StartsWith(
                            Custom,
                            StringComparison.Ordinal
                        ) == true
                    ),
            ];
            IReadOnlyList<SessionRestrictionKind>? Kinds(string path) =>
                routes
                    .Single(route =>
                        route.RoutePattern.RawText == Custom + path
                    )
                    .Metadata.GetMetadata<IAllowRestrictedSessionMetadata>()
                    ?.Kinds;
            Assert.Empty(Kinds("/state")!);
            foreach (
                string path in new[]
                {
                    "/reauthentication/password",
                    "/factors",
                    "/factors/totp/enrollment",
                    "/factors/recovery-codes",
                }
            )
            {
                Assert.Equal(
                    [
                        SessionRestrictionKind.PasswordChangeRequired,
                        SessionRestrictionKind.SetupRequired,
                    ],
                    Kinds(path)
                );
            }
            // An empty set admits no restricted session, unlike
            // AllowRestrictedSession() with no kinds: refused below.
            Assert.Empty(Kinds("/step-up/totp")!);
            Assert.Empty(Kinds("/step-up/passkey/complete")!);
            Assert.Equal(
                [SessionRestrictionKind.PasswordChangeRequired],
                Kinds("/password")
            );

            Caller caller = await Caller.LoginAsync(
                host,
                SessionProfile.Native
            );
            await ValueAsync(await caller.SendAsync(Identity + "/factors"));
            await ValueAsync(await caller.SendAsync(Custom + "/state"));
            foreach (
                (string path, object? body) in new (string, object?)[]
                {
                    ("/factors", null),
                    ("/step-up/totp", new { }),
                }
            )
            {
                using HttpResponseMessage refused = await caller.SendAsync(
                    Custom + path,
                    body
                );
                Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
                Assert.Contains(
                    "Authentication.SessionRestricted",
                    await refused.Content.ReadAsStringAsync(),
                    StringComparison.Ordinal
                );
            }
        }

        foreach (
            Action<TasselliIdentityRouteOptions> configure in new Action<TasselliIdentityRouteOptions>[]
            {
                routes => routes.RepairKinds = [(SessionRestrictionKind)99],
                routes => routes.SetupKinds = [0],
            }
        )
        {
            await using var host = new HttpFixture();
            ArgumentOutOfRangeException error =
                await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                    StartIdentityAsync(host, Admitted(host), map: app =>
                        app.MapTasselliIdentity(configure, Custom)
                    )
                );
            Assert.Contains(
                "TasselliIdentityRouteOptions.",
                error.Message,
                StringComparison.Ordinal
            );
        }

        await using (var host = new HttpFixture())
        {
            await Assert.ThrowsAsync<ArgumentException>(() =>
                StartIdentityAsync(host, Admitted(host), map: app =>
                    app.MapTasselliPasswordRoutes(
                        routes => routes.RepairKinds = null!,
                        Custom
                    )
                )
            );
        }
    }

    [Fact]
    public async Task AnEmptyRouteSetRefusesUnderAnOuterRestrictedSessionOptIn()
    {
        await using var host = new HttpFixture();
        var facts = new IdentityFactsSource();
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = new(
                SessionRestrictionKind.EnrollmentOnly,
                TimeSpan.FromHours(1)
            ),
        };
        await StartIdentityAsync(host, facts, map: app => app.MapGroup("/outer")
                .AllowRestrictedSession()
                .MapTasselliIdentity(
                    routes =>
                    {
                        routes.RepairKinds = [];
                        routes.SetupKinds = [];
                    },
                    "/identity"
                ));
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        await ValueAsync(await caller.SendAsync("/outer/identity/state"));
        await ValueAsync(await caller.SendAsync(Identity + "/factors"));
        foreach (
            (string path, object? body) in new (string, object?)[]
            {
                ("/factors", null),
                ("/step-up/totp", new { }),
            }
        )
        {
            using HttpResponseMessage refused = await caller.SendAsync(
                "/outer/identity" + path,
                body
            );
            Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
            Assert.Contains(
                "Authentication.SessionRestricted",
                await refused.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task AWidenedRouteSetAdmitsAKindOutsideTheDefaults()
    {
        await using var host = new HttpFixture();
        var facts = new IdentityFactsSource();
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        )
        {
            Restriction = new(
                SessionRestrictionKind.PasswordChangeRequired,
                TimeSpan.FromHours(1)
            ),
        };
        await StartIdentityAsync(host, facts, map: app =>
            app.MapTasselliIdentity(
                routes =>
                    routes.SetupKinds = [
                        SessionRestrictionKind.PasswordChangeRequired,
                    ],
                "/wide/identity"
            )
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        using (
            HttpResponseMessage refused = await caller.SendAsync(
                Identity + "/step-up/totp",
                new { }
            )
        )
        {
            Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
            Assert.Contains(
                "Authentication.SessionRestricted",
                await refused.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
        }
        // The repair routes admit PasswordChangeRequired by default, so the
        // session enrolls TOTP there and then steps up on the widened route.
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        await ValueAsync(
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
        JsonElement challenge = await ValueAsync(
            await caller.SendAsync("/wide/identity/step-up/totp", new { })
        );
        Assert.False(
            string.IsNullOrEmpty(
                challenge.GetProperty("challengeId").GetString()
            )
        );
    }

    [Fact]
    public async Task IdentityCorsAllowsTheStepUpHeaderPerOriginKind()
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services =>
                services.AddSingleton<ICorsPolicyProvider, HostCorsProvider>(),
            map: app =>
                app.MapGet("/host-cors", () => "host")
                    .RequireCors(HostCorsProvider.Name)
        );
        using HttpResponseMessage browser = await PreflightAsync(
            host,
            "https://example.test",
            "content-type,x-session-csrf,x-tasselli-step-up"
        );
        Assert.Equal(
            "https://example.test",
            Header(browser, "Access-Control-Allow-Origin")
        );
        Assert.Equal(
            "true",
            Header(browser, "Access-Control-Allow-Credentials")
        );
        Assert.Contains(
            "x-tasselli-step-up",
            Header(browser, "Access-Control-Allow-Headers"),
            StringComparison.OrdinalIgnoreCase
        );
        Assert.Contains("Origin", Header(browser, "Vary"));

        using HttpResponseMessage native = await PreflightAsync(
            host,
            "capacitor://localhost",
            "authorization,x-session-binding,x-tasselli-step-up"
        );
        Assert.Equal(
            "capacitor://localhost",
            Header(native, "Access-Control-Allow-Origin")
        );
        Assert.Null(Header(native, "Access-Control-Allow-Credentials"));

        using HttpResponseMessage unknown = await PreflightAsync(
            host,
            "https://attacker.test",
            "x-tasselli-step-up"
        );
        Assert.Null(Header(unknown, "Access-Control-Allow-Origin"));
        Assert.Contains("Origin", Header(unknown, "Vary"));

        using HttpResponseMessage legacy = await PreflightAsync(
            host,
            "https://example.test",
            "x-identity-step-up"
        );
        Assert.DoesNotContain(
            "x-identity-step-up",
            Header(legacy, "Access-Control-Allow-Headers") ?? "",
            StringComparison.OrdinalIgnoreCase
        );

        using HttpResponseMessage actual = await host.SendAsync(
            Identity + "/state",
            origin: "https://example.test"
        );
        Assert.Equal(HttpStatusCode.Unauthorized, actual.StatusCode);
        Assert.Equal(
            "https://example.test",
            Header(actual, "Access-Control-Allow-Origin")
        );
        Assert.Contains(
            "Retry-After",
            Header(actual, "Access-Control-Expose-Headers"),
            StringComparison.OrdinalIgnoreCase
        );

        // The host provider still serves its own policy and the session
        // policies.
        using HttpResponseMessage own = await host.SendAsync(
            "/host-cors",
            origin: "https://host.example"
        );
        Assert.Equal(
            "https://host.example",
            Header(own, "Access-Control-Allow-Origin")
        );
        using HttpResponseMessage session = await host.SendAsync(
            "/auth/session/browser/context",
            origin: "https://example.test"
        );
        Assert.Equal(
            "https://example.test",
            Header(session, "Access-Control-Allow-Origin")
        );
    }

    [Fact]
    public async Task IdentityPasswordsWithoutTheStoreOrLimiterFailAtStart()
    {
        foreach (bool withLimiter in new[] { false, true })
        {
            await using var host = new HttpFixture();
            OptionsValidationException error =
                await Assert.ThrowsAsync<OptionsValidationException>(() =>
                    host.StartAsync(services: services =>
                    {
                        services.RemoveAll<IStrongAuthenticationAuthority>();
                        services.RemoveAll<ISessionPrincipalSource>();
                        services.AddSingleton<IAuthenticationFactsSource>(
                            Admitted(host)
                        );
                        services.AddSingleton<IPasswordHasher>(
                            new PlainHasher()
                        );
                        if (withLimiter)
                        {
                            services.AddSingleton<IAuthenticationAttemptLimiter>(
                                new MemoryLimiter()
                            );
                        }
                        services.AddTasselliIdentity(_ => { });
                    })
                );
            Assert.Contains(
                "IPasswordCredentialStore and an IAuthenticationAttemptLimiter",
                error.Message,
                StringComparison.Ordinal
            );
        }

        // The store alone is not enough either.
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordHasher>(new PlainHasher());
        services.AddSingleton<IPasswordCredentialStore>(new MemoryPasswords());
        services.AddTasselliIdentity(_ => { });
        await using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() =>
            provider
                .GetRequiredService<IOptions<PasswordCredentialOptions>>()
                .Value
        );
        services.AddSingleton<IAuthenticationAttemptLimiter>(
            new MemoryLimiter()
        );
        await using ServiceProvider ready = services.BuildServiceProvider();
        Assert.NotNull(
            ready
                .GetRequiredService<IOptions<PasswordCredentialOptions>>()
                .Value
        );
    }

    [Fact]
    public void IdentityCorsWrapsTheProviderInEitherRegistrationOrder()
    {
        foreach (bool corsFirst in new[] { true, false })
        {
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<IAuthenticationFactsSource>(
                new IdentityFactsSource()
            );
            if (corsFirst)
            {
                services.AddCors();
            }
            services.AddTasselliIdentity(_ => { }, passwords: false);
            services.AddCors();
            using ServiceProvider provider = services.BuildServiceProvider();
            Assert.Equal(
                "IdentityCorsPolicyProvider",
                provider
                    .GetRequiredService<ICorsPolicyProvider>()
                    .GetType()
                    .Name
            );
        }

        var plain = new ServiceCollection();
        plain.AddLogging();
        plain.AddTasselliSessionHttp(options =>
            options.BrowserOrigins = ["https://example.test"]
        );
        using ServiceProvider unchanged = plain.BuildServiceProvider();
        Assert.IsType<DefaultCorsPolicyProvider>(
            unchanged.GetRequiredService<ICorsPolicyProvider>()
        );
    }

    private static async Task<string[]> StateProvidersAsync(
        bool passwords,
        Action<IServiceCollection>? before = null,
        Action<IServiceCollection>? after = null
    )
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services =>
            {
                services.AddSingleton<IReauthenticationProviderCatalog>(
                    new Catalog(["corp", "other"])
                );
                before?.Invoke(services);
            },
            passwords: passwords,
            after: after
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        JsonElement state = await ValueAsync(
            await caller.SendAsync(Identity + "/state")
        );
        return
        [
            .. Strings(
                state.GetProperty("reauthentication").GetProperty("providers")
            ),
        ];
    }

    private static Task StartIdentityAsync(
        HttpFixture host,
        IAuthenticationFactsSource facts,
        Action<TasselliIdentityOptions>? configure = null,
        Action<IServiceCollection>? more = null,
        bool passwords = true,
        Action<WebApplication>? map = null,
        Action<IServiceCollection>? after = null
    )
    {
        host.PrimaryThroughSeam = true;
        return host.StartAsync(
            services: services =>
            {
                services.RemoveAll<IStrongAuthenticationAuthority>();
                services.RemoveAll<ISessionPrincipalSource>();
                services.AddSingleton(facts);
                services.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |=
                        StrongAuthenticationMethods.Totp
                        | StrongAuthenticationMethods.Recovery
                );
                services.AddSingleton<IPasswordHasher>(new PlainHasher());
                services.AddSingleton<IAuthenticationAttemptLimiter>(
                    new MemoryLimiter()
                );
                more?.Invoke(services);
                services.TryAddSingleton<IPasswordCredentialStore>(
                    new MemoryPasswords()
                );
                services.AddTasselliIdentity(
                    configure ?? (_ => { }),
                    passwords
                );
                after?.Invoke(services);
            },
            map: app =>
            {
                app.MapTasselliIdentity();
                map?.Invoke(app);
            }
        );
    }

    private static IdentityFactsSource Admitted(HttpFixture host)
    {
        var facts = new IdentityFactsSource();
        facts.Principals[host.State.Base.Subject] = new(
            host.State.Base.Subject,
            []
        );
        return facts;
    }

    private static async Task EnrollPasskeyAsync(
        Caller caller,
        PasskeyTests.SoftwareAuthenticator device
    )
    {
        JsonElement registration = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/passkeys/enrollment",
                new { }
            )
        );
        using var credential = JsonDocument.Parse(
            device.Register(registration.GetProperty("publicKey").GetRawText())
        );
        caller.AdoptRaised(
            await ValueAsync(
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
            )
        );
    }

    private static object PasskeyLogin(
        JsonElement options,
        PasskeyTests.SoftwareAuthenticator device
    )
    {
        using var credential = JsonDocument.Parse(
            device.Assert(options.GetProperty("publicKey").GetRawText())
        );
        return new
        {
            challengeId = options.GetProperty("challengeId").GetString(),
            credential = credential.RootElement.Clone(),
            requestId = InteractiveSessionService.NewRequestId(),
        };
    }

    private static async Task<string> TotpStepUpAsync(
        Caller caller,
        HttpFixture host,
        string secret
    )
    {
        JsonElement challenge = await ValueAsync(
            await caller.SendAsync(Identity + "/step-up/totp", new { })
        );
        JsonElement proof = await ValueAsync(
            await caller.SendAsync(
                Identity + "/step-up/totp/complete",
                new
                {
                    challengeId = challenge
                        .GetProperty("challengeId")
                        .GetString(),
                    code = host.State.Base.Code(secret),
                }
            )
        );
        Assert.Equal("multiFactor", proof.GetProperty("assurance").GetString());
        return proof.GetProperty("proof").GetString()!;
    }

    private static async Task<string> PasswordProofAsync(Caller caller)
    {
        JsonElement proof = await ValueAsync(
            await caller.SendAsync(
                Identity + "/reauthentication/password",
                new { password = StoredPassword }
            )
        );
        Assert.Equal("primary", proof.GetProperty("assurance").GetString());
        return proof.GetProperty("proof").GetString()!;
    }

    private static async Task<JsonElement> ValueAsync(
        HttpResponseMessage response
    )
    {
        using (response)
        {
            string body = await response.Content.ReadAsStringAsync();
            Assert.True(response.IsSuccessStatusCode, body);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            using var json = JsonDocument.Parse(body);
            Assert.True(json.RootElement.GetProperty("isSuccess").GetBoolean());
            return json.RootElement.GetProperty("value").Clone();
        }
    }

    private static string[] Strings(JsonElement array) =>
        [.. array.EnumerateArray().Select(item => item.GetString()!)];

    private static RouteEndpoint[] IdentityRoutes(HttpFixture host) =>
        [
            .. host
                .App.Services.GetRequiredService<EndpointDataSource>()
                .Endpoints.OfType<RouteEndpoint>()
                .Where(route =>
                    route.RoutePattern.RawText?.StartsWith(
                        Identity,
                        StringComparison.Ordinal
                    ) == true
                ),
        ];

    private static string Describe(RouteEndpoint route) =>
        string.Join(
            ",",
            route.Metadata.GetMetadata<HttpMethodMetadata>()!.HttpMethods
        )
        + " "
        + route.RoutePattern.RawText;

    private static async Task<HttpResponseMessage> PreflightAsync(
        HttpFixture host,
        string origin,
        string headers
    )
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Options,
            "https://example.test" + Identity + "/factors/totp/enrollment"
        );
        request.Headers.Add("Origin", origin);
        request.Headers.Add("Access-Control-Request-Method", "POST");
        request.Headers.Add("Access-Control-Request-Headers", headers);
        return await host.Client.SendAsync(request);
    }

    private static string? Header(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out IEnumerable<string>? values)
            ? string.Join(",", values)
            : null;

    private static async Task<int> LoginBlockedAuditsAsync(HttpFixture host)
    {
        await using StrongAuthenticationTests.AuthenticationContext read =
            host.State.Base.Factory.CreateDbContext();
        return await read.Set<AuthenticationAuditRecord>()
            .CountAsync(row => row.EventCode == "Authentication.LoginBlocked");
    }

    private sealed class PlainHasher : IPasswordHasher
    {
        public string Hash(string password) => "plain$" + password;

        public PasswordVerification Verify(
            string password,
            string expectedHash
        ) =>
            expectedHash == Hash(password)
                ? PasswordVerification.Success
                : PasswordVerification.Failed;

        public bool IsSupportedHash(string storedHash) =>
            storedHash.StartsWith("plain$", StringComparison.Ordinal);
    }

    private sealed class MemoryPasswords : IPasswordCredentialStore
    {
        private readonly ConcurrentDictionary<
            AuthenticationSubject,
            PasswordCredential
        > _credentials = new();

        public void Set(AuthenticationSubject subject, string password) =>
            _credentials[subject] = new(
                subject,
                "plain$" + password,
                1,
                DateTimeOffset.UnixEpoch
            );

        public Task<PasswordCredential?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult(_credentials.GetValueOrDefault(subject));

        public Task<PasswordWriteStatus> WriteAsync(
            PasswordWrite write,
            CancellationToken cancellationToken
        )
        {
            _credentials[write.Subject] = new(
                write.Subject,
                write.Hash,
                (_credentials.GetValueOrDefault(write.Subject)?.Version ?? 0)
                    + 1,
                write.Now
            );
            return Task.FromResult(PasswordWriteStatus.Written);
        }

        public Task RecordRejectionAsync(
            string authority,
            AuthenticationSubject? subject,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }

    private sealed class MemoryLimiter : IAuthenticationAttemptLimiter
    {
        private readonly Dictionary<
            (string, string, TimeSpan),
            List<DateTimeOffset>
        > _attempts = [];

        public Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            lock (_attempts)
            {
                (ActionLimitKey key, List<DateTimeOffset> list)[] windows =
                [
                    .. keys.Select(key =>
                    {
                        List<DateTimeOffset> list = _attempts.GetValueOrDefault(
                            (key.Name, key.Partition, key.Window)
                        ) ?? [];
                        list.RemoveAll(at => at <= now - key.Window);
                        _attempts[(key.Name, key.Partition, key.Window)] = list;
                        return (key, list);
                    }),
                ];
                if (windows.Any(item => item.list.Count >= item.key.Max))
                {
                    return Task.FromResult(
                        Result.Failure(
                            new RetryAfterError(
                                "Authentication.AttemptsExceeded",
                                "Too many attempts.",
                                60
                            )
                        )
                    );
                }
                foreach ((_, List<DateTimeOffset> list) in windows)
                {
                    list.Add(now);
                }
                return Task.FromResult(Result.Success());
            }
        }

        public Task ReleaseAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        )
        {
            lock (_attempts)
            {
                foreach (ActionLimitKey key in keys)
                {
                    _attempts
                        .GetValueOrDefault(
                            (key.Name, key.Partition, key.Window)
                        )
                        ?.Remove(acquiredAt);
                }
            }
            return Task.CompletedTask;
        }
    }

    private sealed class StateFacts(AuthenticationFacts facts)
        : IAuthenticationFactsSource
    {
        public Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<AuthenticationPrincipalFacts?>(
                subject == facts.Principal.Subject ? facts.Principal : null
            );

        public Task<AuthenticationFacts?> GetAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<AuthenticationFacts?>(
                subject == facts.Principal.Subject ? facts : null
            );

        public Task<AuthenticationTenantFacts?> GetTenantAsync(
            AuthenticationSubject subject,
            string applicationId,
            string tenantId,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                facts.Tenants.FirstOrDefault(tenant =>
                    tenant.TenantId == tenantId
                )
            );
    }

    private sealed class Catalog(ImmutableArray<string> ids)
        : IReauthenticationProviderCatalog
    {
        public ImmutableArray<string> ProviderIds { get; } = ids;
    }

#pragma warning disable CS0618 // the 0.25 port stays supported until 0.28
    private sealed class Links(ImmutableArray<string> linked)
        : IExternalAccountLinks
    {
        public Task<ImmutableArray<string>> ListLinkedProvidersAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult(linked);
    }
#pragma warning restore CS0618

    private sealed class LoginLinks(ImmutableArray<string> linked)
        : ILoginProviderLinks
    {
        public Task<ImmutableArray<string>> ListLinkedProvidersAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult(linked);
    }

    // Refuses to remove the last link when asked to keep one, as the port
    // contract requires.
    private sealed class UnlinkLinks(string[] linked) : ILoginProviderLinks
    {
        public List<string> Linked { get; } = [.. linked];
        public List<bool> KeepAtLeastOne { get; } = [];
        public List<string> Actors { get; } = [];

        public Task<ImmutableArray<string>> ListLinkedProvidersAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult<ImmutableArray<string>>([.. Linked]);

        public Task<bool> UnlinkAsync(
            AuthenticationSubject subject,
            string providerId,
            bool keepAtLeastOne,
            string actorKey,
            CancellationToken cancellationToken
        )
        {
            // One atomic check and removal, as the port contract asks.
            lock (Linked)
            {
                KeepAtLeastOne.Add(keepAtLeastOne);
                Actors.Add(actorKey);
                if (keepAtLeastOne && Linked.Count == 1)
                {
                    return Task.FromResult(false);
                }
                return Task.FromResult(Linked.Remove(providerId));
            }
        }
    }

    // Reports the subject as blocked with Blocked as the reason while set.
    private sealed class BlockingResolver(AuthenticationSubject subject)
        : IAuthenticationAccountResolver
    {
        public string? Blocked { get; set; }

        public Task<AuthenticationSubject?> FindByLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) => Task.FromResult<AuthenticationSubject?>(null);

        public Task<AccountResolution?> ResolveLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) => Task.FromResult<AccountResolution?>(null);

        public Task<AccountResolution?> ResolveSubjectAsync(
            AuthenticationSubject asserted,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<AccountResolution?>(
                asserted == subject && Blocked is { } reason
                    ? new AccountResolution(
                        asserted,
                        AccountResolutionStatus.Blocked
                    )
                    {
                        Reason = reason,
                    }
                    : new AccountResolution(
                        asserted,
                        AccountResolutionStatus.Active
                    )
            );
    }

    // Overrides ResolveLoginAsync only: the passkey path would take its
    // blocked subjects for active ones.
    private sealed class LoginOnlyResolver : IAuthenticationAccountResolver
    {
        public Task<AuthenticationSubject?> FindByLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) => Task.FromResult<AuthenticationSubject?>(null);

        public Task<AccountResolution?> ResolveLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) => Task.FromResult<AccountResolution?>(null);
    }

    // Names another subject than the one asked about.
    private sealed class ForeignResolver(AuthenticationSubject other)
        : IAuthenticationAccountResolver
    {
        public Task<AuthenticationSubject?> FindByLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) => Task.FromResult<AuthenticationSubject?>(null);

        public Task<AccountResolution?> ResolveLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) => Task.FromResult<AccountResolution?>(null);

        public Task<AccountResolution?> ResolveSubjectAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<AccountResolution?>(
                new AccountResolution(other, AccountResolutionStatus.Active)
            );
    }

    private sealed class VerificationSwitch
    {
        public bool On { get; set; }
    }

    // Reports an assertion as made without user verification once switched
    // on; the native verifier itself rejects such assertions.
    private sealed class DowngradingVerifier(
        IPasskeyVerifier inner,
        VerificationSwitch downgrade
    ) : IPasskeyVerifier
    {
        public Task<PasskeyOptions> CreateRegistrationAsync(
            AuthenticationAccount account,
            CancellationToken cancellationToken
        ) => inner.CreateRegistrationAsync(account, cancellationToken);

        public Task<PasskeyCredential> VerifyRegistrationAsync(
            AuthenticationAccount account,
            string state,
            string credentialJson,
            CancellationToken cancellationToken
        ) =>
            inner.VerifyRegistrationAsync(
                account,
                state,
                credentialJson,
                cancellationToken
            );

        public Task<PasskeyOptions> CreateAssertionAsync(
            string authority,
            AuthenticationAccount? account,
            CancellationToken cancellationToken
        ) => inner.CreateAssertionAsync(authority, account, cancellationToken);

        public async Task<VerifiedPasskey> VerifyAssertionAsync(
            string authority,
            AuthenticationAccount? account,
            string state,
            string credentialJson,
            CancellationToken cancellationToken
        )
        {
            VerifiedPasskey verified = await inner.VerifyAssertionAsync(
                authority,
                account,
                state,
                credentialJson,
                cancellationToken
            );
            return downgrade.On
                ? verified with
                {
                    Credential = verified.Credential with
                    {
                        IsUserVerified = false,
                    },
                }
                : verified;
        }
    }

    private sealed class HostCorsProvider(IOptions<CorsOptions> options)
        : ICorsPolicyProvider
    {
        public const string Name = "host";

        private readonly DefaultCorsPolicyProvider _default = new(options);

        public Task<CorsPolicy?> GetPolicyAsync(
            HttpContext context,
            string? policyName
        ) =>
            policyName == Name
                ? Task.FromResult<CorsPolicy?>(
                    new CorsPolicyBuilder()
                        .WithOrigins("https://host.example")
                        .Build()
                )
                : _default.GetPolicyAsync(context, policyName);
    }
}
