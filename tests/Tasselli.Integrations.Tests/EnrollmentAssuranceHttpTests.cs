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

    // Two sessions of one subject on one client context (each login mints
    // its own binding): a proof minted in one, recorded at its begin or sent
    // with the completion, never completes or raises the other.
    [Fact]
    public async Task AProofOfAnotherSessionOnTheSameClientDoesNotRaise()
    {
        await using var host = new HttpFixture();
        await StartRaisingAsync(host);
        string context = await host.NativeContextAsync("ios");
        (string first, string firstBinding) = await NativeLoginAsync(
            host,
            context
        );
        (string second, string binding) = await NativeLoginAsync(host, context);
        JsonElement totp = await ValueAsync(
            await host.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" },
                firstBinding,
                first,
                headers:
                [
                    (
                        StepUpHeader,
                        await NativeProofAsync(host, firstBinding, first)
                    ),
                ]
            )
        );
        // The challenge is bound to the first session's binding.
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await host.SendAsync(
                    Identity + "/factors/totp/enrollment/complete",
                    new
                    {
                        challengeId = totp.GetProperty("challengeId")
                            .GetString(),
                        code = host.State.Base.Code(
                            totp.GetProperty("sharedSecret").GetString()!
                        ),
                    },
                    binding,
                    second
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            0,
            await EventCountAsync(host, "Authentication.SessionAssuranceRaised")
        );
    }

    [Fact]
    public async Task AHeaderProofOfAnotherSessionOnTheSameClientIsRefused()
    {
        await using var host = new HttpFixture();
        await StartRaisingAsync(host);
        string context = await host.NativeContextAsync("ios");
        (string first, string firstBinding) = await NativeLoginAsync(
            host,
            context
        );
        (string second, string binding) = await NativeLoginAsync(host, context);
        string proof = await NativeProofAsync(host, firstBinding, first);
        JsonElement totp = await ValueAsync(
            await host.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" },
                binding,
                second
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await host.SendAsync(
                    Identity + "/factors/totp/enrollment/complete",
                    new
                    {
                        challengeId = totp.GetProperty("challengeId")
                            .GetString(),
                        code = host.State.Base.Code(
                            totp.GetProperty("sharedSecret").GetString()!
                        ),
                    },
                    binding,
                    second,
                    headers: [(StepUpHeader, proof)]
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            0,
            await EventCountAsync(host, "Authentication.SessionAssuranceRaised")
        );
    }

    // A proof recorded at the begin is too old once StepUpMaximumAge has
    // passed: the completion is refused and nothing is raised.
    [Fact]
    public async Task AProofRecordedAtTheBeginExpiresWithTheStepUpAge()
    {
        await using var host = new HttpFixture();
        await StartRaisingAsync(host);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" },
                (StepUpHeader, await PasswordProofAsync(caller))
            )
        );
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(11));
        await caller.RefreshAsync();
        using HttpResponseMessage late = await caller.SendAsync(
            Identity + "/factors/totp/enrollment/complete",
            new
            {
                challengeId = totp.GetProperty("challengeId").GetString(),
                code = host.State.Base.Code(
                    totp.GetProperty("sharedSecret").GetString()!
                ),
            }
        );
        Assert.False(late.IsSuccessStatusCode);
        Assert.Equal(
            0,
            await EventCountAsync(host, "Authentication.SessionAssuranceRaised")
        );
    }

    // Tenant MFA accepts only the session's own assurance: a raised session
    // passes it, a session enrolled without a primary proof does not.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OnlyARaisedSessionPassesTenantMfa(bool proven)
    {
        await using var host = new HttpFixture();
        IdentityFactsSource facts = Admitted(host);
        facts.Tenants["strict"] = new("strict", [])
        {
            Mfa = TenantMfaMode.RequiredForEveryone,
        };
        var passwords = new MemoryPasswords();
        passwords.Set(host.State.Base.Subject, StoredPassword);
        await StartIdentityAsync(
            host,
            facts,
            more: services =>
                services.AddSingleton<IPasswordCredentialStore>(passwords),
            map: app => MapTenantFixtures(app, host)
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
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
        JsonElement enrolled = await ValueAsync(
            proven
                ? await caller.SendAsync(
                    Identity + "/factors/totp/enrollment/complete",
                    completion,
                    (StepUpHeader, await PasswordProofAsync(caller))
                )
                : await caller.SendAsync(
                    Identity + "/factors/totp/enrollment/complete",
                    completion
                )
        );
        caller.AdoptRaised(enrolled);
        if (proven)
        {
            using HttpResponseMessage passed = await caller.SendAsync(
                "/tenant/strict",
                new { }
            );
            passed.EnsureSuccessStatusCode();
        }
        else
        {
            Assert.Equal(
                "Authentication.MfaLoginRequired",
                await TenantAsync(caller, "strict", HttpStatusCode.Unauthorized)
            );
        }
    }

    [Fact]
    public async Task TheRaiseIsReportedToSecurityEventObservers()
    {
        await using var host = new HttpFixture();
        var events = new ObservedEvents();
        var passwords = new MemoryPasswords();
        passwords.Set(host.State.Base.Subject, StoredPassword);
        await StartIdentityAsync(
            host,
            Admitted(host),
            options => options.Mfa.Required = true,
            services =>
            {
                services.AddSingleton<IPasswordCredentialStore>(passwords);
                services.AddSingleton<ISecurityEventObserver>(events);
            }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" },
                (StepUpHeader, await PasswordProofAsync(caller))
            )
        );
        caller.AdoptRaised(
            await ValueAsync(
                await caller.SendAsync(
                    Identity + "/factors/totp/enrollment/complete",
                    new
                    {
                        challengeId = totp.GetProperty("challengeId")
                            .GetString(),
                        code = host.State.Base.Code(
                            totp.GetProperty("sharedSecret").GetString()!
                        ),
                    }
                )
            )
        );
        SecurityEvent raised = Assert.Single(events.Items, item =>
            item.Kind == SecurityEventKind.SessionAssuranceRaised
        );
        Assert.Equal(host.State.Base.Subject, raised.Subject);
        Assert.Equal(StrongAuthenticationMethods.Totp, raised.Method);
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

    // The access token and the sealed binding of a native login on the
    // given client context.
    private static async Task<(string Access, string Binding)> NativeLoginAsync(
        HttpFixture host,
        string context
    )
    {
        JsonElement proof = await host.JsonAsync(
            "/fixture/native/primary",
            new { },
            context
        );
        JsonElement login = await host.JsonAsync(
            "/auth/session/native/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = proof.GetProperty("token").GetString(),
                requestId = InteractiveSessionService.NewRequestId(),
            },
            context
        );
        return (
            login.GetProperty("accessToken").GetString()!,
            login.GetProperty("binding").GetString()!
        );
    }

    private static async Task<string> NativeProofAsync(
        HttpFixture host,
        string binding,
        string access
    ) =>
        (
            await ValueAsync(
                await host.SendAsync(
                    Identity + "/reauthentication/password",
                    new { password = StoredPassword },
                    binding,
                    access
                )
            )
        )
            .GetProperty("proof")
            .GetString()!;

    private sealed class ObservedEvents : ISecurityEventObserver
    {
        public System.Collections.Concurrent.ConcurrentQueue<SecurityEvent> Items { get; } =
            new();

        public Task OnEventAsync(
            SecurityEvent securityEvent,
            CancellationToken cancellationToken
        )
        {
            Items.Enqueue(securityEvent);
            return Task.CompletedTask;
        }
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
