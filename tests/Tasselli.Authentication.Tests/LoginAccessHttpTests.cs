using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Composition with existing policy and the Deny response rule: the
// Login point at every login entry point, over the real stores behind a host
// whose socket peer the test chooses. A rule denies, or asks a factor of,
// every login from outside the office zone.
public sealed class LoginAccessHttpTests
{
    private const string Inside = "198.51.100.7";
    private const string Outside = "203.0.113.50";
    private const string Wrong = "wrong password value";
    private const string Recovery = "0123456789ABCDEF0123456789ABCDEF";
    private const string Evaluated = "Authentication.AccessEvaluated";
    private const string Rejected = "Authentication.PasswordRejected";

    public static TheoryData<SessionProfile> Profiles =>
        [SessionProfile.Browser, SessionProfile.Native];

    public static TheoryData<SessionProfile, string> Factors
    {
        get
        {
            TheoryData<SessionProfile, string> data = [];
            foreach (
                SessionProfile profile in new[]
                {
                    SessionProfile.Browser,
                    SessionProfile.Native,
                }
            )
            {
                data.Add(profile, "totp");
                data.Add(profile, "recovery");
            }
            return data;
        }
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AnAllowedLoginIsUnchangedAndWritesNoAccessRow(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer, AccessOutcome.Deny);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);

        JsonElement value = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        Assert.Equal(0, await host.F.AuditCountAsync(Evaluated));
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AHostWithoutAccessLogsInOutsideAnyZone(
        SessionProfile profile
    )
    {
        await using LoginHost host = await StartAsync(null, null);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);

        JsonElement value = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ADenyForASubjectWithoutAFactorIsAWrongPassword(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(peer, AccessOutcome.Deny);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);

        using HttpResponseMessage wrong = await client.LoginAsync(
            password: Wrong
        );
        int verifiesAfterWrong = host.F.Hasher.Verifies;
        string wrongBody = await ErrorShapeAsync(wrong);
        using HttpResponseMessage denied = await client.LoginAsync();
        string deniedBody = await ErrorShapeAsync(denied);

        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        Assert.Equal(wrong.StatusCode, denied.StatusCode);
        Assert.Equal(wrongBody, deniedBody);
        Assert.Contains("Authentication.InvalidCredentials", deniedBody);
        // The password was verified, as a wrong one is: nothing returned
        // early on the policy.
        Assert.Equal(verifiesAfterWrong + 1, host.F.Hasher.Verifies);
        // The rejection row belongs to the wrong password alone; the Deny
        // wrote the row that records its real reason.
        Assert.Equal(1, await host.F.AuditCountAsync(Rejected));
        Assert.Equal(1, await host.F.AuditCountAsync(Evaluated));
    }

    [Fact]
    public async Task ADeniedLoginSpendsTheAttemptWindowsAsAWrongPasswordDoes()
    {
        int wrongThrottledAt = await ThrottledAtAsync(denied: false);
        int deniedThrottledAt = await ThrottledAtAsync(denied: true);

        Assert.True(wrongThrottledAt > 1);
        Assert.Equal(wrongThrottledAt, deniedThrottledAt);
    }

    [Fact]
    public async Task ADenyDoesNotConfirmThePasswordOfABlockedAccount()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer, AccessOutcome.Deny);
        await host.SeedAsync();
        host.Resolver.Add(LoginHostDefaults.Login, host.F.Subject, "unpaid");
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        // Inside the zone the blocked account is told so, as before.
        Assert.Equal(
            "Authentication.AccountBlocked",
            (
                await LoginHost.ErrorAsync(
                    await client.LoginAsync(),
                    HttpStatusCode.Forbidden
                )
            )
                .GetProperty("code")
                .GetString()
        );
        // Outside it the answer is the wrong password's, not the block.
        peer.Address = Outside;
        Assert.Equal(
            "Authentication.InvalidCredentials",
            (
                await LoginHost.ErrorAsync(
                    await client.LoginAsync(),
                    HttpStatusCode.BadRequest
                )
            )
                .GetProperty("code")
                .GetString()
        );
    }

    [Theory]
    [MemberData(nameof(Factors))]
    public async Task ADenyForASubjectWithAFactorRefusesAfterTheFactor(
        SessionProfile profile,
        string method
    )
    {
        AccessPeer peer = new() { Address = Outside };
        var signals = new Signals();
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: services =>
                services.AddSingleton<ISecuritySignalWriter>(signals)
        );
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);

        // The password is not refused: the subject has a factor to ask.
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        string continuation = prompt.GetProperty("continuation").GetString()!;
        string code = method == "totp" ? host.Code(secret) : Recovery;

        // A wrong code is the ordinary wrong code, not the Deny.
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(
                await client.SecondFactorAsync(
                    method,
                    continuation,
                    "000000",
                    InteractiveSessionService.NewRequestId()
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Empty(signals.Written);
        // The right one is refused after it verified.
        Assert.Equal(
            "Authentication.AccessDenied",
            await CodeAsync(
                await client.SecondFactorAsync(
                    method,
                    continuation,
                    code,
                    InteractiveSessionService.NewRequestId()
                ),
                HttpStatusCode.Forbidden
            )
        );
        SecuritySignal signal = Assert.Single(signals.Written);
        Assert.Equal(SecurityRules.AccessDeny, signal.Rule);
        // The continuation is spent: from inside the zone, with the code of
        // the next step, it is no way in.
        peer.Address = Inside;
        host.F.Clock.Advance();
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(
                await client.SecondFactorAsync(
                    method,
                    continuation,
                    method == "totp" ? host.Code(secret) : Recovery,
                    InteractiveSessionService.NewRequestId()
                ),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Theory]
    [MemberData(nameof(Factors))]
    public async Task AFactorStepFromInsideTheZoneKeepsTheStrictestDecision(
        SessionProfile profile,
        string method
    )
    {
        // The primary is denied outside; the factor arrives from inside. The
        // stricter step applies.
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(peer, AccessOutcome.Deny);
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);
        string continuation = (
            await LoginHost.ValueAsync(await client.LoginAsync())
        )
            .GetProperty("continuation")
            .GetString()!;

        peer.Address = Inside;

        Assert.Equal(
            "Authentication.AccessDenied",
            await CodeAsync(
                await client.SecondFactorAsync(
                    method,
                    continuation,
                    method == "totp" ? host.Code(secret) : Recovery,
                    InteractiveSessionService.NewRequestId()
                ),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Theory]
    [MemberData(nameof(Factors))]
    public async Task ADenyOfTheFactorStepAloneRefusesAfterTheFactor(
        SessionProfile profile,
        string method
    )
    {
        // Allowed at the primary, denied at the factor: the later step is
        // judged too.
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer, AccessOutcome.Deny);
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);
        string continuation = (
            await LoginHost.ValueAsync(await client.LoginAsync())
        )
            .GetProperty("continuation")
            .GetString()!;

        peer.Address = Outside;

        Assert.Equal(
            "Authentication.AccessDenied",
            await CodeAsync(
                await client.SecondFactorAsync(
                    method,
                    continuation,
                    method == "totp" ? host.Code(secret) : Recovery,
                    InteractiveSessionService.NewRequestId()
                ),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AContinuationFromBeforeTheUpgradeIsJudgedAlone(
        SessionProfile profile
    )
    {
        // A continuation without a stored decision (the store of a host
        // that predates access, or a row written before the upgrade): its
        // factor step is judged alone, here allowed.
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: services =>
                services.AddScoped<ILoginContinuationStore, ForgetfulStore>()
        );
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);
        string continuation = (
            await LoginHost.ValueAsync(await client.LoginAsync())
        )
            .GetProperty("continuation")
            .GetString()!;

        peer.Address = Inside;
        JsonElement value = await LoginHost.ValueAsync(
            await client.SecondFactorAsync(
                "totp",
                continuation,
                host.Code(secret),
                InteractiveSessionService.NewRequestId()
            )
        );

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ARequireMultiFactorForASubjectWithoutAFactorGetsASetupSession(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.RequireMultiFactor
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);

        JsonElement value = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        // Never a plain Allow: the session is the restricted one a subject
        // who must have a factor and has none gets.
        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        JsonElement restriction = value
            .GetProperty("session")
            .GetProperty("restriction");
        Assert.True(IsSetup(restriction), restriction.GetRawText());
        Assert.Equal(1, await host.F.AuditCountAsync(Evaluated));
    }

    [Fact]
    public async Task ARequireMultiFactorWithoutSetupSessionsIsMfaSetupRequired()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.RequireMultiFactor,
            identity: options =>
                options.Mfa.RestrictSetupRequiredSessions = false
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        Assert.Equal(
            "Authentication.MfaSetupRequired",
            await CodeAsync(await client.LoginAsync(), HttpStatusCode.Forbidden)
        );
    }

    [Fact]
    public async Task RequireFreshStepUpAtLoginFoldsToRequireMultiFactor()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.RequireFreshStepUp
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        JsonElement value = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        Assert.True(
            IsSetup(value.GetProperty("session").GetProperty("restriction"))
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task RequireMultiFactorNeverSkipsAFactorTheAuthorityDidNotAsk(
        SessionProfile profile
    )
    {
        // The host authority asks no factor of a subject who has one.
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.RequireMultiFactor,
            more: PrimaryAuthority
        );
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);

        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        JsonElement value = await LoginHost.ValueAsync(
            await client.SecondFactorAsync(
                "totp",
                prompt.GetProperty("continuation").GetString()!,
                host.Code(secret),
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        Assert.Equal(2, await host.F.AuditCountAsync(Evaluated));
    }

    [Fact]
    public async Task ADenyForASubjectWithAFactorIsFactorFirstWhateverTheAuthoritySays()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: PrimaryAuthority
        );
        await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        // Not a 403 after the password alone: that would confirm it.
        Assert.Equal(
            "secondFactorRequired",
            (await LoginHost.ValueAsync(await client.LoginAsync()))
                .GetProperty("status")
                .GetString()
        );
    }

    [Fact]
    public async Task ARoleRuleReadsTheRolesOfTheSubject()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            null,
            rules:
            [
                Rule(AccessOutcome.Deny) with
                {
                    SubjectRoles = ["contractor"],
                },
            ]
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        // Without the role the rule does not match, outside the zone too.
        Assert.Equal(
            "signedIn",
            (await LoginHost.ValueAsync(await client.LoginAsync()))
                .GetProperty("status")
                .GetString()
        );
        host.Facts.Principals[host.F.Subject] = new(
            host.F.Subject,
            ["contractor"]
        );
        LoginClient other = await host.ClientAsync(SessionProfile.Browser);
        Assert.Equal(
            "Authentication.InvalidCredentials",
            await CodeAsync(await other.LoginAsync(), HttpStatusCode.BadRequest)
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AFailureAfterTheCredentialIs503(SessionProfile profile)
    {
        // The evaluator fails for a login with a subject only; the route's
        // own check, without one, passes.
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: services =>
                services.AddScoped<IAccessPolicyEvaluator>(
                    provider => new SubjectBreaker(
                        provider.GetRequiredService<AccessPolicyEvaluator>()
                    )
                )
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);

        Assert.Equal(
            "Authentication.InvalidCredentials",
            await CodeAsync(
                await client.LoginAsync(password: Wrong),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await CodeAsync(
                await client.LoginAsync(),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AnUnreadableLoginPolicyIs503BeforeAnyCredentialIsRead(
        SessionProfile profile
    )
    {
        // Unavailable without a subject too: the route refuses before it
        // verifies, so a 503 never follows a correct password alone.
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: services =>
                services.AddScoped<IAccessPolicyEvaluator>(
                    provider => new LoginBreaker(
                        provider.GetRequiredService<AccessPolicyEvaluator>()
                    )
                )
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);

        foreach (string password in new[] { Wrong, PasswordFixture.Password })
        {
            Assert.Equal(
                "Authentication.AccessPolicyUnavailable",
                await CodeAsync(
                    await client.LoginAsync(password: password),
                    HttpStatusCode.ServiceUnavailable
                )
            );
        }
        Assert.Equal(0, host.F.Hasher.Verifies);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AnEmailLinkAllowedInsideTheZoneSignsIn(
        SessionProfile profile
    )
    {
        var mailer = new EmailLinkLoginTests.LinkMailer();
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            mailer: mailer
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        string token = await LinkAsync(client, mailer);

        JsonElement value = await LoginHost.ValueAsync(
            await CompleteLinkAsync(client, token)
        );

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AnEmailLinkDenyForASubjectWithoutAFactorIsARejectedLink(
        SessionProfile profile
    )
    {
        var mailer = new EmailLinkLoginTests.LinkMailer();
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            mailer: mailer
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        string token = await LinkAsync(client, mailer);

        // The redeeming request's address is judged, not the requesting one.
        using HttpResponseMessage denied = await CompleteLinkAsync(
            client,
            token
        );
        string deniedBody = await ErrorShapeAsync(denied);
        using HttpResponseMessage garbage = await CompleteLinkAsync(
            client,
            "not-a-link"
        );

        Assert.Equal(HttpStatusCode.BadRequest, denied.StatusCode);
        Assert.Equal(await ErrorShapeAsync(garbage), deniedBody);
        Assert.Contains("Authentication.InvalidProof", deniedBody);
        // Spent, but never as a failed login of the account.
        peer.Address = Inside;
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(
                await CompleteLinkAsync(client, token),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            0,
            await host.F.AuditCountAsync("Authentication.EmailLinkRejected")
        );
        Assert.Equal(1, await host.F.AuditCountAsync(Evaluated));
    }

    [Fact]
    public async Task AnEmailLinkDenyDoesNotTellABlockedAccountItIsBlocked()
    {
        var mailer = new EmailLinkLoginTests.LinkMailer();
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            mailer: mailer
        );
        await host.SeedAsync();
        host.Resolver.Add(LoginHostDefaults.Login, host.F.Subject, "unpaid");
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        string token = await LinkAsync(client, mailer);

        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(
                await CompleteLinkAsync(client, token),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AnEmailLinkDenyForASubjectWithAFactorRefusesAfterTheFactor(
        SessionProfile profile
    )
    {
        var mailer = new EmailLinkLoginTests.LinkMailer();
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            mailer: mailer
        );
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);
        string token = await LinkAsync(client, mailer);

        JsonElement prompt = await LoginHost.ValueAsync(
            await CompleteLinkAsync(client, token)
        );
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );

        Assert.Equal(
            "Authentication.AccessDenied",
            await CodeAsync(
                await client.SecondFactorAsync(
                    "totp",
                    prompt.GetProperty("continuation").GetString()!,
                    host.Code(secret),
                    InteractiveSessionService.NewRequestId()
                ),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Fact]
    public async Task AnEmailLinkRequireMultiFactorForASubjectWithoutAFactorGetsASetupSession()
    {
        var mailer = new EmailLinkLoginTests.LinkMailer();
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.RequireMultiFactor,
            mailer: mailer
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        JsonElement value = await LoginHost.ValueAsync(
            await CompleteLinkAsync(client, await LinkAsync(client, mailer))
        );

        Assert.True(
            IsSetup(value.GetProperty("session").GetProperty("restriction"))
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AnUnreadablePolicyIs503AtTheEmailLink(
        SessionProfile profile
    )
    {
        var mailer = new EmailLinkLoginTests.LinkMailer();
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            mailer: mailer,
            more: services =>
                services.AddScoped<IAccessPolicyEvaluator>(
                    provider => new SubjectBreaker(
                        provider.GetRequiredService<AccessPolicyEvaluator>()
                    )
                )
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);

        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await CodeAsync(
                await CompleteLinkAsync(
                    client,
                    await LinkAsync(client, mailer)
                ),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ThePasskeySecondFactorIsRefusedAfterItVerifiedUnderADeny(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Outside };
        var passkeys = new Passkeys();
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: services => services.AddSingleton<IPasskeyVerifier>(passkeys),
            passkeys: true
        );
        await host.SeedAsync();
        await AddPasskeyAsync(host, passkeys);
        LoginClient client = await host.ClientAsync(profile);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        string continuation = prompt.GetProperty("continuation").GetString()!;
        JsonElement options = await LoginHost.ValueAsync(
            await client.PostAsync(
                client.Path("/second-factor/passkey"),
                new { continuation }
            )
        );

        using HttpResponseMessage complete = await client.PostAsync(
            client.Path("/second-factor/passkey/complete"),
            new
            {
                continuation,
                challengeId = options.GetProperty("challengeId").GetString(),
                credential = new { id = "credential" },
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );

        Assert.Equal(
            "Authentication.AccessDenied",
            await CodeAsync(complete, HttpStatusCode.Forbidden)
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ThePasskeySecondFactorStepIsJudgedOnItsOwn(
        SessionProfile profile
    )
    {
        // Allowed at the primary, denied when the assertion arrives.
        AccessPeer peer = new() { Address = Inside };
        var passkeys = new Passkeys();
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: services => services.AddSingleton<IPasskeyVerifier>(passkeys),
            passkeys: true
        );
        await host.SeedAsync();
        await AddPasskeyAsync(host, passkeys);
        LoginClient client = await host.ClientAsync(profile);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        string continuation = prompt.GetProperty("continuation").GetString()!;
        JsonElement options = await LoginHost.ValueAsync(
            await client.PostAsync(
                client.Path("/second-factor/passkey"),
                new { continuation }
            )
        );

        peer.Address = Outside;
        using HttpResponseMessage complete = await client.PostAsync(
            client.Path("/second-factor/passkey/complete"),
            new
            {
                continuation,
                challengeId = options.GetProperty("challengeId").GetString(),
                credential = new { id = "credential" },
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );

        Assert.Equal(
            "Authentication.AccessDenied",
            await CodeAsync(complete, HttpStatusCode.Forbidden)
        );
    }

    [Fact]
    public async Task APasskeySecondFactorThatSignsInGivesItsSubjectAttemptBack()
    {
        AccessPeer peer = new() { Address = Inside };
        var passkeys = new Passkeys();
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: services => services.AddSingleton<IPasskeyVerifier>(passkeys),
            identity: options =>
                options.SecondFactorSubjectLimits = [
                    new(TimeSpan.FromMinutes(15), 1),
                ],
            passkeys: true
        );
        await host.SeedAsync();
        await AddPasskeyAsync(host, passkeys);

        // One subject attempt in the window: the second login is admitted
        // only if the first gave its attempt back.
        for (int login = 0; login < 2; login++)
        {
            LoginClient client = await host.ClientAsync(SessionProfile.Native);
            JsonElement prompt = await LoginHost.ValueAsync(
                await client.LoginAsync()
            );
            string continuation = prompt
                .GetProperty("continuation")
                .GetString()!;
            JsonElement options = await LoginHost.ValueAsync(
                await client.PostAsync(
                    client.Path("/second-factor/passkey"),
                    new { continuation }
                )
            );
            // A challenge that is not the one begun is no proof.
            Assert.Equal(
                "Authentication.InvalidProof",
                await CodeAsync(
                    await client.PostAsync(
                        client.Path("/second-factor/passkey/complete"),
                        new
                        {
                            continuation,
                            challengeId = "another-challenge",
                            credential = new { id = "credential" },
                            requestId = InteractiveSessionService.NewRequestId(),
                        }
                    ),
                    HttpStatusCode.BadRequest
                )
            );
            JsonElement signedIn = await LoginHost.ValueAsync(
                await client.PostAsync(
                    client.Path("/second-factor/passkey/complete"),
                    new
                    {
                        continuation,
                        challengeId = options
                            .GetProperty("challengeId")
                            .GetString(),
                        credential = new { id = "credential" },
                        requestId = InteractiveSessionService.NewRequestId(),
                    }
                )
            );
            Assert.Equal(
                "signedIn",
                signedIn.GetProperty("status").GetString()
            );
        }
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task APasskeyLoginIsAllowedInsideAndRefusedOutsideTheZone(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Inside };
        var passkeys = new Passkeys();
        var signals = new Signals();
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: services =>
            {
                services.AddSingleton<IPasskeyVerifier>(passkeys);
                services.AddSingleton<ISecuritySignalWriter>(signals);
            },
            passkeys: true
        );
        await host.SeedAsync();
        await AddPasskeyAsync(host, passkeys);
        LoginClient client = await host.ClientAsync(profile);

        JsonElement inside = await LoginHost.ValueAsync(
            await PasskeyLoginAsync(client)
        );
        client.Remember(inside);
        Assert.Equal(
            TestUserIds.Text("user-1"),
            inside.GetProperty("session").GetProperty("userId").GetString()
        );

        peer.Address = Outside;
        // 403 AccessDenied: the passkey is the factor, so the answer is
        // not a wrong credential.
        Assert.Equal(
            "Authentication.AccessDenied",
            await CodeAsync(
                await PasskeyLoginAsync(client),
                HttpStatusCode.Forbidden
            )
        );
        Assert.Equal(
            SecurityRules.AccessDeny,
            Assert.Single(signals.Written).Rule
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AMultiFactorRuleDoesNotAffectAPasskeyLogin(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Outside };
        var passkeys = new Passkeys();
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.RequireMultiFactor,
            more: services => services.AddSingleton<IPasskeyVerifier>(passkeys),
            passkeys: true
        );
        await host.SeedAsync();
        await AddPasskeyAsync(host, passkeys);
        LoginClient client = await host.ClientAsync(profile);

        JsonElement value = await LoginHost.ValueAsync(
            await PasskeyLoginAsync(client)
        );

        Assert.Equal(
            JsonValueKind.Null,
            value.GetProperty("session").GetProperty("restriction").ValueKind
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AnUnreadablePolicyIs503AtAPasskeyLogin(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Inside };
        var passkeys = new Passkeys();
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: services =>
            {
                services.AddSingleton<IPasskeyVerifier>(passkeys);
                services.AddScoped<IAccessPolicyEvaluator>(
                    provider => new SubjectBreaker(
                        provider.GetRequiredService<AccessPolicyEvaluator>()
                    )
                );
            },
            passkeys: true
        );
        await host.SeedAsync();
        await AddPasskeyAsync(host, passkeys);
        LoginClient client = await host.ClientAsync(profile);

        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await CodeAsync(
                await PasskeyLoginAsync(client),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    [Fact]
    public async Task TheSessionLoginAdmitsAProofInsideTheZoneAndRefusesItOutside()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer, AccessOutcome.Deny);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        using HttpResponseMessage allowed = await SessionLoginAsync(
            host,
            client
        );
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);

        peer.Address = Outside;
        // The proof is checked first, so an unknown proof stays the
        // ordinary refusal and a valid one is the Deny.
        Assert.Equal(
            "Authentication.InvalidSession",
            await SessionCodeAsync(
                await client.PostAsync(
                    SessionLoginPath(client),
                    new
                    {
                        userId = TestUserIds.Text("user-1"),
                        proof = "not-a-proof",
                        requestId = InteractiveSessionService.NewRequestId(),
                    }
                ),
                HttpStatusCode.Unauthorized
            )
        );
        Assert.Equal(
            "Authentication.AccessDenied",
            await SessionCodeAsync(
                await SessionLoginAsync(host, client),
                HttpStatusCode.Forbidden
            )
        );
        // The refused login left no live session behind.
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context
                .Set<InteractiveSessionRecord>()
                .CountAsync(row => row.RevokedUtcTicks == null)
        );
    }

    [Fact]
    public async Task TheSessionLoginAsksAFactorOfASubjectWithoutOneUnderRequireMultiFactor()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.RequireMultiFactor
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        Assert.Equal(
            "Authentication.MfaSetupRequired",
            await SessionCodeAsync(
                await SessionLoginAsync(host, client),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Fact]
    public async Task AnUnreadablePolicyIs503AtTheSessionLogin()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: services =>
                services.AddScoped<IAccessPolicyEvaluator>(
                    provider => new SubjectBreaker(
                        provider.GetRequiredService<AccessPolicyEvaluator>()
                    )
                )
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        Assert.Equal(
            "Authentication.AccessPolicyUnavailable",
            await SessionCodeAsync(
                await SessionLoginAsync(host, client),
                HttpStatusCode.ServiceUnavailable
            )
        );
    }

    [Fact]
    public async Task ADecoyIsJudgedAsARealSubject()
    {
        // A correct decoy password is evaluated like a real one: a policy
        // that cannot be read answers 503 for both, so the answer never
        // tells a decoy from an account.
        var catalog = new FakeDecoyCatalog();
        var decoy = new AuthenticationSubject(
            "cloud",
            TestUserIds.Of("user-2")
        );
        catalog.AddAccount(decoy, "decoy@example.com");
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: services =>
            {
                services.AddSingleton<IDecoyCatalog>(catalog);
                services.AddSingleton<IAuthenticationAttemptObserver>(
                    new RecordingAttemptObserver()
                );
                services.AddScoped<IAccessPolicyEvaluator>(
                    provider => new SubjectBreaker(
                        provider.GetRequiredService<AccessPolicyEvaluator>()
                    )
                );
            }
        );
        host.Resolver.Add("decoy@example.com", decoy);
        await host.SeedAsync();
        await host.SeedAsync(decoy);
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        string real = await ErrorShapeAsync(await client.LoginAsync());
        string fake = await ErrorShapeAsync(
            await client.LoginAsync("decoy@example.com")
        );

        Assert.Equal(real, fake);
        Assert.Contains("Authentication.AccessPolicyUnavailable", fake);
    }

    [Fact]
    public async Task APasswordServiceCalledOutsideALoginRouteJudgesNothing()
    {
        // The security drill and a host's own flow call the service with no
        // route that named the Login point.
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(peer, AccessOutcome.Deny);
        await host.SeedAsync();
        await using AsyncServiceScope scope =
            host.App.Services.CreateAsyncScope();

        PasswordLoginResult result = await scope
            .ServiceProvider.GetRequiredService<PasswordCredentialService>()
            .VerifyLoginAsync(
                new(
                    LoginHostDefaults.Login,
                    PasswordFixture.Password,
                    PasswordFixture.NewClient()
                )
            );

        Assert.Equal(PasswordLoginStatus.Succeeded, result.Status);
    }

    [Fact]
    public async Task TheSessionLoginRefusesAPrimaryProofOfASubjectWithAFactorUnderRequireMultiFactor()
    {
        // A host whose own principals ask no factor at session start mints
        // a Primary proof for a subject with a TOTP; outside the zone the
        // session /login must not admit it.
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.RequireMultiFactor,
            more: services =>
            {
                PrimaryAuthority(services);
                HostPrincipals(services);
            }
        );
        await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        Assert.Equal(
            "Authentication.MfaLoginRequired",
            await SessionCodeAsync(
                await SessionLoginAsync(host, client),
                HttpStatusCode.Unauthorized
            )
        );
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        Assert.Equal(
            0,
            await context
                .Set<InteractiveSessionRecord>()
                .CountAsync(row => row.RevokedUtcTicks == null)
        );

        // Inside the zone the same proof signs in.
        peer.Address = Inside;
        using HttpResponseMessage inside = await SessionLoginAsync(
            host,
            client
        );
        Assert.Equal(HttpStatusCode.OK, inside.StatusCode);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task APasskeyLoginWithoutUserVerificationIsRefusedUnderRequireMultiFactor(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Inside };
        var passkeys = new Passkeys();
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.RequireMultiFactor,
            more: services =>
            {
                services.AddSingleton<IPasskeyVerifier>(passkeys);
                PrimaryAuthority(services);
                HostPrincipals(services);
            },
            passkeys: true
        );
        await host.SeedAsync();
        await AddPasskeyAsync(host, passkeys, userVerified: false);
        LoginClient client = await host.ClientAsync(profile);

        // Inside the zone the Primary passkey login is the host's to admit.
        JsonElement inside = await LoginHost.ValueAsync(
            await PasskeyLoginAsync(client)
        );
        client.Remember(inside);

        peer.Address = Outside;
        Assert.Equal(
            "Authentication.AssuranceInsufficient",
            await CodeAsync(
                await PasskeyLoginAsync(client),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Fact]
    public async Task ADenyForAPasskeyOnlySubjectWithoutAVerifierIsAWrongPassword()
    {
        // The host lists passkeys among its methods but registers no
        // verifier, and maps no identity routes: the passkey can never be
        // asked, so the subject has no factor for the password service as
        // for the flow, and the Deny spends the windows as a wrong password
        // does.
        int wrongThrottledAt = await ThrottledAtAsync(
            denied: false,
            passkeyOnly: true
        );
        int deniedThrottledAt = await ThrottledAtAsync(
            denied: true,
            passkeyOnly: true
        );

        Assert.True(wrongThrottledAt > 1);
        Assert.Equal(wrongThrottledAt, deniedThrottledAt);
    }

    [Fact]
    public async Task AWrongPasswordReadsWhatADenyReads()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(peer, AccessOutcome.Deny);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        int before = host.Facts.PrincipalCalls;
        using HttpResponseMessage wrong = await client.LoginAsync(
            password: Wrong
        );
        int wrongReads = host.Facts.PrincipalCalls - before;
        before = host.Facts.PrincipalCalls;
        using HttpResponseMessage denied = await client.LoginAsync();
        int deniedReads = host.Facts.PrincipalCalls - before;

        Assert.Equal(
            await ErrorShapeAsync(wrong),
            await ErrorShapeAsync(denied)
        );
        Assert.True(deniedReads > 0);
        Assert.Equal(deniedReads, wrongReads);
        // One row each: the rejection of the wrong password, the access
        // evaluation of the Deny.
        Assert.Equal(1, await host.F.AuditCountAsync(Rejected));
        Assert.Equal(1, await host.F.AuditCountAsync(Evaluated));
    }

    [Fact]
    public async Task ADenyAsksABlockedSubjectForTheFactorItWasJudgedBy()
    {
        // A blocked subject whose TOTP the blocked offer does not include:
        // inside the zone it is told it is blocked. Outside it, the password
        // service judged it a subject with a factor and gave the windows
        // back, so the flow asks that factor too instead of answering a
        // wrong password; the block is never told.
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            identity: options =>
            {
                options.StepUpMethods = StrongAuthenticationMethods.Primary;
                options.AllowRecoverySessions = false;
            }
        );
        string secret = await host.SeedFactorsAsync();
        host.Resolver.Add(LoginHostDefaults.Login, host.F.Subject, "unpaid");
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        Assert.Equal(
            "Authentication.AccountBlocked",
            await CodeAsync(await client.LoginAsync(), HttpStatusCode.Forbidden)
        );
        peer.Address = Outside;
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        Assert.NotEqual(
            "Authentication.AccountBlocked",
            (
                await LoginHost.ErrorAsync(
                    await client.SecondFactorAsync(
                        "totp",
                        prompt.GetProperty("continuation").GetString()!,
                        host.Code(secret),
                        InteractiveSessionService.NewRequestId()
                    ),
                    HttpStatusCode.Forbidden
                )
            )
                .GetProperty("code")
                .GetString()
        );
    }

    [Fact]
    public async Task ADenyAsksTheFactorAnAuthorityThatNarrowedItsMethodsDoesNotOffer()
    {
        // The host offers no TOTP at step-up and asks no factor at login.
        // Under RequireMultiFactor that is the no-factor path; under a Deny
        // the factor the password service judged the subject by is asked,
        // so the windows it gave back belong to a factor prompt.
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            identity: options =>
                options.StepUpMethods = StrongAuthenticationMethods.Primary,
            more: PrimaryAuthority
        );
        await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        Assert.Equal(
            "secondFactorRequired",
            (await LoginHost.ValueAsync(await client.LoginAsync()))
                .GetProperty("status")
                .GetString()
        );
    }

    [Fact]
    public async Task AnUnknownLoginReadsWhatAKnownOneReads()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(peer, AccessOutcome.Deny);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        int before = host.Facts.PrincipalCalls;
        using HttpResponseMessage known = await client.LoginAsync(
            password: Wrong
        );
        int knownReads = host.Facts.PrincipalCalls - before;
        before = host.Facts.PrincipalCalls;
        using HttpResponseMessage unknown = await client.LoginAsync(
            "nobody@example.com",
            Wrong
        );
        int unknownReads = host.Facts.PrincipalCalls - before;

        Assert.Equal(
            await ErrorShapeAsync(known),
            await ErrorShapeAsync(unknown)
        );
        Assert.True(knownReads > 0);
        Assert.Equal(knownReads, unknownReads);
    }

    [Fact]
    public async Task ADenyRefusesABlockedSubjectAfterItsFactorWithoutTellingTheBlock()
    {
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(peer, AccessOutcome.Deny);
        string secret = await host.SeedFactorsAsync();
        host.Resolver.Add(LoginHostDefaults.Login, host.F.Subject, "unpaid");
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        Assert.Equal(
            "Authentication.AccessDenied",
            await CodeAsync(
                await client.SecondFactorAsync(
                    "totp",
                    prompt.GetProperty("continuation").GetString()!,
                    host.Code(secret),
                    InteractiveSessionService.NewRequestId()
                ),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ADenyRefusesABlockedPasskeySubjectWithoutTellingTheBlock(
        SessionProfile profile
    )
    {
        AccessPeer peer = new() { Address = Inside };
        var passkeys = new Passkeys();
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            more: services => services.AddSingleton<IPasskeyVerifier>(passkeys),
            passkeys: true
        );
        await host.SeedAsync();
        await AddPasskeyAsync(host, passkeys);
        host.Resolver.Add(LoginHostDefaults.Login, host.F.Subject, "unpaid");
        LoginClient client = await host.ClientAsync(profile);

        Assert.Equal(
            "Authentication.AccountBlocked",
            await CodeAsync(
                await PasskeyLoginAsync(client),
                HttpStatusCode.Forbidden
            )
        );
        peer.Address = Outside;
        Assert.Equal(
            "Authentication.AccessDenied",
            await CodeAsync(
                await PasskeyLoginAsync(client),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Fact]
    public async Task AReplayOfALostResponseIsJudgedOnItsOwnRequest()
    {
        AccessPeer peer = new() { Address = Inside };
        await using LoginHost host = await StartAsync(peer, AccessOutcome.Deny);
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        string continuation = (
            await LoginHost.ValueAsync(await client.LoginAsync())
        )
            .GetProperty("continuation")
            .GetString()!;
        string requestId = InteractiveSessionService.NewRequestId();
        string code = host.Code(secret);
        (Dictionary<string, string> Cookies, string Csrf) lost = client.Save();
        Assert.Equal(
            "signedIn",
            (
                await LoginHost.ValueAsync(
                    await client.SecondFactorAsync(
                        "totp",
                        continuation,
                        code,
                        requestId
                    )
                )
            )
                .GetProperty("status")
                .GetString()
        );

        // The response never reached the client, which sends the same
        // request again, now from outside the zone.
        client.Restore(lost);
        peer.Address = Outside;
        Assert.Equal(
            "Authentication.AccessDenied",
            await CodeAsync(
                await client.SecondFactorAsync(
                    "totp",
                    continuation,
                    code,
                    requestId
                ),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Fact]
    public async Task AFactorOutsideTheAllowedFactorsTakesTheNoFactorPath()
    {
        // The subject's TOTP is not an allowed factor: RequireMultiFactor
        // gives it the setup session, as for a subject without a factor.
        AccessPeer peer = new() { Address = Outside };
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.RequireMultiFactor,
            identity: options =>
                options.Mfa.AllowedFactors =
                    StrongAuthenticationMethods.Passkey,
            more: services =>
            {
                PrimaryAuthority(services);
                HostPrincipals(services);
            }
        );
        await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        JsonElement value = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        Assert.True(
            IsSetup(value.GetProperty("session").GetProperty("restriction"))
        );
    }

    // The access policy on any host: one office zone, and one rule that
    // applies the outcome to every login from outside it.
    internal static Action<IServiceCollection> Access(
        AccessPeer peer,
        AccessOutcome? outcome,
        ImmutableArray<AccessRule>? rules = null
    ) =>
        collection =>
        {
            collection.AddSingleton<IStartupFilter>(new AccessPeerFilter(peer));
            collection.AddScoped<IAccessPolicyStore, NoAccessStore>();
            collection.AddTasselliAccess(options =>
            {
                options.AddressSource = ClientAddressSource.SocketPeer;
                options.HostZones =
                [
                    new NetworkZone("office", "Office", ["198.51.100.0/24"]),
                ];
                options.HostRules = rules
                    ?? (outcome is { } value ? [Rule(value)] : []);
            });
        };

    internal static AccessRule Rule(AccessOutcome outcome) =>
        new(
            outcome switch
            {
                AccessOutcome.Deny => "login-deny",
                AccessOutcome.RequireMultiFactor => "login-mfa",
                AccessOutcome.RequireFreshStepUp => "login-fresh",
                _ => "login-allow",
            },
            AccessPoint.Login,
            outcome
        )
        {
            Zone = ZoneCondition.OutsideZone,
            ZoneId = "office",
            StepUpMaximumAge =
                outcome == AccessOutcome.RequireFreshStepUp
                    ? TimeSpan.FromMinutes(1)
                    : null,
        };

    internal static async Task AddPasskeyAsync(
        LoginHost host,
        Passkeys passkeys,
        bool userVerified = true
    )
    {
        AuthenticationAccount account = await host.F.AccountAsync();
        Assert.True(
            await host.F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Passkeys =
                        [
                            new(
                                "credential",
                                "Key",
                                "public-key",
                                host.F.Clock.GetUtcNow(),
                                0,
                                [],
                                userVerified,
                                false,
                                false,
                                "",
                                ""
                            ),
                        ],
                    },
                    account.Version,
                    null,
                    host.F.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        passkeys.Account = await host.F.AccountAsync();
    }

    internal static async Task<HttpResponseMessage> PasskeyLoginAsync(
        LoginClient client
    )
    {
        string path = "/auth/identity/passkey-login/" + client.Profile;
        JsonElement options = await LoginHost.ValueAsync(
            await client.PostAsync(path + "/begin", new { })
        );
        return await client.PostAsync(
            path + "/complete",
            new
            {
                challengeId = options.GetProperty("challengeId").GetString(),
                credential = new { id = "credential" },
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
    }

    // The access policy registered on top of the login host: one office zone
    // and one rule that applies the outcome to every login from outside it.
    private static Task<LoginHost> StartAsync(
        AccessPeer? peer,
        AccessOutcome? outcome,
        Action<IServiceCollection>? more = null,
        Action<TasselliIdentityOptions>? identity = null,
        EmailLinkLoginTests.LinkMailer? mailer = null,
        bool passkeys = false,
        ImmutableArray<AccessRule>? rules = null,
        bool identityRoutes = true
    ) =>
        LoginHost.StartAsync(
            identity: options =>
            {
                options.LoginMethods |= LoginMethods.EmailLink;
                options.EmailLink.MinimumDuration = TimeSpan.Zero;
                if (passkeys)
                {
                    options.LoginMethods |= LoginMethods.Passkey;
                }
                identity?.Invoke(options);
            },
            services: collection =>
            {
                collection.Configure<StrongAuthenticationOptions>(options =>
                {
                    if (passkeys)
                    {
                        options.Methods |= StrongAuthenticationMethods.Passkey;
                    }
                });
                collection.AddSingleton<IEmailLinkLoginMailer>(
                    mailer ?? new EmailLinkLoginTests.LinkMailer()
                );
                // Before AddTasselliAccess, whose registrations yield.
                more?.Invoke(collection);
                if (peer is not null)
                {
                    Access(peer, outcome, rules)(collection);
                }
            },
            reset: true,
            map: MapProof,
            identityRoutes: identityRoutes
        );

    // A host authority that asks no factor at login of anyone.
    private static void PrimaryAuthority(IServiceCollection services) =>
        services.AddScoped<IStrongAuthenticationAuthority, PrimaryOnly>();

    // A host's own principals: the Tasselli ones, without the login
    // assurance a subject with a factor gets, so a Primary login can start
    // a session and only the access policy can refuse it.
    private static void HostPrincipals(IServiceCollection services) =>
        services.AddScoped<ISessionPrincipalSource>(
            provider => new LenientPrincipals(
                ActivatorUtilities.CreateInstance<TasselliSessionPrincipalSource>(
                    provider
                )
            )
        );

    // Attempts of the same login until the name window refuses: wrong
    // passwords, or the correct one under a Deny, which must spend alike.
    private static async Task<int> ThrottledAtAsync(
        bool denied,
        bool passkeyOnly = false
    )
    {
        AccessPeer peer = new() { Address = Outside };
        // Only the name window can refuse: the pair and network windows are
        // wide, and a Deny that gave the name window back would show.
        await using LoginHost host = await StartAsync(
            peer,
            AccessOutcome.Deny,
            identity: options =>
            {
                options.Password.LoginNameLimits =
                [
                    new(TimeSpan.FromHours(1), 3),
                ];
                options.Password.LoginPairLimit = new(
                    TimeSpan.FromHours(1),
                    1000
                );
                options.Password.NetworkLimit = new(
                    TimeSpan.FromHours(1),
                    1000
                );
            },
            more: services =>
                services.Configure<StrongAuthenticationOptions>(options =>
                {
                    if (passkeyOnly)
                    {
                        options.Methods |= StrongAuthenticationMethods.Passkey;
                    }
                }),
            // Passkey listed without a verifier fails MapTasselliIdentity:
            // a host with the login and session routes alone still runs.
            identityRoutes: !passkeyOnly
        );
        await host.SeedAsync();
        if (passkeyOnly)
        {
            await AddPasskeyAsync(host, new Passkeys());
        }
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        for (int attempt = 1; attempt <= 12; attempt++)
        {
            using HttpResponseMessage response = await client.LoginAsync(
                password: denied ? PasswordFixture.Password : Wrong
            );
            if (response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                return attempt;
            }
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }
        throw new InvalidOperationException("The windows never refused.");
    }

    private static async Task<string> LinkAsync(
        LoginClient client,
        EmailLinkLoginTests.LinkMailer mailer
    )
    {
        using HttpResponseMessage requested = await client.PostAsync(
            client.Path("/email-link"),
            new { login = LoginHostDefaults.Login }
        );
        Assert.Equal(HttpStatusCode.Accepted, requested.StatusCode);
        return mailer.Links.Last().Token;
    }

    private static Task<HttpResponseMessage> CompleteLinkAsync(
        LoginClient client,
        string token
    ) =>
        client.PostAsync(
            client.Path("/email-link/complete"),
            new { token, requestId = InteractiveSessionService.NewRequestId() }
        );

    private static string SessionLoginPath(LoginClient client) =>
        "/auth/session/" + client.Profile + "/login";

    // A password proof minted by a host route of its own, which names no
    // access point, for the session /login of a native client.
    private static async Task<HttpResponseMessage> SessionLoginAsync(
        LoginHost host,
        LoginClient client
    )
    {
        _ = host;
        string token;
        using (
            HttpResponseMessage minted = await client.PostAsync(
                "/fixture/proof",
                new { }
            )
        )
        {
            token = (await LoginHost.ValueAsync(minted))
                .GetProperty("token")
                .GetString()!;
        }
        return await client.PostAsync(
            SessionLoginPath(client),
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = token,
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );
    }

    private static void MapProof(WebApplication app) =>
        app.MapPost(
            "/fixture/proof",
            async (
                HttpContext http,
                SessionHttpTransport transport,
                PasswordCredentialService passwords
            ) =>
            {
                PasswordLoginResult result = await passwords.VerifyLoginAsync(
                    new(
                        LoginHostDefaults.Login,
                        PasswordFixture.Password,
                        transport.ReadClient(http, SessionProfile.Native)
                    )
                );
                return Results.Json(
                    new
                    {
                        isSuccess = true,
                        value = new { token = result.Proof!.Token },
                    }
                );
            }
        );

    private static bool IsSetup(JsonElement restriction) =>
        restriction.ValueKind == JsonValueKind.Object
        && restriction.GetProperty("kind")
            is { ValueKind: JsonValueKind.Number or JsonValueKind.String } kind
        && (
            kind.ValueKind == JsonValueKind.Number
                ? kind.GetInt32() == (int)SessionRestrictionKind.SetupRequired
                : kind.GetString()
                    == nameof(SessionRestrictionKind.SetupRequired)
        );

    private static async Task<string> ErrorShapeAsync(
        HttpResponseMessage response
    )
    {
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        JsonElement error = json.RootElement.GetProperty("error");
        return error.GetProperty("code").GetString()
            + "|"
            + error.GetProperty("description").GetString()
            + "|"
            + response.Headers.CacheControl;
    }

    private static async Task<string> CodeAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    ) =>
        (await LoginHost.ErrorAsync(response, status))
            .GetProperty("code")
            .GetString()!;

    // The session routes answer without the result envelope.
    private static async Task<string> SessionCodeAsync(
        HttpResponseMessage response,
        HttpStatusCode status
    )
    {
        string body = await response.Content.ReadAsStringAsync();
        Assert.True(status == response.StatusCode, body);
        using var json = JsonDocument.Parse(body);
        JsonElement root = json.RootElement;
        return
            root.TryGetProperty("error", out JsonElement error)
            && error.ValueKind == JsonValueKind.Object
            ? error.GetProperty("code").GetString()!
            : root.GetProperty("code").GetString()!;
    }

    // Fails for a request with a subject, as an outage after the credential
    // would; the route's own check, with none, passes. While Failing is
    // false it passes everything.
    internal sealed class SubjectBreaker(
        AccessPolicyEvaluator inner,
        BreakerSwitch? on = null
    ) : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) =>
            request.Subject is not null && (on?.Failing ?? true)
                ? throw new InvalidOperationException("policy store down")
                : inner.EvaluateAsync(request, cancellationToken);
    }

    internal sealed class BreakerSwitch
    {
        public bool Failing { get; set; }
    }

    // Asserts the account's first passkey with user verification: for a
    // discoverable login, the account the test seeded.
    internal sealed class Passkeys : IPasskeyVerifier
    {
        public AuthenticationAccount? Account { get; set; }

        public Task<PasskeyOptions> CreateRegistrationAsync(
            AuthenticationAccount account,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<PasskeyCredential> VerifyRegistrationAsync(
            AuthenticationAccount account,
            string state,
            string credentialJson,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<PasskeyOptions> CreateAssertionAsync(
            string authority,
            AuthenticationAccount? account,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new PasskeyOptions("{\"challenge\":\"AAAA\"}", "state")
            );

        public Task<VerifiedPasskey> VerifyAssertionAsync(
            string authority,
            AuthenticationAccount? account,
            string state,
            string credentialJson,
            CancellationToken cancellationToken
        )
        {
            AuthenticationAccount found = account ?? Account!;
            return Task.FromResult(
                new VerifiedPasskey(found, found.Passkeys[0])
            );
        }
    }

    private sealed class Signals : ISecuritySignalWriter
    {
        public ConcurrentQueue<SecuritySignal> Written { get; } = new();

        public bool TryWrite(SecuritySignal signal)
        {
            Written.Enqueue(signal);
            return true;
        }
    }

    // Fails the Login point for every request, with or without a subject.
    private sealed class LoginBreaker(AccessPolicyEvaluator inner)
        : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) =>
            request.Point == AccessPoint.Login
                ? throw new InvalidOperationException("policy store down")
                : inner.EvaluateAsync(request, cancellationToken);
    }

    // Asks no second factor at login, whatever the subject has.
    private sealed class PrimaryOnly(TasselliAuthenticationPolicy policy)
        : IStrongAuthenticationAuthority
    {
        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => throw AuthenticationPolicyEvaluator.Denied();

        public async Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        )
        {
            AuthenticationPolicy answer = await policy.AuthorizeAsync(
                actor,
                subject,
                operation,
                cancellationToken
            );
            return operation == AuthenticationOperation.Login
                ? answer with
                {
                    RequiredAssurance = AuthenticationAssurance.Primary,
                }
                : answer;
        }
    }

    private sealed class LenientPrincipals(ISessionPrincipalSource inner)
        : ISessionPrincipalSource
    {
        public async Task<SessionPrincipal?> ResolveAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) =>
            await inner.ResolveAsync(subject, applicationId, cancellationToken)
                is { } principal
                ? principal with
                {
                    Policy = principal.Policy with
                    {
                        LoginRequiredAssurance = null,
                    },
                }
                : null;
    }

    // A continuation store that keeps no access decision, as one written
    // before the upgrade.
    private sealed class ForgetfulStore(
        IDbContextFactory<PasswordContext> factory,
        IAuthenticationStateProtector protector,
        IStrongAuthenticationStore accounts
    ) : ILoginContinuationStore
    {
        private readonly EfLoginContinuationStore<PasswordContext> _inner = new(
            factory,
            protector
        )
        {
            Accounts = accounts as EfStrongAuthenticationStore<PasswordContext>,
        };

        public Task CreateAsync(
            LoginContinuation continuation,
            CancellationToken cancellationToken
        ) =>
            _inner.CreateAsync(
                continuation with
                {
                    Access = null,
                },
                cancellationToken
            );

        public Task<LoginContinuation?> FindAsync(
            Guid id,
            CancellationToken cancellationToken
        ) => _inner.FindAsync(id, cancellationToken);

        public Task<LoginContinuation?> TryReserveAttemptAsync(
            Guid id,
            long version,
            string challengeId,
            string? requestHash,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) =>
            _inner.TryReserveAttemptAsync(
                id,
                version,
                challengeId,
                requestHash,
                now,
                maximumAttempts,
                cancellationToken
            );

        public Task<bool> TryReleaseRequestAsync(
            Guid id,
            long version,
            CancellationToken cancellationToken
        ) => _inner.TryReleaseRequestAsync(id, version, cancellationToken);

        public Task<bool> TryConsumeAsync(
            Guid id,
            string challengeId,
            string receiptRequestHash,
            string receiptProof,
            DateTimeOffset receiptUntil,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            _inner.TryConsumeAsync(
                id,
                challengeId,
                receiptRequestHash,
                receiptProof,
                receiptUntil,
                now,
                cancellationToken
            );

        public Task DiscardAsync(
            Guid id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => _inner.DiscardAsync(id, now, cancellationToken);

        public Task<int> PurgeAsync(
            DateTimeOffset expiredBefore,
            CancellationToken cancellationToken
        ) => _inner.PurgeAsync(expiredBefore, cancellationToken);
    }
}
