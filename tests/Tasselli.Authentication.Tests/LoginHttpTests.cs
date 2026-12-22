using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Section 6.1 to 6.3a: MapTasselliLogin over the real stores (SQLite), the
// Tasselli default authority and principal source, on both profiles.
public sealed partial class LoginHttpTests
{
    private const string Login = "alice@example.com";
    private const string RecoveryCode = "0123456789ABCDEF0123456789ABCDEF";
    private const string Wrong = "wrong password value";

    private static readonly string[] RejectedClientCodes =
    [
        "Authentication.ClientRejected",
        "Authentication.CsrfRejected",
    ];

    public static TheoryData<SessionProfile> Profiles =>
        [SessionProfile.Browser, SessionProfile.Native];

    [Theory]
    [InlineData("signedIn")]
    [InlineData("secondFactorRequired")]
    [InlineData("blocked")]
    public async Task ThePasswordRouteAnswersOnlyAfterTheReleaseEnded(
        string outcome
    )
    {
        var release = new TaskCompletionSource();
        var limiter = new ParallelLimiter(true, release.Task);
        await using LoginHost host = await LoginHost.StartAsync(
            services: services =>
                services.AddSingleton<IAuthenticationAttemptLimiter>(limiter)
        );
        if (outcome == "secondFactorRequired")
        {
            await host.SeedFactorsAsync();
        }
        else
        {
            await host.SeedAsync();
        }
        if (outcome == "blocked")
        {
            host.Resolver.Add(Login, host.F.Subject, "suspended");
        }
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        Task<HttpResponseMessage> login = client.LoginAsync();
        await limiter.Started.WaitAsync(TimeSpan.FromSeconds(30));
        // Time for a route that did not wait to answer.
        await Task.WhenAny(login, Task.Delay(TimeSpan.FromSeconds(1)));
        bool early = login.IsCompleted;
        release.SetResult();

        using HttpResponseMessage response = await login;
        Assert.False(early);
        if (outcome == "blocked")
        {
            await LoginHost.ErrorAsync(response, HttpStatusCode.Forbidden);
        }
        else
        {
            Assert.Equal(
                outcome,
                (await LoginHost.ValueAsync(response))
                    .GetProperty("status")
                    .GetString()
            );
        }
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task PasswordLoginSignsInWithOneVerifyAndTheGrantShape(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync();
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);

        using HttpResponseMessage response = await client.LoginAsync();
        JsonElement value = await LoginHost.ValueAsync(response);

        Assert.Equal(1, host.F.Hasher.Verifies);
        Assert.Equal("status", value.EnumerateObject().First().Name);
        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        Assert.Equal(
            TestUserIds.Text("user-1"),
            value.GetProperty("session").GetProperty("userId").GetString()
        );
        // Section 9 is not part of this package: no context member.
        Assert.False(value.TryGetProperty("context", out _));
        if (profile == SessionProfile.Browser)
        {
            Assert.False(
                string.IsNullOrEmpty(value.GetProperty("csrfToken").GetString())
            );
            Assert.False(value.TryGetProperty("accessToken", out _));
        }
        else
        {
            Assert.False(value.TryGetProperty("csrfToken", out _));
            foreach (
                string name in new[]
                {
                    "accessToken",
                    "refreshToken",
                    "binding",
                }
            )
            {
                Assert.False(
                    string.IsNullOrEmpty(value.GetProperty(name).GetString())
                );
            }
        }
        // The session is real: the identity state answers with it.
        client.Remember(value);
        JsonElement state = await LoginHost.ValueAsync(
            await client.SendAsync("/auth/identity/state")
        );
        Assert.Equal(
            TestUserIds.Text("user-1"),
            state.GetProperty("userId").GetString()
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AnonymousFailuresAnswerAlikeAfterOneVerifyEach(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync();
        await host.SeedAsync();
        // No password, an unsupported stored hash and a blocked account.
        host.Resolver.Add(
            "bob@example.com",
            new("cloud", TestUserIds.Of("user-2"))
        );
        AuthenticationSubject unsupported = new(
            "cloud",
            TestUserIds.Of("user-3")
        );
        host.Resolver.Add("carol@example.com", unsupported);
        await host.F.PasswordStore.WriteAsync(
            new(
                unsupported,
                PasswordWriteKind.Set,
                "$argon2id$v=19$m=4096,t=5,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                host.F.Clock.GetUtcNow()
            )
            {
                ActorKey = "test:seed",
            },
            default
        );
        AuthenticationSubject blocked = new("cloud", TestUserIds.Of("user-4"));
        host.Resolver.Add("blocked@example.com", blocked, "suspended");
        await host.SeedAsync(blocked);
        LoginClient client = await host.ClientAsync(profile);
        (string Login, string Password)[] cases =
        [
            ("nobody@example.com", PasswordFixture.Password),
            ("bob@example.com", PasswordFixture.Password),
            (Login, Wrong),
            ("carol@example.com", PasswordFixture.Password),
            ("blocked@example.com", Wrong),
        ];

        string? shape = null;
        for (int i = 0; i < cases.Length; i++)
        {
            using HttpResponseMessage response = await client.LoginAsync(
                cases[i].Login,
                cases[i].Password
            );
            JsonElement error = await LoginHost.ErrorAsync(
                response,
                HttpStatusCode.BadRequest
            );
            Assert.Equal(
                "Authentication.InvalidCredentials",
                error.GetProperty("code").GetString()
            );
            Assert.Equal(i + 1, host.F.Hasher.Verifies);
            string description = error.GetProperty("description").GetString()!;
            Assert.Equal(shape ??= description, description);
        }
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task TheLoginLimitAnswers429WithRetryAfterAndBadClientsSpendNoAttempt(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
                options.Password.LoginNameLimits = [
                    new(TimeSpan.FromHours(1), 2),
                ]
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);

        // Client and body rejections run before any verification or limit.
        for (int round = 0; round < 3; round++)
        {
            using HttpResponseMessage rejected = await client.LoginAsync(
                client: ClientFault.Rejected
            );
            JsonElement error = await LoginHost.ErrorAsync(
                rejected,
                HttpStatusCode.Forbidden
            );
            Assert.Contains(
                error.GetProperty("code").GetString(),
                RejectedClientCodes
            );
            foreach (
                object body in new object[]
                {
                    new { login = Login },
                    new
                    {
                        login = Login,
                        password = Wrong,
                        requestId = InteractiveSessionService.NewRequestId(),
                        unknown = 1,
                    },
                    new
                    {
                        login = Login,
                        password = Wrong,
                        requestId = "short",
                    },
                    new
                    {
                        login = Login,
                        password = Wrong,
                        requestId = InteractiveSessionService.NewRequestId(),
                        context = new { text = new string('x', 5000) },
                    },
                }
            )
            {
                using HttpResponseMessage malformed = await client.PostAsync(
                    client.Path("/password"),
                    body
                );
                Assert.Equal(
                    "Authentication.InvalidInput",
                    (
                        await LoginHost.ErrorAsync(
                            malformed,
                            HttpStatusCode.BadRequest
                        )
                    )
                        .GetProperty("code")
                        .GetString()
                );
            }
        }
        Assert.Equal(0, host.F.Hasher.Verifies);

        for (int attempt = 0; attempt < 2; attempt++)
        {
            using HttpResponseMessage failed = await client.LoginAsync(
                password: Wrong
            );
            await LoginHost.ErrorAsync(failed, HttpStatusCode.BadRequest);
        }
        using HttpResponseMessage limited = await client.LoginAsync(
            password: Wrong
        );
        Assert.NotNull(limited.Headers.RetryAfter);
        Assert.Equal(
            "Authentication.AttemptsExceeded",
            (
                await LoginHost.ErrorAsync(
                    limited,
                    HttpStatusCode.TooManyRequests
                )
            )
                .GetProperty("code")
                .GetString()
        );
        Assert.Equal(2, host.F.Hasher.Verifies);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ADisabledPasswordMethodAnswers403BeforeAnyAttempt(
        SessionProfile profile
    )
    {
        await DisabledAsync(profile, true);
        await DisabledAsync(profile, false);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task SecondFactorSignsInAndALostResponseRetryReturnsTheSameSession(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync();
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);

        using HttpResponseMessage first = await client.LoginAsync();
        JsonElement prompt = await LoginHost.ValueAsync(first);
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        Assert.Equal(
            ["totp", "recovery"],
            prompt
                .GetProperty("methods")
                .EnumerateArray()
                .Select(m => m.GetString()!)
        );
        Assert.False(prompt.TryGetProperty("session", out _));
        Assert.True(prompt.TryGetProperty("expiresAt", out _));
        string continuation = prompt.GetProperty("continuation").GetString()!;
        string requestId = InteractiveSessionService.NewRequestId();

        // A wrong code frees the requestId; the correct one signs in.
        using HttpResponseMessage wrong = await client.SecondFactorAsync(
            "totp",
            continuation,
            host.Code(secret, -20),
            requestId
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            (await LoginHost.ErrorAsync(wrong, HttpStatusCode.BadRequest))
                .GetProperty("code")
                .GetString()
        );
        (Dictionary<string, string> Cookies, string Csrf) lost = client.Save();
        using HttpResponseMessage right = await client.SecondFactorAsync(
            "totp",
            continuation,
            host.Code(secret),
            requestId
        );
        JsonElement signedIn = await LoginHost.ValueAsync(right);
        // The response never reached the client: it keeps its old context.
        client.Restore(lost);
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
        string id = signedIn
            .GetProperty("session")
            .GetProperty("id")
            .GetString()!;

        // The response was lost: the same requestId gets the same session.
        using HttpResponseMessage retried = await client.SecondFactorAsync(
            "totp",
            continuation,
            host.Code(secret),
            requestId
        );
        Assert.Equal(
            id,
            (await LoginHost.ValueAsync(retried))
                .GetProperty("session")
                .GetProperty("id")
                .GetString()
        );
        client.Restore(lost);
        // Another requestId on the spent continuation gets nothing.
        using HttpResponseMessage other = await client.SecondFactorAsync(
            "totp",
            continuation,
            host.Code(secret),
            InteractiveSessionService.NewRequestId()
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            (await LoginHost.ErrorAsync(other, HttpStatusCode.BadRequest))
                .GetProperty("code")
                .GetString()
        );
        Assert.Equal(1, host.F.Hasher.Verifies);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task RecoveryCodeSignsInADegradedSessionOnlyWhileAllowed(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync();
        await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);
        string continuation = (
            await LoginHost.ValueAsync(await client.LoginAsync())
        )
            .GetProperty("continuation")
            .GetString()!;

        JsonElement signedIn = await LoginHost.ValueAsync(
            await client.SecondFactorAsync(
                "recovery",
                continuation,
                RecoveryCode,
                InteractiveSessionService.NewRequestId()
            )
        );

        client.Remember(signedIn);
        Assert.True(
            (
                await LoginHost.ValueAsync(
                    await client.SendAsync("/auth/identity/state")
                )
            )
                .GetProperty("degradedRecovery")
                .GetBoolean()
        );

        await using LoginHost closed = await LoginHost.StartAsync(
            identity: options => options.AllowRecoverySessions = false
        );
        await closed.SeedFactorsAsync();
        LoginClient other = await closed.ClientAsync(profile);
        JsonElement prompt = await LoginHost.ValueAsync(
            await other.LoginAsync()
        );
        Assert.Equal(
            ["totp"],
            prompt
                .GetProperty("methods")
                .EnumerateArray()
                .Select(m => m.GetString()!)
        );
        using HttpResponseMessage refused = await other.SecondFactorAsync(
            "recovery",
            prompt.GetProperty("continuation").GetString()!,
            RecoveryCode,
            InteractiveSessionService.NewRequestId()
        );
        Assert.Equal(
            "Authentication.MethodUnavailable",
            (await LoginHost.ErrorAsync(refused, HttpStatusCode.Forbidden))
                .GetProperty("code")
                .GetString()
        );
    }

    // A subject whose only factor is a lost passkey signs in with a recovery
    // code. With the replacement on, the Recovery session enrolls a TOTP and
    // then removes the passkey; it can never remove first, remove the new
    // factor, or regenerate recovery codes.
    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ARecoverySessionReplacesALostFactorOnlyWhenEnabled(
        SessionProfile profile
    )
    {
        var events = new RecordedEvents();
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
            {
                options.Mfa.Required = true;
                options.AllowRecoveryFactorReplacement = true;
            },
            services: services =>
                services.AddSingleton<ISecurityEventObserver>(events)
        );
        LoginClient client = await RecoveryLoginAsync(host, profile);

        using (
            HttpResponseMessage early = await client.DeleteAsync(
                "/auth/identity/factors/lost-key"
            )
        )
        {
            Assert.Equal(
                "Authentication.FactorRequired",
                (await LoginHost.ErrorAsync(early, HttpStatusCode.Conflict))
                    .GetProperty("code")
                    .GetString()
            );
        }
        using (
            HttpResponseMessage codes = await client.PostAsync(
                "/auth/identity/factors/recovery-codes",
                new { }
            )
        )
        {
            Assert.Equal(
                "Authentication.StepUpRequired",
                (await LoginHost.ErrorAsync(codes, HttpStatusCode.Unauthorized))
                    .GetProperty("code")
                    .GetString()
            );
        }
        // A Recovery session has no primary proof to offer, so its
        // enrollment never raises it to MultiFactor.
        using (
            HttpResponseMessage reauthentication = await client.PostAsync(
                "/auth/identity/reauthentication/password",
                new { password = PasswordFixture.Password }
            )
        )
        {
            Assert.False(reauthentication.IsSuccessStatusCode);
        }
        host.F.Clock.Advance(TimeSpan.FromMinutes(1));
        JsonElement totp = await LoginHost.ValueAsync(
            await client.PostAsync(
                "/auth/identity/factors/totp/enrollment",
                new { name = "New phone" }
            )
        );
        JsonElement enrolled = await LoginHost.ValueAsync(
            await client.PostAsync(
                "/auth/identity/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = host.Code(
                        totp.GetProperty("sharedSecret").GetString()!
                    ),
                }
            )
        );
        Assert.True(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.False(enrolled.TryGetProperty("session", out _));
        using (
            HttpResponseMessage removed = await client.DeleteAsync(
                "/auth/identity/factors/lost-key"
            )
        )
        {
            Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        }
        AuthenticationAccount account = await host.F.AccountAsync();
        Assert.Empty(account.Passkeys);
        string replacement = account.Totp!.Id;
        using (
            HttpResponseMessage last = await client.DeleteAsync(
                "/auth/identity/factors/" + replacement
            )
        )
        {
            Assert.Equal(HttpStatusCode.Conflict, last.StatusCode);
        }
        Assert.Equal(
            1,
            await host.F.AuditCountAsync("Authentication.RecoveryFactorRemoved")
        );
        Assert.Equal(
            0,
            await host.F.AuditCountAsync("Authentication.FactorRemoved")
        );
        Assert.Equal(
            1,
            await host.F.AuditCountAsync("Authentication.RecoveryTotpEnrolled")
        );
        Assert.Equal(
            0,
            await host.F.AuditCountAsync("Authentication.TotpEnrolled")
        );
        Assert.Equal(
            [
                (SecurityEventKind.FactorEnrolled, true),
                (SecurityEventKind.FactorRemoved, true),
            ],
            events.Items.Select(item => (item.Kind, item.RecoveryReplacement))
        );

        // With RevokeAll the enrollment ends every session, this one too, so
        // the lost factor is removed after a new login with the new factor.
        await using LoginHost revoking = await LoginHost.StartAsync(
            identity: options =>
            {
                options.Mfa.Required = true;
                options.AllowRecoveryFactorReplacement = true;
                options.FactorChangeEffect =
                    FactorChangeSessionEffect.RevokeAll;
            }
        );
        LoginClient ended = await RecoveryLoginAsync(revoking, profile);
        revoking.F.Clock.Advance(TimeSpan.FromMinutes(1));
        JsonElement begun = await LoginHost.ValueAsync(
            await ended.PostAsync(
                "/auth/identity/factors/totp/enrollment",
                new { name = "New phone" }
            )
        );
        await LoginHost.ValueAsync(
            await ended.PostAsync(
                "/auth/identity/factors/totp/enrollment/complete",
                new
                {
                    challengeId = begun.GetProperty("challengeId").GetString(),
                    code = revoking.Code(
                        begun.GetProperty("sharedSecret").GetString()!
                    ),
                }
            )
        );
        using (
            HttpResponseMessage gone = await ended.DeleteAsync(
                "/auth/identity/factors/lost-key"
            )
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, gone.StatusCode);
        }
        Assert.Single((await revoking.F.AccountAsync()).Passkeys);

        // Off by default: the Recovery session cannot enroll at all.
        await using LoginHost closed = await LoginHost.StartAsync(
            identity: options => options.Mfa.Required = true
        );
        LoginClient other = await RecoveryLoginAsync(closed, profile);
        using HttpResponseMessage refused = await other.PostAsync(
            "/auth/identity/factors/totp/enrollment",
            new { name = "New phone" }
        );
        Assert.Equal(
            "Authentication.StepUpRequired",
            (await LoginHost.ErrorAsync(refused, HttpStatusCode.Unauthorized))
                .GetProperty("code")
                .GetString()
        );
    }

    // A TOTP-only subject lost the phone. Its Recovery session swaps the one
    // TOTP atomically: the old one goes only when a new code is proven, in
    // one commit that also ends the subject's other sessions. Expired,
    // wrong, stale and replayed completions leave the old TOTP in place.
    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ARecoverySessionSwapsTheOnlyTotpAndEndsOtherSessions(
        SessionProfile profile
    )
    {
        var events = new RecordedEvents();
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
            {
                options.Mfa.Required = true;
                options.AllowRecoveryFactorReplacement = true;
            },
            services: services =>
                services.AddSingleton<ISecurityEventObserver>(events)
        );
        string old = await host.SeedFactorsAsync();

        // Device A signs in with the old TOTP; at MultiFactor it cannot swap.
        LoginClient device = await host.ClientAsync(profile);
        device.Remember(
            await LoginHost.ValueAsync(
                await device.SecondFactorAsync(
                    "totp",
                    (await LoginHost.ValueAsync(await device.LoginAsync()))
                        .GetProperty("continuation")
                        .GetString()!,
                    host.Code(old),
                    InteractiveSessionService.NewRequestId()
                )
            )
        );
        using (
            HttpResponseMessage strong = await device.PostAsync(
                "/auth/identity/factors/totp/enrollment",
                new { name = "Second phone" }
            )
        )
        {
            Assert.Equal(
                "Authentication.FactorAlreadyExists",
                (await LoginHost.ErrorAsync(strong, HttpStatusCode.Conflict))
                    .GetProperty("code")
                    .GetString()
            );
        }

        // Device B signs in with the recovery code.
        LoginClient recovery = await host.ClientAsync(profile);
        recovery.Remember(
            await LoginHost.ValueAsync(
                await recovery.SecondFactorAsync(
                    "recovery",
                    (await LoginHost.ValueAsync(await recovery.LoginAsync()))
                        .GetProperty("continuation")
                        .GetString()!,
                    RecoveryCode,
                    InteractiveSessionService.NewRequestId()
                )
            )
        );
        async Task<JsonElement> BeginAsync() =>
            await LoginHost.ValueAsync(
                await recovery.PostAsync(
                    "/auth/identity/factors/totp/enrollment",
                    new { name = "New phone" }
                )
            );
        Task<HttpResponseMessage> CompleteAsync(
            JsonElement begun,
            string code
        ) =>
            recovery.PostAsync(
                "/auth/identity/factors/totp/enrollment/complete",
                new
                {
                    challengeId = begun.GetProperty("challengeId").GetString(),
                    code,
                }
            );
        string Secret(JsonElement begun) =>
            begun.GetProperty("sharedSecret").GetString()!;
        async Task OldTotpStaysAsync() =>
            Assert.Equal("totp", (await host.F.AccountAsync()).Totp!.Id);

        JsonElement expired = await BeginAsync();
        host.F.Clock.Advance(TimeSpan.FromMinutes(6));
        // Past the access lifetime: both devices refresh, so later answers
        // come from the swap, not from an expired access token.
        await recovery.RefreshedAsync();
        await device.RefreshedAsync();
        using (
            HttpResponseMessage late = await CompleteAsync(
                expired,
                host.Code(Secret(expired))
            )
        )
        {
            Assert.False(late.IsSuccessStatusCode);
        }
        await OldTotpStaysAsync();

        JsonElement wrong = await BeginAsync();
        using (
            HttpResponseMessage refused = await CompleteAsync(
                wrong,
                host.Code(old)
            )
        )
        {
            Assert.False(refused.IsSuccessStatusCode);
        }
        await OldTotpStaysAsync();

        JsonElement first = await BeginAsync();
        JsonElement stale = await BeginAsync();
        await LoginHost.ValueAsync(
            await CompleteAsync(first, host.Code(Secret(first)))
        );
        using (
            HttpResponseMessage second = await CompleteAsync(
                stale,
                host.Code(Secret(stale))
            )
        )
        {
            Assert.False(second.IsSuccessStatusCode);
        }
        using (
            HttpResponseMessage replay = await CompleteAsync(
                first,
                host.Code(Secret(first))
            )
        )
        {
            Assert.False(replay.IsSuccessStatusCode);
        }
        AuthenticationAccount account = await host.F.AccountAsync();
        Assert.Equal(Secret(first), account.Totp!.Secret);
        Assert.Equal(
            1,
            await host.F.AuditCountAsync("Authentication.RecoveryTotpReplaced")
        );
        Assert.Equal(
            [
                (SecurityEventKind.FactorEnrolled, true),
                (SecurityEventKind.FactorRemoved, true),
            ],
            events.Items.Select(item => (item.Kind, item.RecoveryReplacement))
        );

        // Device A's session ended with the swap, under FactorChangeEffect
        // Preserve; the Recovery session stays.
        using (
            HttpResponseMessage ended = await device.SendAsync(
                "/auth/identity/state"
            )
        )
        {
            Assert.Equal(HttpStatusCode.Unauthorized, ended.StatusCode);
        }
        using (HttpResponseMessage refresh = await device.RefreshAsync())
        {
            Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
        }
        await LoginHost.ValueAsync(
            await recovery.SendAsync("/auth/identity/state")
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AForeignClientSpendsNoAttemptAndFiveWrongCodesEndTheLogin(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
                options.SecondFactorPairLimit = new(
                    TimeSpan.FromMinutes(15),
                    50
                )
        );
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);
        LoginClient stranger = await host.ClientAsync(profile);
        string continuation = (
            await LoginHost.ValueAsync(await client.LoginAsync())
        )
            .GetProperty("continuation")
            .GetString()!;

        for (int round = 0; round < 6; round++)
        {
            using HttpResponseMessage foreign =
                await stranger.SecondFactorAsync(
                    "totp",
                    continuation,
                    host.Code(secret),
                    InteractiveSessionService.NewRequestId()
                );
            await LoginHost.ErrorAsync(foreign, HttpStatusCode.BadRequest);
        }
        for (int round = 0; round < 5; round++)
        {
            using HttpResponseMessage wrong = await client.SecondFactorAsync(
                "totp",
                continuation,
                host.Code(secret, -20),
                InteractiveSessionService.NewRequestId()
            );
            await LoginHost.ErrorAsync(wrong, HttpStatusCode.BadRequest);
        }

        using HttpResponseMessage exhausted = await client.SecondFactorAsync(
            "totp",
            continuation,
            host.Code(secret),
            InteractiveSessionService.NewRequestId()
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            (await LoginHost.ErrorAsync(exhausted, HttpStatusCode.BadRequest))
                .GetProperty("code")
                .GetString()
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ABlockedAccountIsRevealedOnlyAfterEveryFactor(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync();
        AuthenticationSubject plain = new("cloud", TestUserIds.Of("user-4"));
        host.Resolver.Add("plain@example.com", plain, "suspended");
        await host.SeedAsync(plain);
        AuthenticationSubject factor = new("cloud", TestUserIds.Of("user-5"));
        host.Resolver.Add("factor@example.com", factor, "unpaid");
        string secret = await host.SeedFactorsAsync(factor);
        LoginClient client = await host.ClientAsync(profile);

        // Without a factor the block answers right after the password.
        using HttpResponseMessage direct = await client.LoginAsync(
            "plain@example.com"
        );
        JsonElement error = await LoginHost.ErrorAsync(
            direct,
            HttpStatusCode.Forbidden
        );
        Assert.Equal(
            "Authentication.AccountBlocked",
            error.GetProperty("code").GetString()
        );
        Assert.Equal("suspended", error.GetProperty("reason").GetString());

        // With a factor the prompt looks like an active subject's.
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync("factor@example.com")
        );
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        string continuation = prompt.GetProperty("continuation").GetString()!;
        using HttpResponseMessage wrong = await client.SecondFactorAsync(
            "totp",
            continuation,
            host.Code(secret, -20),
            InteractiveSessionService.NewRequestId()
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            (await LoginHost.ErrorAsync(wrong, HttpStatusCode.BadRequest))
                .GetProperty("code")
                .GetString()
        );
        using HttpResponseMessage revealed = await client.SecondFactorAsync(
            "totp",
            continuation,
            host.Code(secret),
            InteractiveSessionService.NewRequestId()
        );
        JsonElement blocked = await LoginHost.ErrorAsync(
            revealed,
            HttpStatusCode.Forbidden
        );
        Assert.Equal("unpaid", blocked.GetProperty("reason").GetString());
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ASecondRequestWithTheSameRequestIdWhileOneIsInFlightIsAConflict(
        SessionProfile profile
    )
    {
        var gate = new ConsumeGate();
        await using LoginHost host = await LoginHost.StartAsync(
            services: services =>
            {
                services.RemoveAll<ILoginContinuationStore>();
                services.AddScoped<ILoginContinuationStore>(
                    provider => new GatedStore(
                        new EfLoginContinuationStore<PasswordContext>(
                            provider.GetRequiredService<
                                IDbContextFactory<PasswordContext>
                            >(),
                            provider.GetRequiredService<IAuthenticationStateProtector>()
                        ),
                        gate
                    )
                );
            }
        );
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);
        string continuation = (
            await LoginHost.ValueAsync(await client.LoginAsync())
        )
            .GetProperty("continuation")
            .GetString()!;
        string requestId = InteractiveSessionService.NewRequestId();
        string code = host.Code(secret);
        gate.Block = true;

        Task<HttpResponseMessage> first = client.SecondFactorAsync(
            "totp",
            continuation,
            code,
            requestId
        );
        await gate.Entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        using HttpResponseMessage second = await client.SecondFactorAsync(
            "totp",
            continuation,
            code,
            requestId
        );
        Assert.Equal(
            "Authentication.Conflict",
            (await LoginHost.ErrorAsync(second, HttpStatusCode.Conflict))
                .GetProperty("code")
                .GetString()
        );
        (Dictionary<string, string> Cookies, string Csrf) lost = client.Save();
        gate.Release.TrySetResult();
        JsonElement signedIn = await LoginHost.ValueAsync(await first);
        client.Restore(lost);

        // The continuation was not consumed by the loser: the retry gets the
        // session of the winner.
        using HttpResponseMessage retried = await client.SecondFactorAsync(
            "totp",
            continuation,
            code,
            requestId
        );
        Assert.Equal(
            signedIn.GetProperty("session").GetProperty("id").GetString(),
            (await LoginHost.ValueAsync(retried))
                .GetProperty("session")
                .GetProperty("id")
                .GetString()
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task TheSessionLimitAnswers409(SessionProfile profile)
    {
        await using LoginHost host = await LoginHost.StartAsync(
            services: services =>
                services.Configure<InteractiveSessionOptions>(options =>
                    options.MaximumSessions = 1
                )
        );
        await host.SeedAsync();
        LoginClient first = await host.ClientAsync(profile);
        await LoginHost.ValueAsync(await first.LoginAsync());
        LoginClient second = await host.ClientAsync(profile);

        using HttpResponseMessage response = await second.LoginAsync();

        Assert.Equal(
            "Authentication.SessionLimit",
            (await LoginHost.ErrorAsync(response, HttpStatusCode.Conflict))
                .GetProperty("code")
                .GetString()
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task APrimaryOlderThanTheLoginPolicyAgeRestartsTheLogin(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(
            services: services =>
                services.AddScoped<
                    IStrongAuthenticationAuthority,
                    ShortAgeAuthority
                >()
        );
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);
        string continuation = (
            await LoginHost.ValueAsync(await client.LoginAsync())
        )
            .GetProperty("continuation")
            .GetString()!;
        host.F.Clock.Advance(TimeSpan.FromSeconds(40));

        using HttpResponseMessage response = await client.SecondFactorAsync(
            "totp",
            continuation,
            host.Code(secret),
            InteractiveSessionService.NewRequestId()
        );

        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            (await LoginHost.ErrorAsync(response, HttpStatusCode.Unauthorized))
                .GetProperty("code")
                .GetString()
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task APasskeyWithoutUserVerificationIsInsufficientAtTheSecondFactor(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(
            services: services =>
            {
                services.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |= StrongAuthenticationMethods.Passkey
                );
                services.AddSingleton<IPasskeyVerifier, UnverifiedPasskeys>();
            }
        );
        await host.SeedAsync();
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
                                false,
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
        LoginClient client = await host.ClientAsync(profile);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        Assert.Equal(
            ["passkey"],
            prompt
                .GetProperty("methods")
                .EnumerateArray()
                .Select(method => method.GetString()!)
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
            "Authentication.AssuranceInsufficient",
            (await LoginHost.ErrorAsync(complete, HttpStatusCode.BadRequest))
                .GetProperty("code")
                .GetString()
        );
    }

    [Fact]
    public async Task AnInvalidProviderResultIsAHostConfigurationErrorNotAnEnvelope()
    {
        await using LoginHost host = await LoginHost.StartAsync(
            services: services =>
                services.AddScoped<IIdentityPolicyProvider, EmptyFactorPolicy>()
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.LoginAsync()
        );
    }

    [Fact]
    public async Task EveryMapCallNamesItsMissingDependencyAtMapTime()
    {
        Assert.Contains(
            "AddTasselliIdentity before MapTasselliLogin",
            await MapErrorAsync(null, app => app.MapTasselliLogin())
        );
        Assert.Contains(
            "AddTasselliIdentity before MapTasselliPasswordRoutes",
            await MapErrorAsync(null, app => app.MapTasselliPasswordRoutes())
        );
        static void bare(IServiceCollection services) =>
            services.AddTasselliIdentity(_ => { }, passwords: false);
        Assert.Contains(
            "ILoginContinuationStore",
            await MapErrorAsync(bare, app => app.MapTasselliLogin())
        );
        Assert.Contains(
            "AddTasselliIdentity with passwords",
            await MapErrorAsync(bare, app => app.MapTasselliPasswordRoutes())
        );
        Assert.Contains(
            "IAuthenticationAttemptLimiter",
            await MapErrorAsync(
                services =>
                {
                    services.AddTasselliIdentity(_ => { }, passwords: false);
                    services.AddSingleton<ILoginContinuationStore>(
                        new GatedStore(null!, new ConsumeGate())
                    );
                },
                app => app.MapTasselliLogin()
            )
        );
        Assert.Contains(
            "IAuthenticationAccountResolver",
            await MapErrorAsync(
                services =>
                {
                    services.AddSingleton<IPasswordHasher>(new PlainHasher());
                    services.AddSingleton<
                        IPasswordCredentialStore,
                        NoPasswords
                    >();
                    services.AddSingleton<
                        IAuthenticationAttemptLimiter,
                        NoLimiter
                    >();
                    services.AddTasselliIdentity(_ => { });
                    services.AddSingleton<ILoginContinuationStore>(
                        new GatedStore(null!, new ConsumeGate())
                    );
                },
                app => app.MapTasselliLogin()
            )
        );
    }

    private static async Task DisabledAsync(
        SessionProfile profile,
        bool identityGate
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
            {
                if (identityGate)
                {
                    options.LoginMethods = LoginMethods.Passkey;
                }
            },
            services: services =>
            {
                if (!identityGate)
                {
                    services.Configure<StrongAuthenticationOptions>(options =>
                        options.Methods =
                            StrongAuthenticationMethods.Totp
                            | StrongAuthenticationMethods.Recovery
                    );
                }
            }
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);

        using HttpResponseMessage response = await client.LoginAsync();

        Assert.Equal(
            "Authentication.MethodUnavailable",
            (await LoginHost.ErrorAsync(response, HttpStatusCode.Forbidden))
                .GetProperty("code")
                .GetString()
        );
        Assert.Equal(0, host.F.Hasher.Verifies);
    }

    private static async Task<string> MapErrorAsync(
        Action<IServiceCollection>? services,
        Action<WebApplication> map
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        services?.Invoke(builder.Services);
        await using WebApplication app = builder.Build();
        return Assert.Throws<InvalidOperationException>(() => map(app)).Message;
    }

    private static async Task<LoginClient> RecoveryLoginAsync(
        LoginHost host,
        SessionProfile profile
    )
    {
        await host.SeedAsync();
        AuthenticationAccount account = await host.F.AccountAsync();
        Assert.True(
            await host.F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Passkeys =
                        [
                            new(
                                "lost-key",
                                "Old phone",
                                "public",
                                host.F.Clock.GetUtcNow().AddDays(-30),
                                0,
                                [],
                                true,
                                false,
                                false,
                                "",
                                ""
                            ),
                        ],
                        RecoveryHashes =
                        [
                            AuthenticationRules.Hash(RecoveryCode),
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
        LoginClient client = await host.ClientAsync(profile);
        string continuation = (
            await LoginHost.ValueAsync(await client.LoginAsync())
        )
            .GetProperty("continuation")
            .GetString()!;
        client.Remember(
            await LoginHost.ValueAsync(
                await client.SecondFactorAsync(
                    "recovery",
                    continuation,
                    RecoveryCode,
                    InteractiveSessionService.NewRequestId()
                )
            )
        );
        return client;
    }

    internal sealed class ConsumeGate
    {
        public bool Block { get; set; }

        public TaskCompletionSource Entered { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Release { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    // Holds the first consumption, as a slow commit does.
    internal sealed class GatedStore(
        ILoginContinuationStore inner,
        ConsumeGate gate
    ) : ILoginContinuationStore
    {
        public Task CreateAsync(
            LoginContinuation continuation,
            CancellationToken cancellationToken
        ) => inner.CreateAsync(continuation, cancellationToken);

        public Task<LoginContinuation?> FindAsync(
            Guid id,
            CancellationToken cancellationToken
        ) => inner.FindAsync(id, cancellationToken);

        public Task<LoginContinuation?> TryReserveAttemptAsync(
            Guid id,
            long version,
            string challengeId,
            string? requestHash,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) =>
            inner.TryReserveAttemptAsync(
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
        ) => inner.TryReleaseRequestAsync(id, version, cancellationToken);

        public async Task<bool> TryConsumeAsync(
            Guid id,
            string challengeId,
            string receiptRequestHash,
            string receiptProof,
            DateTimeOffset receiptUntil,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            if (gate.Block)
            {
                gate.Block = false;
                gate.Entered.TrySetResult();
                await gate.Release.Task.WaitAsync(
                    TimeSpan.FromSeconds(30),
                    cancellationToken
                );
            }
            return await inner.TryConsumeAsync(
                id,
                challengeId,
                receiptRequestHash,
                receiptProof,
                receiptUntil,
                now,
                cancellationToken
            );
        }

        public Task DiscardAsync(
            Guid id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => inner.DiscardAsync(id, now, cancellationToken);

        public Task<int> PurgeAsync(
            DateTimeOffset expiredBefore,
            CancellationToken cancellationToken
        ) => inner.PurgeAsync(expiredBefore, cancellationToken);
    }

    // Asserts the account's first passkey without user verification.
    private sealed class UnverifiedPasskeys : IPasskeyVerifier
    {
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
        ) =>
            Task.FromResult(
                new VerifiedPasskey(account!, account!.Passkeys[0])
            );
    }

    private sealed class ShortAgeAuthority(TasselliAuthenticationPolicy policy)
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
        ) =>
            (
                await policy.AuthorizeAsync(
                    actor,
                    subject,
                    operation,
                    cancellationToken
                )
            ) with
            {
                MaximumAuthenticationAge = TimeSpan.FromSeconds(30),
            };
    }

    private sealed class EmptyFactorPolicy : IIdentityPolicyProvider
    {
        public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(new PasswordPolicy(12, 128));

        public ValueTask<MfaPolicy> GetMfaPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult(
                new MfaPolicy
                {
                    AllowedFactors = StrongAuthenticationMethods.None,
                }
            );
    }

    private sealed class PlainHasher : IPasswordHasher
    {
        public string Hash(string password) => "plain$" + password;

        public PasswordVerification Verify(
            string password,
            string expectedHash
        ) => PasswordVerification.Failed;

        public bool IsSupportedHash(string storedHash) => true;
    }

    private sealed class NoPasswords : IPasswordCredentialStore
    {
        public Task<PasswordCredential?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult<PasswordCredential?>(null);

        public Task<PasswordWriteStatus> WriteAsync(
            PasswordWrite write,
            CancellationToken cancellationToken
        ) => Task.FromResult(PasswordWriteStatus.Written);

        public Task RecordRejectionAsync(
            string authority,
            AuthenticationSubject? subject,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }

    private sealed class NoLimiter : IAuthenticationAttemptLimiter
    {
        public Task<Tasselli.Kernel.Common.Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult(Tasselli.Kernel.Common.Result.Success());

        public Task ReleaseAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }

    private sealed class RecordedEvents : ISecurityEventObserver
    {
        public ConcurrentQueue<SecurityEvent> Items { get; } = new();

        public Task OnEventAsync(
            SecurityEvent securityEvent,
            CancellationToken cancellationToken
        )
        {
            Items.Enqueue(securityEvent);
            return Task.CompletedTask;
        }
    }
}
