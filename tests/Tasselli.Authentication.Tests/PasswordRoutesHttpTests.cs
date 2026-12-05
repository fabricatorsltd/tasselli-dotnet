using System.Diagnostics;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Section 6.4: MapTasselliPasswordRoutes over the real stores, on both
// profiles: the policy and change routes and the reset routes.
public sealed class PasswordRoutesHttpTests
{
    private const string NewPassword = "a brand new passphrase";

    public static TheoryData<SessionProfile> Profiles =>
        [SessionProfile.Browser, SessionProfile.Native];

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ResetRequestAnswersAlikeForKnownUnknownAndInvalidLogins(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
                options.Password.ResetMinimumDuration =
                    TimeSpan.FromMilliseconds(800),
            reset: true
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        List<string> bodies = [];
        List<double> durations = [];
        // The first request pays the warm-up of the host.
        (
            await client.PostAsync(
                client.ResetPath("/request"),
                new { login = "warmup@example.com" }
            )
        ).Dispose();

        foreach (
            string login in new[]
            {
                "alice@example.com",
                "nobody@example.com",
                "bad\u0001login",
            }
        )
        {
            long started = Stopwatch.GetTimestamp();
            using HttpResponseMessage response = await client.PostAsync(
                client.ResetPath("/request"),
                new { login }
            );
            durations.Add(Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            bodies.Add(await response.Content.ReadAsStringAsync());
        }

        Assert.Single(host.R.Mailer.Links);
        Assert.All(bodies, body => Assert.Equal(bodies[0], body));
        using (var json = JsonDocument.Parse(bodies[0]))
        {
            Assert.True(json.RootElement.GetProperty("isSuccess").GetBoolean());
            Assert.Equal(
                JsonValueKind.Object,
                json.RootElement.GetProperty("value").ValueKind
            );
        }
        Assert.All(durations, duration =>
            Assert.True(
                duration >= 700,
                duration.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                )
            )
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task OnlyTheNetworkLimitAnswers429(SessionProfile profile)
    {
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
            {
                options.Password.ResetNetworkLimit = new(
                    TimeSpan.FromHours(1),
                    3
                );
                options.Password.ResetPairLimit = new(TimeSpan.FromHours(1), 1);
                options.Password.ResetLoginLimits =
                [
                    new(TimeSpan.FromHours(1), 1),
                ];
            },
            reset: true
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);

        // The login and pair limits end the request silently.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            using HttpResponseMessage response = await client.PostAsync(
                client.ResetPath("/request"),
                new { login = "alice@example.com" }
            );
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        }
        Assert.Single(host.R.Mailer.Links);

        using HttpResponseMessage limited = await client.PostAsync(
            client.ResetPath("/request"),
            new { login = "alice@example.com" }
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
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task EveryCompletionStatusAnswersItsCodeAndAPolicyFailureKeepsTheLink(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(reset: true);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        string token = await host.LinkAsync(client);

        // Invalid: a well-formed token nobody issued.
        await AssertInvalidProofAsync(
            client,
            token[..23] + new string('A', 43),
            NewPassword
        );

        // A policy failure answers 422 with the field and the reason and
        // does not spend the link.
        JsonElement tooShort = await ErrorAsync(
            client,
            token,
            "short",
            HttpStatusCode.UnprocessableEntity
        );
        Assert.Equal(
            "Authentication.PasswordPolicy",
            tooShort.GetProperty("code").GetString()
        );
        Assert.Equal("newPassword", tooShort.GetProperty("field").GetString());
        Assert.Equal(
            "The password is too short.",
            tooShort.GetProperty("description").GetString()
        );
        JsonElement tooLong = await ErrorAsync(
            client,
            token,
            new string('x', 200),
            HttpStatusCode.UnprocessableEntity
        );
        Assert.Equal("newPassword", tooLong.GetProperty("field").GetString());
        Assert.Equal(128, tooLong.GetProperty("max").GetInt32());
        Assert.Equal(
            "The password is too long.",
            tooLong.GetProperty("description").GetString()
        );

        // Completed, then AlreadyUsed.
        using (
            HttpResponseMessage completed = await client.PostAsync(
                client.ResetPath("/complete"),
                new { token, newPassword = NewPassword }
            )
        )
        {
            Assert.Equal(
                JsonValueKind.Object,
                (await LoginHost.ValueAsync(completed)).ValueKind
            );
        }
        await AssertInvalidProofAsync(client, token, NewPassword);
        // The completion does not sign in; the new password does.
        using HttpResponseMessage login = await client.LoginAsync(
            password: NewPassword
        );
        JsonElement signedIn = await LoginHost.ValueAsync(login);
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
        client.Remember(signedIn);

        // CredentialChanged: the password moved after the link was issued.
        string stale = await host.LinkAsync(client);
        await host.F.Passwords.SetPasswordAsync(
            host.F.Subject,
            "another passphrase entirely",
            "test:seed",
            FactorChangeSessionEffect.Preserve
        );
        await AssertInvalidProofAsync(client, stale, NewPassword);

        // Expired.
        string old = await host.LinkAsync(client);
        host.F.Clock.Advance(TimeSpan.FromMinutes(31));
        // The browser context expires with the clock too.
        await AssertInvalidProofAsync(
            await host.ClientAsync(profile),
            old,
            NewPassword
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task MalformedBodiesAndRejectedClientsSpendNothing(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(reset: true);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        string token = await host.LinkAsync(client);

        foreach (string route in new[] { "/request", "/complete" })
        {
            using HttpResponseMessage malformed = await client.PostAsync(
                client.ResetPath(route),
                new { unknown = 1 }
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
            using HttpResponseMessage rejected = await client.PostAsync(
                client.ResetPath(route),
                new
                {
                    login = "alice@example.com",
                    token,
                    newPassword = NewPassword,
                },
                LoginHttpTests.ClientFault.Rejected
            );
            Assert.Equal(HttpStatusCode.Forbidden, rejected.StatusCode);
        }
        Assert.Single(host.R.Mailer.Links);
        // The link is untouched.
        using HttpResponseMessage completed = await client.PostAsync(
            client.ResetPath("/complete"),
            new { token, newPassword = NewPassword }
        );
        await LoginHost.ValueAsync(completed);
    }

    [Fact]
    public async Task AFullVerificationGateAnswers429WithRetryAfter()
    {
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
                options.Password.MaximumConcurrentVerifications = 1,
            reset: true
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Native);
        LoginClient other = await host.ClientAsync(SessionProfile.Native);
        string token = await host.LinkAsync(client);
        using var entered = new ManualResetEventSlim(false);
        using var release = new ManualResetEventSlim(false);
        host.F.Hasher.OnVerify = entered.Set;
        host.F.Hasher.Block = release;

        // A login holds the only slot inside its verification.
        Task<HttpResponseMessage> holder = other.LoginAsync(
            password: PasswordFixture.Password
        );
        Assert.True(entered.Wait(TimeSpan.FromSeconds(30)));
        using HttpResponseMessage full = await client.PostAsync(
            client.ResetPath("/complete"),
            new { token, newPassword = NewPassword }
        );
        release.Set();
        using HttpResponseMessage held = await holder;

        Assert.NotNull(full.Headers.RetryAfter);
        Assert.Equal(
            "Authentication.AttemptsExceeded",
            (await LoginHost.ErrorAsync(full, HttpStatusCode.TooManyRequests))
                .GetProperty("code")
                .GetString()
        );
        await LoginHost.ValueAsync(held);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task NoResetRouteExistsWhenResetIsDisabledAndTheRestStillWork(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync();
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);

        foreach (string route in new[] { "/request", "/complete" })
        {
            using HttpResponseMessage absent = await client.PostAsync(
                client.ResetPath(route),
                new { login = "alice@example.com" }
            );
            Assert.Equal(HttpStatusCode.NotFound, absent.StatusCode);
        }
        using HttpResponseMessage policy = await host.SendAsync(
            "/auth/identity/password-policy",
            null,
            null,
            null,
            null,
            false,
            null
        );
        JsonElement value = await LoginHost.ValueAsync(policy);
        Assert.Equal(12, value.GetProperty("minimumLength").GetInt32());
        Assert.Equal(
            8,
            value.GetProperty("minimumLengthWithSecondFactor").GetInt32()
        );
        Assert.Equal(128, value.GetProperty("maximumLength").GetInt32());
        Assert.Equal(
            0,
            value.GetProperty("minimumCharacterClasses").GetInt32()
        );
        // The change route is mounted too: no session answers 401.
        using HttpResponseMessage change = await client.PostAsync(
            "/auth/identity/password",
            new { currentPassword = "x", newPassword = "y" }
        );
        Assert.Equal(HttpStatusCode.Unauthorized, change.StatusCode);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task CompletionSetsNoCookieAndARevokedSessionAnswers401(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(reset: true);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        client.Remember(await LoginHost.ValueAsync(await client.LoginAsync()));
        string token = await host.LinkAsync(client);

        using HttpResponseMessage completed = await client.PostAsync(
            client.ResetPath("/complete"),
            new { token, newPassword = NewPassword }
        );

        await LoginHost.ValueAsync(completed);
        Assert.False(completed.Headers.Contains("Set-Cookie"));
        using HttpResponseMessage state = await client.SendAsync(
            "/auth/identity/state"
        );
        Assert.Equal(
            "Authentication.InvalidSession",
            (await LoginHost.ErrorAsync(state, HttpStatusCode.Unauthorized))
                .GetProperty("code")
                .GetString()
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task TheChangeRouteIsMountedWithTheFieldShapedPolicyError(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync();
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        client.Remember(await LoginHost.ValueAsync(await client.LoginAsync()));
        string route = "/auth/identity/password";

        using HttpResponseMessage wrong = await client.PostAsync(
            route,
            new
            {
                currentPassword = "wrong password value",
                newPassword = NewPassword,
            }
        );
        Assert.Equal(
            "Authentication.InvalidCredentials",
            (await LoginHost.ErrorAsync(wrong, HttpStatusCode.BadRequest))
                .GetProperty("code")
                .GetString()
        );
        using HttpResponseMessage weak = await client.PostAsync(
            route,
            new
            {
                currentPassword = PasswordFixture.Password,
                newPassword = "short",
            }
        );
        JsonElement error = await LoginHost.ErrorAsync(
            weak,
            HttpStatusCode.UnprocessableEntity
        );
        Assert.Equal("newPassword", error.GetProperty("field").GetString());
        Assert.Equal(
            "The password is too short.",
            error.GetProperty("description").GetString()
        );
        using HttpResponseMessage changed = await client.PostAsync(
            route,
            new
            {
                currentPassword = PasswordFixture.Password,
                newPassword = NewPassword,
            }
        );
        JsonElement value = await LoginHost.ValueAsync(changed);
        Assert.False(value.GetProperty("restrictionLifted").GetBoolean());
        Assert.True(value.GetProperty("otherSessionsRevoked").GetBoolean());
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ARestrictedSessionChangesThePasswordAndIsLifted(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
            {
                options.Password.MinimumCharacterClasses = 3;
                options.Password.Enforcement =
                    PasswordPolicyEnforcement.RequireChangeAtLogin;
            }
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        JsonElement login = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        client.Remember(login);
        Assert.Equal(
            "passwordChangeRequired",
            (
                await LoginHost.ValueAsync(
                    await client.SendAsync("/auth/identity/state")
                )
            )
                .GetProperty("session")
                .GetProperty("restriction")
                .GetProperty("kind")
                .GetString()
        );

        using HttpResponseMessage changed = await client.PostAsync(
            "/auth/identity/password",
            new
            {
                currentPassword = PasswordFixture.Password,
                newPassword = "Brand New Passphrase 1",
            }
        );

        JsonElement value = await LoginHost.ValueAsync(changed);
        Assert.True(value.GetProperty("restrictionLifted").GetBoolean());
        Assert.Equal(
            JsonValueKind.Null,
            (
                await LoginHost.ValueAsync(
                    await client.SendAsync("/auth/identity/state")
                )
            )
                .GetProperty("session")
                .GetProperty("restriction")
                .ValueKind
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task EveryPolicyReasonIsGivenOnTheChangeRoute(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options => options.Password.MinimumCharacterClasses = 3,
            services: services =>
                services.AddSingleton<IPasswordCandidateCheck>(
                    new BlockedPhrase("Blocked Phrase Passphrase 1")
                )
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        client.Remember(await LoginHost.ValueAsync(await client.LoginAsync()));

        foreach (
            (string password, string reason) in new[]
            {
                (
                    "alllowercasepassphrase",
                    "The password has too few character classes."
                ),
                ("Blocked Phrase Passphrase 1", "The password is not allowed."),
            }
        )
        {
            using HttpResponseMessage response = await client.PostAsync(
                "/auth/identity/password",
                new
                {
                    currentPassword = PasswordFixture.Password,
                    newPassword = password,
                }
            );
            JsonElement error = await LoginHost.ErrorAsync(
                response,
                HttpStatusCode.UnprocessableEntity
            );
            Assert.Equal("newPassword", error.GetProperty("field").GetString());
            Assert.Equal(reason, error.GetProperty("description").GetString());
        }
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ABlockedAccountAnswersLikeAnyLinkFailureAndTheLinkStaysSpent(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(reset: true);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        string token = await host.LinkAsync(client);

        host.Resolver.Add(LoginHostDefaults.Login, host.F.Subject, "suspended");
        await AssertInvalidProofAsync(client, token, NewPassword);
        host.Resolver.Add(LoginHostDefaults.Login, host.F.Subject);
        await AssertInvalidProofAsync(client, token, NewPassword);

        Assert.Equal(
            1,
            await host.F.AuditCountAsync("Authentication.LoginBlocked")
        );
        Assert.Equal(
            0,
            await host.F.AuditCountAsync("Authentication.PasswordReset")
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task RevokedSelfServiceAndStaffLinksAreInvalidProof(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(reset: true);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        string self = await host.LinkAsync(client);
        using (IServiceScope scope = host.App.Services.CreateScope())
        {
            await scope
                .ServiceProvider.GetRequiredService<PasswordResetService>()
                .IssueForSubjectAsync(host.F.Subject, "staff:42", false);
            Assert.Equal(
                2,
                await scope
                    .ServiceProvider.GetRequiredService<OneTimeIntentService>()
                    .RevokeForSubjectAsync(
                        host.F.Subject,
                        PasswordResetService.Purpose
                    )
            );
        }

        await AssertInvalidProofAsync(client, self, NewPassword);
        await AssertInvalidProofAsync(
            client,
            host.R.Mailer.Links.Last().Token,
            NewPassword
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ARefusingParticipantAnswers409OnTheResetAndChangeRoutes(
        SessionProfile profile
    )
    {
        var refusal = new RefusalSwitch();
        await using LoginHost host = await LoginHost.StartAsync(
            services: services =>
            {
                services.AddSingleton(refusal);
                services.AddTasselliPasswordWriteParticipant<
                    PasswordContext,
                    SwitchedParticipant
                >();
            },
            reset: true
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        string token = await host.LinkAsync(client);
        client.Remember(await LoginHost.ValueAsync(await client.LoginAsync()));
        refusal.On = true;

        JsonElement reset = await ErrorAsync(
            client,
            token,
            NewPassword,
            HttpStatusCode.Conflict
        );
        Assert.Equal(
            "Authentication.PasswordWriteRefused",
            reset.GetProperty("code").GetString()
        );
        // The refusal does not leak the participant's message.
        Assert.DoesNotContain(
            RefusalSwitch.Message,
            reset.GetRawText(),
            StringComparison.Ordinal
        );
        using HttpResponseMessage change = await client.PostAsync(
            "/auth/identity/password",
            new
            {
                currentPassword = PasswordFixture.Password,
                newPassword = NewPassword,
            }
        );
        Assert.Equal(
            "Authentication.PasswordWriteRefused",
            (await LoginHost.ErrorAsync(change, HttpStatusCode.Conflict))
                .GetProperty("code")
                .GetString()
        );

        // The link was spent by the refused completion: a new one is needed.
        refusal.On = false;
        await AssertInvalidProofAsync(client, token, NewPassword);
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await host.F.LoginAsync()).Status
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AMalformedOrNonCanonicalLinkAnswersLikeAnUnknownOne(
        SessionProfile profile
    )
    {
        await using LoginHost host = await LoginHost.StartAsync(reset: true);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        string token = await host.LinkAsync(client);
        JsonElement unknown = await ErrorAsync(
            client,
            token[..23] + new string('A', 43),
            NewPassword,
            HttpStatusCode.BadRequest
        );

        foreach (
            string malformed in new[]
            {
                OneTimeIntentTests.NonCanonical(token, 21),
                OneTimeIntentTests.NonCanonical(token, 65),
                token + "==",
                token.Replace('.', '-'),
                "",
            }
        )
        {
            Assert.Equal(
                WithoutTraceId(unknown),
                WithoutTraceId(
                    await ErrorAsync(
                        client,
                        malformed,
                        NewPassword,
                        HttpStatusCode.BadRequest
                    )
                )
            );
        }
        // None of them spent the link.
        using HttpResponseMessage completed = await client.PostAsync(
            client.ResetPath("/complete"),
            new { token, newPassword = NewPassword }
        );
        Assert.Equal(
            JsonValueKind.Object,
            (await LoginHost.ValueAsync(completed)).ValueKind
        );
    }

    internal static string WithoutTraceId(JsonElement error) =>
        JsonSerializer.Serialize(
            error
                .EnumerateObject()
                .Where(property => property.Name != "traceId")
                .ToDictionary(
                    property => property.Name,
                    property => property.Value
                )
        );

    private static async Task AssertInvalidProofAsync(
        LoginClient client,
        string token,
        string newPassword
    ) =>
        Assert.Equal(
            "Authentication.InvalidProof",
            (
                await ErrorAsync(
                    client,
                    token,
                    newPassword,
                    HttpStatusCode.BadRequest
                )
            )
                .GetProperty("code")
                .GetString()
        );

    private static async Task<JsonElement> ErrorAsync(
        LoginClient client,
        string token,
        string newPassword,
        HttpStatusCode status
    )
    {
        using HttpResponseMessage response = await client.PostAsync(
            client.ResetPath("/complete"),
            new { token, newPassword }
        );
        return await LoginHost.ErrorAsync(response, status);
    }

    private sealed class RefusalSwitch
    {
        public const string Message = "product epoch store is down";

        public bool On { get; set; }
    }

    private sealed class SwitchedParticipant(RefusalSwitch refusal)
        : IPasswordWriteParticipant<PasswordContext>
    {
        public Task OnWritingAsync(
            PasswordContext context,
            PasswordWriteNotice write,
            CancellationToken cancellationToken
        ) =>
            refusal.On
                ? throw new InvalidOperationException(RefusalSwitch.Message)
                : Task.CompletedTask;
    }

    private sealed class BlockedPhrase(string phrase) : IPasswordCandidateCheck
    {
        public ValueTask<bool> IsAcceptableAsync(
            string candidate,
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(candidate != phrase);
    }
}
