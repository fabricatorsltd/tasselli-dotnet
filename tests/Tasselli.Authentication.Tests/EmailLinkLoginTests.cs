using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Section 6.5: email link login through MapTasselliLogin over the real
// stores (SQLite), on both profiles.
public sealed partial class EmailLinkLoginTests
{
    public static TheoryData<SessionProfile> Profiles =>
        [SessionProfile.Browser, SessionProfile.Native];

    // The second value is the reason of a blocked account.
    public static TheoryData<string, string?> CarriedAddresses =>
        new()
        {
            { LoginHostDefaults.Login, null },
            { LoginHostDefaults.Login, "suspended" },
            { new string('a', 244) + "@example.com", null },
        };

    public static TheoryData<string> RefusedAddresses =>
        [
            "",
            " ",
            new string('a', 245) + "@example.com",
            "stored\u0001@example.com",
        ];

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ALinkSignsInOnceAndALostResponseRetryReturnsTheSameSession(
        SessionProfile profile
    )
    {
        var mailer = new LinkMailer();
        var hook = new RecordingHook();
        await using LoginHost host = await StartAsync(mailer, hook: hook);
        LoginClient client = await host.ClientAsync(profile);

        string token = await RequestAsync(client, mailer);
        Assert.Equal(LoginHostDefaults.Login, await StoredLoginAsync(host));
        EmailLoginLink link = mailer.Links.Single();
        Assert.Equal(host.F.Subject, link.Subject);
        // This resolver gives no address.
        Assert.Null(link.Address);
        Assert.Equal(
            host.F.Clock.GetUtcNow() + TimeSpan.FromMinutes(15),
            link.ExpiresAt
        );
        string requestId = InteractiveSessionService.NewRequestId();
        (Dictionary<string, string> Cookies, string Csrf) lost = client.Save();
        JsonElement signedIn = await LoginHost.ValueAsync(
            await CompleteAsync(client, token, requestId)
        );
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
        string id = signedIn
            .GetProperty("session")
            .GetProperty("id")
            .GetString()!;

        // The response was lost: the same link and requestId get the same
        // session, and the hook ran once.
        client.Restore(lost);
        JsonElement retried = await LoginHost.ValueAsync(
            await CompleteAsync(client, token, requestId)
        );
        Assert.Equal(
            id,
            retried.GetProperty("session").GetProperty("id").GetString()
        );
        PostLoginContext context = Assert.Single(hook.Logins);
        Assert.Equal(LoginMethods.EmailLink, context.Method);
        Assert.False(context.SecondFactor);
        Assert.Equal(LoginHostDefaults.Login, context.EmailLinkLogin);
        // The address left the intent row with the consumption.
        Assert.Null(await StoredLoginAsync(host));
        (Dictionary<string, string> Cookies, string Csrf) signedInState =
            client.Save();
        // Another requestId on the spent link gets nothing.
        client.Restore(lost);
        await InvalidProofAsync(
            await CompleteAsync(
                client,
                token,
                InteractiveSessionService.NewRequestId()
            )
        );
        client.Restore(signedInState);
        client.Remember(retried);
        Assert.Equal(
            TestUserIds.Text("user-1"),
            (
                await LoginHost.ValueAsync(
                    await client.SendAsync("/auth/identity/state")
                )
            )
                .GetProperty("userId")
                .GetString()
        );
    }

    // An account with several logins: the link carries the address stored for
    // the one typed, and only the login typed is kept until the link is used.
    [Theory]
    [MemberData(nameof(CarriedAddresses))]
    public async Task TheLinkCarriesTheAddressTheResolverGives(
        string address,
        string? blocked
    )
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer);
        host.Resolver.Add("alice.alias", host.F.Subject, blocked, address);
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        await RequestAsync(client, mailer, "alice.alias");

        EmailLoginLink link = mailer.Links.Single();
        Assert.Equal(address, link.Address);
        Assert.Equal(host.F.Subject, link.Subject);
        Assert.Equal("alice.alias", await StoredLoginAsync(host));
    }

    [Fact]
    public async Task AMailerThatReadsTheObsoleteLoginStillGetsTheTextTyped()
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer);
        host.Resolver.Add(
            "alice.alias",
            host.F.Subject,
            address: LoginHostDefaults.Login
        );
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        await RequestAsync(client, mailer, "alice.alias");

        EmailLoginLink link = mailer.Links.Single();
#pragma warning disable CS0618 // The obsolete member is what this test is about.
        Assert.Equal("alice.alias", link.Login);
        PropertyInfo login = typeof(EmailLoginLink).GetProperty(
            nameof(link.Login)
        )!;
#pragma warning restore CS0618
        // A warning: a host that still reads it compiles.
        Assert.False(login.GetCustomAttribute<ObsoleteAttribute>()!.IsError);
    }

    // A resolver that breaks the rule of the address is a fault of the host.
    [Theory]
    [MemberData(nameof(RefusedAddresses))]
    public async Task AnAddressOutsideItsRuleIssuesNoLinkAndIsCounted(
        string address
    )
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer);
        host.Resolver.Add(
            LoginHostDefaults.Login,
            host.F.Subject,
            address: address
        );
        using IServiceScope scope = host.App.Services.CreateScope();
        EmailLinkLoginService links =
            scope.ServiceProvider.GetRequiredService<EmailLinkLoginService>();
        // Only this test's request is counted, whatever else runs at once.
        var mine = new AsyncLocal<bool> { Value = true };
        long failures = 0;
        using MeterListener listener = PostLoginHookTests.Listen(
            "tasselli.email_link.delivery_failures",
            value =>
            {
                if (mine.Value)
                {
                    Interlocked.Add(ref failures, value);
                }
            }
        );

        await links.RequestAsync(
            LoginHostDefaults.Login,
            PasswordFixture.NewClient(),
            PasswordFixture.Network
        );

        Assert.Equal(1, Interlocked.Read(ref failures));
        Assert.Empty(mailer.Links);
        await using PrimitivesContext context =
            host.R.Intents.CreateDbContext();
        Assert.Equal(0, await context.Set<OneTimeIntentRecord>().CountAsync());
    }

    // A blocked account with a factor is the one resolution a link stores
    // with its continuation.
    [Fact]
    public async Task TheContinuationOfALinkKeepsNoAddress()
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer);
        host.Resolver.Add(
            "alice.alias",
            host.F.Subject,
            "suspended",
            LoginHostDefaults.Login
        );
        await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        string token = await RequestAsync(client, mailer, "alice.alias");

        JsonElement prompt = await LoginHost.ValueAsync(
            await CompleteAsync(
                client,
                token,
                InteractiveSessionService.NewRequestId()
            )
        );

        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        LoginContinuationRecord row = await context
            .Set<LoginContinuationRecord>()
            .SingleAsync();
        string payload = host.F.StateProtector.Unprotect(
            "login-continuation:" + row.Id.ToString("N"),
            row.ProtectedPayload
        );
        Assert.Contains("suspended", payload);
        Assert.Contains("alice.alias", payload);
        Assert.DoesNotContain(LoginHostDefaults.Login, payload);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task OnlyTheRequestingClientRedeemsTheLinkBySameClient(
        SessionProfile profile
    )
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer);
        LoginClient requester = await host.ClientAsync(profile);
        LoginClient other = await host.ClientAsync(profile);
        string token = await RequestAsync(requester, mailer);

        // Another browser or device (a mail client that opens another
        // browser): the link does not redeem there and is not spent.
        await InvalidProofAsync(
            await CompleteAsync(
                other,
                token,
                InteractiveSessionService.NewRequestId()
            )
        );
        JsonElement signedIn = await LoginHost.ValueAsync(
            await CompleteAsync(
                requester,
                token,
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());

        // Without SameClient the link is cross-device.
        var open = new LinkMailer();
        await using LoginHost crossDevice = await StartAsync(open, options =>
            options.EmailLink.SameClient = false
        );
        string shared = await RequestAsync(
            await crossDevice.ClientAsync(profile),
            open
        );
        Assert.Equal(
            "signedIn",
            (
                await LoginHost.ValueAsync(
                    await CompleteAsync(
                        await crossDevice.ClientAsync(profile),
                        shared,
                        InteractiveSessionService.NewRequestId()
                    )
                )
            )
                .GetProperty("status")
                .GetString()
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AMalformedOrNonCanonicalLinkAnswersLikeAnUnknownOne(
        SessionProfile profile
    )
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        string token = await RequestAsync(client, mailer);
        string unknown = await RefusalAsync(
            client,
            token[..23] + new string('A', 43)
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
            Assert.Equal(unknown, await RefusalAsync(client, malformed));
        }
        // None of them spent the link.
        JsonElement signedIn = await LoginHost.ValueAsync(
            await CompleteAsync(
                client,
                token,
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ACredentialChangeOrExpiryInvalidatesOutstandingLinks(
        SessionProfile profile
    )
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        string changed = await RequestAsync(client, mailer);
        string expired = await RequestAsync(client, mailer);

        // A password set bumps the credential version.
        await host.SeedAsync();
        await InvalidProofAsync(
            await CompleteAsync(
                client,
                changed,
                InteractiveSessionService.NewRequestId()
            )
        );
        string fresh = await RequestAsync(client, mailer);
        host.F.Clock.Advance(TimeSpan.FromMinutes(16));
        await InvalidProofAsync(
            await CompleteAsync(
                client,
                fresh,
                InteractiveSessionService.NewRequestId()
            )
        );
        await InvalidProofAsync(
            await CompleteAsync(
                client,
                expired,
                InteractiveSessionService.NewRequestId()
            )
        );
        await InvalidProofAsync(
            await CompleteAsync(
                client,
                "not-a-link",
                InteractiveSessionService.NewRequestId()
            )
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ASecondFactorFollowsTheLinkWithTheLinkAsContinuation(
        SessionProfile profile
    )
    {
        var mailer = new LinkMailer();
        var hook = new RecordingHook();
        await using LoginHost host = await StartAsync(mailer, hook: hook);
        string secret = await host.SeedFactorsAsync();
        LoginClient client = await host.ClientAsync(profile);
        string token = await RequestAsync(client, mailer);

        JsonElement prompt = await LoginHost.ValueAsync(
            await CompleteAsync(
                client,
                token,
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        Assert.Equal(token, prompt.GetProperty("continuation").GetString());
        // A lost prompt: the link answers the prompt again.
        JsonElement again = await LoginHost.ValueAsync(
            await CompleteAsync(
                client,
                token,
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Equal(token, again.GetProperty("continuation").GetString());
        Assert.Empty(hook.Logins);

        JsonElement signedIn = await LoginHost.ValueAsync(
            await client.SecondFactorAsync(
                "totp",
                token,
                host.Code(secret),
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
        PostLoginContext context = Assert.Single(hook.Logins);
        Assert.Equal(LoginMethods.EmailLink, context.Method);
        Assert.True(context.SecondFactor);
        Assert.Equal(LoginHostDefaults.Login, context.EmailLinkLogin);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task RequestsAnswerAlikeForKnownUnknownBlockedAndInvalidLogins(
        SessionProfile profile
    )
    {
        var mailer = new LinkMailer();
        using var logs = new LogLines();
        await using LoginHost host = await StartAsync(
            mailer,
            options =>
                options.EmailLink.MinimumDuration = TimeSpan.FromMilliseconds(
                    800
                ),
            services: services =>
            {
                services.AddSingleton<ILoggerProvider>(logs);
                services.Configure<LoggerFilterOptions>(options =>
                    options.MinLevel = LogLevel.Trace
                );
            }
        );
        AuthenticationSubject blocked = new("cloud", TestUserIds.Of("user-4"));
        host.Resolver.Add("blocked@example.com", blocked, "suspended");
        // The address its resolver gives is outside the rule: a fault of the
        // host, which the caller cannot tell from any other login.
        host.Resolver.Add(
            "faulty@example.com",
            new("cloud", TestUserIds.Of("user-5")),
            address: "stored\u0001@example.com"
        );
        LoginClient client = await host.ClientAsync(profile);
        List<string> bodies = [];
        List<double> durations = [];
        // The first request pays the warm-up of the host.
        (
            await client.PostAsync(
                client.Path("/email-link"),
                new { login = "warmup@example.com" }
            )
        ).Dispose();

        foreach (
            string login in new[]
            {
                LoginHostDefaults.Login,
                "nobody@example.com",
                "blocked@example.com",
                "faulty@example.com",
                "bad\u0001login",
            }
        )
        {
            long started = Stopwatch.GetTimestamp();
            using HttpResponseMessage response = await client.PostAsync(
                client.Path("/email-link"),
                new { login }
            );
            durations.Add(Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            bodies.Add(await response.Content.ReadAsStringAsync());
        }

        // A blocked account is mailed as an active one is.
        Assert.Equal(
            [host.F.Subject, blocked],
            mailer.Links.Select(link => link.Subject)
        );
        Assert.All(bodies, body => Assert.Equal(bodies[0], body));
        // Every answer, known login included, took at least the minimum: a
        // lower bound only, since wall time under load has no upper bound.
        // The small allowance covers timer granularity.
        Assert.All(durations, duration =>
            Assert.True(
                duration >= 790,
                duration.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                )
            )
        );
        Assert.NotEmpty(logs.Lines);
        Assert.DoesNotContain(logs.Lines, line =>
            line.Contains("stored\u0001")
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ABlockedAccountIsRevealedOnlyAfterTheLinkAndEveryFactor(
        SessionProfile profile
    )
    {
        var mailer = new LinkMailer();
        var hook = new RecordingHook();
        await using LoginHost host = await StartAsync(mailer, hook: hook);
        AuthenticationSubject plain = new("cloud", TestUserIds.Of("user-4"));
        host.Resolver.Add("plain@example.com", plain, "suspended");
        await host.SeedAsync(plain);
        AuthenticationSubject factor = new("cloud", TestUserIds.Of("user-5"));
        host.Resolver.Add("factor@example.com", factor, "unpaid");
        string secret = await host.SeedFactorsAsync(factor);
        await host.SeedFactorsAsync();
        // A product commonly has no facts for a blocked account.
        host.Facts.Principals.Remove(plain);
        host.Facts.Principals.Remove(factor);
        LoginClient client = await host.ClientAsync(profile);

        // Without a factor the block answers once the mailbox is proven.
        using HttpResponseMessage direct = await CompleteAsync(
            client,
            await RequestAsync(client, mailer, "plain@example.com"),
            InteractiveSessionService.NewRequestId()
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

        // With a factor the prompt is an active subject's.
        JsonElement expected = await LoginHost.ValueAsync(
            await CompleteAsync(
                client,
                await RequestAsync(client, mailer),
                InteractiveSessionService.NewRequestId()
            )
        );
        string token = await RequestAsync(client, mailer, "factor@example.com");
        JsonElement prompt = await LoginHost.ValueAsync(
            await CompleteAsync(
                client,
                token,
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Equal(
            "secondFactorRequired",
            prompt.GetProperty("status").GetString()
        );
        Assert.Equal(token, prompt.GetProperty("continuation").GetString());
        Assert.Equal(
            expected.GetProperty("methods").GetRawText(),
            prompt.GetProperty("methods").GetRawText()
        );
        using HttpResponseMessage wrong = await client.SecondFactorAsync(
            "totp",
            token,
            host.Code(secret, -20),
            InteractiveSessionService.NewRequestId()
        );
        await InvalidProofAsync(wrong);
        using HttpResponseMessage revealed = await client.SecondFactorAsync(
            "totp",
            token,
            host.Code(secret),
            InteractiveSessionService.NewRequestId()
        );
        Assert.Equal(
            "unpaid",
            (await LoginHost.ErrorAsync(revealed, HttpStatusCode.Forbidden))
                .GetProperty("reason")
                .GetString()
        );

        // No session started for either, and each blocked link is audited.
        Assert.Empty(hook.Logins);
        Assert.Equal(
            2,
            await host.F.AuditCountAsync("Authentication.LoginBlocked")
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ALinkIssuedBeforeABlockIsRefusedAndAnUnblockDoesNotReviveIt(
        SessionProfile profile
    )
    {
        var mailer = new LinkMailer();
        var hook = new RecordingHook();
        await using LoginHost host = await StartAsync(mailer, hook: hook);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        string token = await RequestAsync(client, mailer);

        host.Resolver.Add(LoginHostDefaults.Login, host.F.Subject, "suspended");
        using (
            HttpResponseMessage blocked = await CompleteAsync(
                client,
                token,
                InteractiveSessionService.NewRequestId()
            )
        )
        {
            Assert.Equal(
                "suspended",
                (await LoginHost.ErrorAsync(blocked, HttpStatusCode.Forbidden))
                    .GetProperty("reason")
                    .GetString()
            );
        }
        host.Resolver.Add(LoginHostDefaults.Login, host.F.Subject);
        await InvalidProofAsync(
            await CompleteAsync(
                client,
                token,
                InteractiveSessionService.NewRequestId()
            )
        );

        Assert.Empty(hook.Logins);
        Assert.Equal(
            1,
            await host.F.AuditCountAsync("Authentication.LoginBlocked")
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ARevokedLinkIsInvalid(SessionProfile profile)
    {
        var mailer = new LinkMailer();
        var hook = new RecordingHook();
        await using LoginHost host = await StartAsync(mailer, hook: hook);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        string token = await RequestAsync(client, mailer);

        // SameClient (the default) stores a purpose of the family.
        using (IServiceScope scope = host.App.Services.CreateScope())
        {
            Assert.Equal(
                1,
                await scope
                    .ServiceProvider.GetRequiredService<OneTimeIntentService>()
                    .RevokeForSubjectAsync(
                        host.F.Subject,
                        EmailLinkLoginService.Purpose
                    )
            );
        }

        await InvalidProofAsync(
            await CompleteAsync(
                client,
                token,
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Empty(hook.Logins);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ALinkWhoseLoginNowNamesAnotherAccountIsInvalid(
        SessionProfile profile
    )
    {
        var mailer = new LinkMailer();
        var hook = new RecordingHook();
        await using LoginHost host = await StartAsync(mailer, hook: hook);
        AuthenticationSubject first = new("cloud", TestUserIds.Of("user-4"));
        host.Resolver.Add("moved@example.com", first);
        await host.SeedAsync(first);
        LoginClient client = await host.ClientAsync(profile);
        string token = await RequestAsync(client, mailer, "moved@example.com");

        // Reassigned, blocked or not, before the link is used.
        host.Resolver.Add(
            "moved@example.com",
            new AuthenticationSubject("cloud", TestUserIds.Of("user-5")),
            "suspended"
        );

        await InvalidProofAsync(
            await CompleteAsync(
                client,
                token,
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Empty(hook.Logins);
        Assert.Equal(
            0,
            await host.F.AuditCountAsync("Authentication.LoginBlocked")
        );
    }

    // The account changes between the first look and the storing of the link,
    // so what the host revokes then does not include it.
    [Theory]
    [InlineData("address")]
    [InlineData("subject")]
    [InlineData("login")]
    public async Task AChangeWhileALinkIsRequestedSendsNothing(string change)
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        host.Resolver.Add("alice", host.F.Subject, address: "old@example.com");
        host.Resolver.Resolved = () =>
        {
            if (change == "login")
            {
                host.Resolver.Remove("alice");
                return;
            }
            host.Resolver.Add(
                "alice",
                change == "subject"
                    ? new AuthenticationSubject(
                        "cloud",
                        TestUserIds.Of("user-5")
                    )
                    : host.F.Subject,
                address: change == "address"
                    ? "new@example.com"
                    : "old@example.com"
            );
        };

        using HttpResponseMessage changed = await client.PostAsync(
            client.Path("/email-link"),
            new { login = "alice" }
        );
        using HttpResponseMessage unknown = await client.PostAsync(
            client.Path("/email-link"),
            new { login = "nobody@example.com" }
        );

        Assert.Null(host.Resolver.Resolved);
        Assert.Equal(HttpStatusCode.Accepted, changed.StatusCode);
        Assert.Equal(
            await unknown.Content.ReadAsStringAsync(),
            await changed.Content.ReadAsStringAsync()
        );
        Assert.Empty(mailer.Links);
        await using (
            PrimitivesContext context = host.R.Intents.CreateDbContext()
        )
        {
            Assert.False(await context.Set<OneTimeIntentRecord>().AnyAsync());
        }

        // The next request goes to the address of now.
        if (change == "address")
        {
            await RequestAsync(client, mailer, "alice");
            Assert.Equal("new@example.com", mailer.Links.Single().Address);
        }
    }

    // The address changed after the link was requested, or while it was.
    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task ALinkWhoseLoginNoLongerResolvesIsInvalid(
        SessionProfile profile
    )
    {
        var mailer = new LinkMailer();
        var hook = new RecordingHook();
        await using LoginHost host = await StartAsync(mailer, hook: hook);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(profile);
        host.Resolver.Add("old@example.com", host.F.Subject);
        string token = await RequestAsync(client, mailer, "old@example.com");

        host.Resolver.Remove("old@example.com");

        await InvalidProofAsync(
            await CompleteAsync(
                client,
                token,
                InteractiveSessionService.NewRequestId()
            )
        );
        Assert.Empty(hook.Logins);
        Assert.Equal(
            1,
            await host.F.AuditCountAsync("Authentication.EmailLinkRejected")
        );
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task OnlyTheNetworkLimitAnswers429AndAFullLoginKeyEndsSilently(
        SessionProfile profile
    )
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer, options =>
        {
            options.EmailLink.LoginLimits = [new(TimeSpan.FromHours(1), 1)];
            options.EmailLink.NetworkLimit = new(TimeSpan.FromHours(1), 3);
        });
        LoginClient client = await host.ClientAsync(profile);

        await RequestAsync(client, mailer);
        using (
            HttpResponseMessage silent = await client.PostAsync(
                client.Path("/email-link"),
                new { login = LoginHostDefaults.Login }
            )
        )
        {
            Assert.Equal(HttpStatusCode.Accepted, silent.StatusCode);
        }
        Assert.Single(mailer.Links);
        using (
            HttpResponseMessage third = await client.PostAsync(
                client.Path("/email-link"),
                // Too long to exist, and counted all the same.
                new { login = new string('a', 300) }
            )
        )
        {
            Assert.Equal(HttpStatusCode.Accepted, third.StatusCode);
        }
        using HttpResponseMessage limited = await client.PostAsync(
            client.Path("/email-link"),
            new { login = "nobody@example.com" }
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

    [Fact]
    public async Task ADecoySpendsTheAccountLimitAsARealAccountAndEveryRequestAnswersAlike()
    {
        var mailer = new LinkMailer();
        var catalog = new FakeDecoyCatalog();
        var attempts = new RecordingAttemptObserver();
        AuthenticationSubject decoy = new("cloud", TestUserIds.Of("decoy-1"));
        await using LoginHost host = await StartAsync(
            mailer,
            options =>
                options.EmailLink.AccountLimits = [
                    new(TimeSpan.FromHours(1), 1),
                ],
            services: services =>
            {
                services.AddSingleton<IDecoyCatalog>(catalog);
                services.AddSingleton<IAuthenticationAttemptObserver>(attempts);
            }
        );
        host.Resolver.Add("alice.alias", host.F.Subject);
        // No link goes to a decoy, so a faulty address does not hide it.
        host.Resolver.Add("decoy@example.test", decoy, address: "");
        host.Resolver.Add("decoy.alias", decoy);
        catalog.AddAccount(decoy, "decoy@example.test");
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        // An existing account, its second login (account key full), a
        // missing login, a decoy and the decoy's second login.
        var answers = new List<(HttpStatusCode Status, string Body)>();
        foreach (
            string login in new[]
            {
                LoginHostDefaults.Login,
                "alice.alias",
                "nobody@example.com",
                "decoy@example.test",
                "decoy.alias",
            }
        )
        {
            using HttpResponseMessage response = await client.PostAsync(
                client.Path("/email-link"),
                new { login }
            );
            answers.Add(
                (
                    response.StatusCode,
                    await response.Content.ReadAsStringAsync()
                )
            );
        }

        Assert.All(answers, answer => Assert.Equal(answers[0], answer));
        Assert.Equal(HttpStatusCode.Accepted, answers[0].Status);
        Assert.Equal(host.F.Subject, Assert.Single(mailer.Links).Subject);
        // Only the first decoy request got past the account key, as only
        // the first real request was mailed.
        AuthenticationAttempt reported = Assert.Single(attempts.Attempts);
        Assert.True(reported.Decoy);
        Assert.Equal(decoy, reported.Subject);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheAccountLimitIsOnByDefaultAndAHostCanDisableIt(
        bool disabled
    )
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer, options =>
        {
            if (disabled)
            {
                options.EmailLink.AccountLimits = [];
            }
        });
        string[] logins =
        [
            LoginHostDefaults.Login,
            "alice.alias",
            "alice.other",
        ];
        host.Resolver.Add("alice.alias", host.F.Subject);
        host.Resolver.Add("alice.other", host.F.Subject);
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        // Eleven requests over three logins of one account stay inside the
        // login and pair keys; the 11th answers 202 like any other.
        for (int i = 0; i < 11; i++)
        {
            using HttpResponseMessage response = await client.PostAsync(
                client.Path("/email-link"),
                new { login = logins[i % logins.Length] }
            );
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        }

        Assert.Equal(disabled ? 11 : 10, mailer.Links.Count);
    }

    [Fact]
    public async Task TwoLoginsOfOneAccountShareTheAccountLimitAndAFullKeyEndsSilently()
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer, options =>
            options.EmailLink.AccountLimits = [new(TimeSpan.FromHours(1), 1)]
        );
        host.Resolver.Add("alice.alias", host.F.Subject);
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);

        await RequestAsync(client, mailer);
        using HttpResponseMessage silent = await client.PostAsync(
            client.Path("/email-link"),
            new { login = "alice.alias" }
        );

        Assert.Equal(HttpStatusCode.Accepted, silent.StatusCode);
        Assert.Single(mailer.Links);
    }

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task RejectedClientsAndADisabledMethodSendNothing(
        SessionProfile profile
    )
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer);
        LoginClient client = await host.ClientAsync(profile);
        string token = await RequestAsync(client, mailer);

        foreach (
            (string path, object body) in new (string, object)[]
            {
                ("/email-link", new { login = LoginHostDefaults.Login }),
                (
                    "/email-link/complete",
                    new
                    {
                        token,
                        requestId = InteractiveSessionService.NewRequestId(),
                    }
                ),
            }
        )
        {
            using HttpResponseMessage rejected = await client.PostAsync(
                client.Path(path),
                body,
                LoginHttpTests.ClientFault.Rejected
            );
            Assert.Equal(HttpStatusCode.Forbidden, rejected.StatusCode);
        }
        Assert.Single(mailer.Links);
        using (
            HttpResponseMessage unknown = await client.PostAsync(
                client.Path("/email-link/complete"),
                new
                {
                    token,
                    requestId = InteractiveSessionService.NewRequestId(),
                    unknown = 1,
                }
            )
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                (await LoginHost.ErrorAsync(unknown, HttpStatusCode.BadRequest))
                    .GetProperty("code")
                    .GetString()
            );
        }
        // The link was not spent by the rejected calls.
        Assert.Equal(
            "signedIn",
            (
                await LoginHost.ValueAsync(
                    await CompleteAsync(
                        client,
                        token,
                        InteractiveSessionService.NewRequestId()
                    )
                )
            )
                .GetProperty("status")
                .GetString()
        );

        // Mapped with a mailer but the method off: 403 before the body.
        var off = new LinkMailer();
        await using LoginHost disabled = await LoginHost.StartAsync(
            services: services =>
                services.AddSingleton<IEmailLinkLoginMailer>(off)
        );
        LoginClient caller = await disabled.ClientAsync(profile);
        foreach (string path in new[] { "/email-link", "/email-link/complete" })
        {
            using HttpResponseMessage response = await caller.PostAsync(
                caller.Path(path),
                new { }
            );
            Assert.Equal(
                "Authentication.MethodUnavailable",
                (await LoginHost.ErrorAsync(response, HttpStatusCode.Forbidden))
                    .GetProperty("code")
                    .GetString()
            );
        }
        Assert.Empty(off.Links);
    }

    [Fact]
    public async Task ALinkConsumedConcurrentlyBeforeItsContinuationIsAConflict()
    {
        var mailer = new LinkMailer();
        var race = new ConcurrentConsumption();
        await using LoginHost host = await StartAsync(
            mailer,
            services: services =>
                services.AddScoped<IOneTimeIntentStore>(
                    provider => new RacingIntentStore(
                        new EfOneTimeIntentStore<PrimitivesContext>(
                            provider.GetRequiredService<
                                IDbContextFactory<PrimitivesContext>
                            >()
                        ),
                        race
                    )
                )
        );
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        string token = await RequestAsync(client, mailer);
        string requestId = InteractiveSessionService.NewRequestId();

        // Another call consumes the link between this call's read and its
        // consumption and has not stored its continuation yet.
        race.Armed = true;
        using HttpResponseMessage raced = await CompleteAsync(
            client,
            token,
            requestId
        );

        Assert.Equal(
            "Authentication.Conflict",
            (await LoginHost.ErrorAsync(raced, HttpStatusCode.Conflict))
                .GetProperty("code")
                .GetString()
        );

        // The next link is read once: the consumption decides on that read.
        token = await RequestAsync(client, mailer);
        race.Finds = 0;
        JsonElement signedIn = await LoginHost.ValueAsync(
            await CompleteAsync(client, token, requestId)
        );
        Assert.Equal("signedIn", signedIn.GetProperty("status").GetString());
        Assert.Equal(1, race.Finds);
    }

    [Fact]
    public async Task TheRoutesNeedAMailerAndTheMethodNeedsTheRoutes()
    {
        // Without a mailer the routes are not mapped.
        await using LoginHost plain = await LoginHost.StartAsync();
        LoginClient client = await plain.ClientAsync(SessionProfile.Browser);
        using HttpResponseMessage absent = await client.PostAsync(
            client.Path("/email-link"),
            new { login = LoginHostDefaults.Login }
        );
        Assert.Equal(HttpStatusCode.NotFound, absent.StatusCode);

        // LoginMethods.EmailLink without a mailer fails at map time.
        LoginHost prepared = await LoginHost.PrepareAsync(identity: options =>
            options.LoginMethods |= LoginMethods.EmailLink
        );
        await using (prepared)
        {
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            prepared.AddServices(builder.Services);
            await using WebApplication app = builder.Build();
            Assert.Contains(
                "IEmailLinkLoginMailer",
                Assert
                    .Throws<InvalidOperationException>(() =>
                        app.MapTasselliLogin()
                    )
                    .Message
            );
        }
    }

    // A mailer maps the routes; the intent store they redeem must be there.
    [Fact]
    public async Task EmailLinkRoutesWithoutAnIntentStoreFailAtMapTime()
    {
        LoginHost prepared = await LoginHost.PrepareAsync();
        await using (prepared)
        {
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseTestServer();
            prepared.AddServices(builder.Services);
            builder.Services.AddSingleton<IEmailLinkLoginMailer>(
                new LinkMailer()
            );
            builder.Services.RemoveAll<IOneTimeIntentStore>();
            await using WebApplication app = builder.Build();
            Assert.Equal(
                "Tasselli email link login needs an IAuthenticationAccountResolver, AddTasselliOneTimeIntents with an IOneTimeIntentStore and an ISessionPrincipalSource.",
                Assert
                    .Throws<InvalidOperationException>(() =>
                        app.MapTasselliLogin()
                    )
                    .Message
            );
        }
    }

    [Fact]
    public async Task AMatchedLinkThatFailsIsAuditedAndAGuessedOneIsNot()
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer);
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        string stale = await RequestAsync(client, mailer);

        // The credential version moved after the link was issued.
        await host.SeedAsync();
        await InvalidProofAsync(
            await CompleteAsync(
                client,
                stale,
                InteractiveSessionService.NewRequestId()
            )
        );
        // A guessed token matches no intent and writes nothing.
        await InvalidProofAsync(
            await CompleteAsync(
                client,
                "not-a-link",
                InteractiveSessionService.NewRequestId()
            )
        );

        Assert.Equal(
            1,
            await host.F.AuditCountAsync("Authentication.EmailLinkRejected")
        );
    }

    // The literals and the key of the runtime account limits are not
    // repeated here: the erasure must find exactly the rows a real reset
    // request and a real email link request wrote for the account.
    [Fact]
    public async Task ASubjectErasureDeletesTheAccountMailLimitRowsRealRequestsWrote()
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
            {
                options.LoginMethods |= LoginMethods.EmailLink;
                options.EmailLink.MinimumDuration = TimeSpan.Zero;
            },
            services: registered =>
            {
                registered.AddSingleton<IEmailLinkLoginMailer>(mailer);
                registered.AddTasselliSubjectErasure();
                registered.AddTasselliIdentityErasure<PasswordContext>();
            },
            reset: true
        );
        await host.SeedAsync();
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        string[] before = await LimitKeysAsync(host);

        await host.LinkAsync(client);
        await RequestAsync(client, mailer);
        string[] written = [.. (await LimitKeysAsync(host)).Except(before)];

        SubjectErasureReport report;
        using (IServiceScope scope = host.App.Services.CreateScope())
        {
            report = await scope
                .ServiceProvider.GetRequiredService<ISubjectEraser>()
                .EraseAsync(new(host.F.Subject, "staff-1"), default);
        }

        Assert.NotEqual(SubjectErasureStatus.Refused, report.Status);
        string[] deleted = [.. written.Except(await LimitKeysAsync(host))];
        int windows =
            new PasswordCredentialOptions().ResetAccountLimits.Length
            + new TasselliIdentityOptions().EmailLink.AccountLimits.Length;
        Assert.Equal(windows, deleted.Length);
        Assert.Empty(deleted.Except(written));
    }

    // The routes check the method before the service is reached; the
    // service refuses on its own for any other caller.
    [Fact]
    public async Task TheServiceRefusesBothStepsWhenTheMethodIsOff()
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await LoginHost.StartAsync(
            services: services =>
                services.AddSingleton<IEmailLinkLoginMailer>(mailer)
        );
        using IServiceScope scope = host.App.Services.CreateScope();
        EmailLinkLoginService links =
            scope.ServiceProvider.GetRequiredService<EmailLinkLoginService>();
        SessionClient client = PasswordFixture.NewClient();

        await RefusedAsync("Authentication.MethodUnavailable", () =>
            links.RequestAsync(
                LoginHostDefaults.Login,
                client,
                PasswordFixture.Network
            )
        );
        await RefusedAsync("Authentication.MethodUnavailable", () =>
            links.CompleteAsync(
                "not-a-link",
                new LoginStart(client, InteractiveSessionService.NewRequestId())
            )
        );
        Assert.Empty(mailer.Links);
    }

    [Fact]
    public async Task AMalformedStartIsRefusedBeforeTheLinkIsSpent()
    {
        var mailer = new LinkMailer();
        await using LoginHost host = await StartAsync(mailer);
        using IServiceScope scope = host.App.Services.CreateScope();
        EmailLinkLoginService links =
            scope.ServiceProvider.GetRequiredService<EmailLinkLoginService>();
        SessionClient client = PasswordFixture.NewClient();
        await links.RequestAsync(
            LoginHostDefaults.Login,
            client,
            PasswordFixture.Network
        );
        string token = Assert.Single(mailer.Links).Token;

        await RefusedAsync("Authentication.InvalidInput", () =>
            links.CompleteAsync(token, new LoginStart(client, "short"))
        );

        // Still unconsumed: the consumption clears the stored login.
        Assert.Equal(LoginHostDefaults.Login, await StoredLoginAsync(host));
    }

    [Fact]
    public async Task AFailedDeliveryEndsSilentlyAndIsCounted()
    {
        var mailer = new ActingMailer
        {
            Act = () =>
                throw new InvalidOperationException("mail transport down"),
        };
        await using LoginHost host = await StartAsync(
            new LinkMailer(),
            services: services =>
                services.AddSingleton<IEmailLinkLoginMailer>(mailer)
        );
        using IServiceScope scope = host.App.Services.CreateScope();
        EmailLinkLoginService links =
            scope.ServiceProvider.GetRequiredService<EmailLinkLoginService>();
        long failures = 0;
        using MeterListener listener = PostLoginHookTests.Listen(
            "tasselli.email_link.delivery_failures",
            value => Interlocked.Add(ref failures, value)
        );

        await links.RequestAsync(
            LoginHostDefaults.Login,
            PasswordFixture.NewClient(),
            PasswordFixture.Network
        );

        Assert.Equal(1, mailer.Calls);
        Assert.True(Interlocked.Read(ref failures) >= 1);
    }

    [Fact]
    public async Task ARequestPastTheMinimumDurationRecordsItsOverrun()
    {
        var mailer = new ActingMailer();
        await using LoginHost host = await StartAsync(
            new LinkMailer(),
            identity: options =>
                options.EmailLink.MinimumDuration = TimeSpan.FromMilliseconds(
                    50
                ),
            services: services =>
                services.AddSingleton<IEmailLinkLoginMailer>(mailer)
        );
        StrongAuthenticationTests.TestClock clock = host.F.Clock;
        // Frozen time that moves three seconds while the mail is sent.
        clock.Timestamp = 0;
        mailer.Act = () => clock.Timestamp = 3 * clock.TimestampFrequency;
        using IServiceScope scope = host.App.Services.CreateScope();
        EmailLinkLoginService links =
            scope.ServiceProvider.GetRequiredService<EmailLinkLoginService>();
        var overruns = new ConcurrentQueue<double>();
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, meters) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Authentication"
                    && instrument.Name == "tasselli.email_link.overruns"
                )
                {
                    meters.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<double>(
            (_, value, _, _) => overruns.Enqueue(value)
        );
        listener.Start();

        await links.RequestAsync(
            LoginHostDefaults.Login,
            PasswordFixture.NewClient(),
            PasswordFixture.Network
        );

        Assert.Equal(1, mailer.Calls);
        Assert.Contains(3000d, overruns);
    }

    [Fact]
    public async Task ARequestWithoutAMinimumDurationRecordsNoOverrun()
    {
        var mailer = new ActingMailer();
        await using LoginHost host = await StartAsync(
            new LinkMailer(),
            services: services =>
                services.AddSingleton<IEmailLinkLoginMailer>(mailer)
        );
        StrongAuthenticationTests.TestClock clock = host.F.Clock;
        // Frozen time that moves seven seconds while the mail is sent.
        clock.Timestamp = 0;
        mailer.Act = () => clock.Timestamp = 7 * clock.TimestampFrequency;
        using IServiceScope scope = host.App.Services.CreateScope();
        EmailLinkLoginService links =
            scope.ServiceProvider.GetRequiredService<EmailLinkLoginService>();
        var overruns = new ConcurrentQueue<double>();
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, meters) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Authentication"
                    && instrument.Name == "tasselli.email_link.overruns"
                )
                {
                    meters.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<double>(
            (_, value, _, _) => overruns.Enqueue(value)
        );
        listener.Start();

        await links.RequestAsync(
            LoginHostDefaults.Login,
            PasswordFixture.NewClient(),
            PasswordFixture.Network
        );

        Assert.Equal(1, mailer.Calls);
        Assert.DoesNotContain(7000d, overruns);
    }

    [Fact]
    public async Task ARequestOfExactlyTheMinimumDurationRecordsNoOverrun()
    {
        var mailer = new ActingMailer();
        await using LoginHost host = await StartAsync(
            new LinkMailer(),
            identity: options =>
                options.EmailLink.MinimumDuration = TimeSpan.FromSeconds(2),
            services: services =>
                services.AddSingleton<IEmailLinkLoginMailer>(mailer)
        );
        StrongAuthenticationTests.TestClock clock = host.F.Clock;
        // Frozen time that moves exactly the minimum while the mail is sent.
        clock.Timestamp = 0;
        mailer.Act = () => clock.Timestamp = 2 * clock.TimestampFrequency;
        using IServiceScope scope = host.App.Services.CreateScope();
        EmailLinkLoginService links =
            scope.ServiceProvider.GetRequiredService<EmailLinkLoginService>();
        var overruns = new ConcurrentQueue<double>();
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, meters) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Authentication"
                    && instrument.Name == "tasselli.email_link.overruns"
                )
                {
                    meters.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<double>(
            (_, value, _, _) => overruns.Enqueue(value)
        );
        listener.Start();

        await links.RequestAsync(
            LoginHostDefaults.Login,
            PasswordFixture.NewClient(),
            PasswordFixture.Network
        );

        Assert.Equal(1, mailer.Calls);
        Assert.DoesNotContain(2000d, overruns);
    }

    private static async Task<string[]> LimitKeysAsync(LoginHost host)
    {
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        return
        [
            .. await context
                .Set<ActionLimitRecord>()
                .Select(row => row.KeyHash)
                .ToListAsync(),
        ];
    }

    private static Task<LoginHost> StartAsync(
        LinkMailer mailer,
        Action<TasselliIdentityOptions>? identity = null,
        RecordingHook? hook = null,
        Action<IServiceCollection>? services = null
    ) =>
        LoginHost.StartAsync(
            identity: options =>
            {
                options.LoginMethods |= LoginMethods.EmailLink;
                options.EmailLink.MinimumDuration = TimeSpan.Zero;
                identity?.Invoke(options);
            },
            services: registered =>
            {
                registered.AddSingleton<IEmailLinkLoginMailer>(mailer);
                if (hook is not null)
                {
                    registered.AddSingleton<IPostLoginHook>(hook);
                }
                services?.Invoke(registered);
            }
        );

    private static async Task<string> RequestAsync(
        LoginClient client,
        LinkMailer mailer,
        string login = LoginHostDefaults.Login
    )
    {
        int before = mailer.Links.Count;
        using HttpResponseMessage response = await client.PostAsync(
            client.Path("/email-link"),
            new { login }
        );
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal(before + 1, mailer.Links.Count);
        return mailer.Links.Last().Token;
    }

    private static async Task RefusedAsync(string code, Func<Task> action) =>
        Assert.Equal(
            code,
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(action)
            ).Code
        );

    private static async Task<string?> StoredLoginAsync(LoginHost host)
    {
        await using PrimitivesContext context =
            host.R.Intents.CreateDbContext();
        return (await context.Set<OneTimeIntentRecord>().SingleAsync()).Login;
    }

    private static async Task<string> RefusalAsync(
        LoginClient client,
        string token
    )
    {
        using HttpResponseMessage response = await CompleteAsync(
            client,
            token,
            InteractiveSessionService.NewRequestId()
        );
        return PasswordRoutesHttpTests.WithoutTraceId(
            await LoginHost.ErrorAsync(response, HttpStatusCode.BadRequest)
        );
    }

    private static Task<HttpResponseMessage> CompleteAsync(
        LoginClient client,
        string token,
        string requestId
    ) =>
        client.PostAsync(
            client.Path("/email-link/complete"),
            new { token, requestId }
        );

    private static async Task InvalidProofAsync(HttpResponseMessage response)
    {
        using (response)
        {
            Assert.Equal(
                "Authentication.InvalidProof",
                (
                    await LoginHost.ErrorAsync(
                        response,
                        HttpStatusCode.BadRequest
                    )
                )
                    .GetProperty("code")
                    .GetString()
            );
        }
    }

    // Every line the host logs, at any level.
    private sealed class LogLines : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> Lines { get; } = new();

        public ILogger CreateLogger(string categoryName) => this;

        public void Dispose() { }

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        ) => Lines.Enqueue(formatter(state, exception) + exception);
    }

    private sealed class ConcurrentConsumption
    {
        public bool Armed { get; set; }

        public int Finds { get; set; }
    }

    // When armed, the next consumption is won by "another call": the row is
    // consumed and this caller loses.
    private sealed class RacingIntentStore(
        IOneTimeIntentStore inner,
        ConcurrentConsumption race
    ) : IOneTimeIntentStore
    {
        public Task AddAsync(
            OneTimeIntent intent,
            CancellationToken cancellationToken
        ) => inner.AddAsync(intent, cancellationToken);

        public Task<OneTimeIntent?> FindAsync(
            Guid id,
            CancellationToken cancellationToken
        )
        {
            race.Finds++;
            return inner.FindAsync(id, cancellationToken);
        }

        public async Task<bool> TryConsumeAsync(
            Guid id,
            string tokenHash,
            string purpose,
            long credentialVersion,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            bool consumed = await inner.TryConsumeAsync(
                id,
                tokenHash,
                purpose,
                credentialVersion,
                now,
                cancellationToken
            );
            if (race.Armed)
            {
                race.Armed = false;
                return false;
            }
            return consumed;
        }

        public Task<bool> TryFinishAsync(
            Guid id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => inner.TryFinishAsync(id, now, cancellationToken);

        public Task<int> PurgeAsync(
            DateTimeOffset expiredBefore,
            CancellationToken cancellationToken
        ) => inner.PurgeAsync(expiredBefore, cancellationToken);
    }
}
