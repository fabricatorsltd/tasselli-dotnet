using System.Collections.Immutable;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0011, sign-in with an approval, over the real stores and the login
// routes. The app answers through the service, on a session of its own.
public sealed class DeviceKeyApprovalLoginTests
{
    private const StrongAuthenticationMethods BothFlags =
        StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval;

    private const string InvalidProof = "Authentication.InvalidProof";
    private const string Refused = "Authentication.ApprovalRefused";
    private const string Recovery = "0123456789ABCDEF0123456789ABCDEF";
    private const string Outside = "203.0.113.50";
    private const string Inside = "198.51.100.7";
    private const string Blocked = "203.0.113.99";
    private const string Route = "/second-factor/device-key-approval";

    public static TheoryData<Source, StrongAuthenticationMethods> Offers
    {
        get
        {
            TheoryData<Source, StrongAuthenticationMethods> data = [];
            foreach (Source source in Enum.GetValues<Source>())
            {
                data.Add(source, BothFlags);
                data.Add(source, StrongAuthenticationMethods.DeviceKey);
                data.Add(source, StrongAuthenticationMethods.DeviceKeyApproval);
            }
            return data;
        }
    }

    [Theory]
    [MemberData(nameof(Offers))]
    public async Task ABrowserIsAskedForTheApprovalOnlyWhereAFactorIsAskedAndThePolicyAllowsIt(
        Source source,
        StrongAuthenticationMethods allowed
    )
    {
        await using Fixture f = await Fixture.StartAsync(source, allowed);

        string[] browser = await f.OfferAsync(SessionProfile.Browser);
        string[] tablet = await f.OfferAsync(SessionProfile.Native, "android");

        Assert.Equal(
            allowed == BothFlags && source != Source.None
                ? ["deviceKeyApproval", "recovery"]
                : ["signedIn"],
            browser
        );
        Assert.Equal(["signedIn"], tablet);

        // A blocked subject is told at once only where an active one signs
        // in at once.
        f.Block();
        Assert.Equal(
            browser is ["signedIn"]
                ? ["Authentication.AccountBlocked"]
                : browser,
            await f.OfferAsync(SessionProfile.Browser)
        );
    }

    [Theory]
    [InlineData(Source.Global)]
    [InlineData(Source.Roles)]
    [InlineData(Source.Provider)]
    [InlineData(Source.Access)]
    public async Task AnApprovedLoginStartsAMultiFactorSessionThatNamesTheApproval(
        Source source
    )
    {
        await using Fixture f = await Fixture.StartAsync(source);
        Login login = await f.LoginAsync();
        Assert.False(
            login.Prompt.TryGetProperty("rememberFactorOffered", out _)
        );
        JsonElement started = await f.BeginAsync(login);

        await f.ApproveAsync(started);
        JsonElement value = await f.PolledAsync(login, started);

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        JsonElement session = value.GetProperty("session");
        Assert.Equal(
            (int)AuthenticationAssurance.MultiFactor,
            session.GetProperty("assurance").GetInt32()
        );
        Assert.Equal(
            JsonValueKind.Null,
            session.GetProperty("restriction").ValueKind
        );
        using (
            HttpResponseMessage method = await login.Client.SendAsync(
                "/fixture/method"
            )
        )
        {
            Assert.Equal(
                "DeviceKeyApproval",
                (await LoginHost.ValueAsync(method)).GetString()
            );
        }
        using HttpResponseMessage state = await login.Client.SendAsync(
            "/auth/identity/state"
        );
        Assert.Equal(
            "multiFactor",
            (await LoginHost.ValueAsync(state))
                .GetProperty("session")
                .GetProperty("assurance")
                .GetString()
        );
        Assert.Equal(1, await f.SessionsAsync());
    }

    // The StepUp point asks a factor of the subject before a proof is minted,
    // whether MFA is required or not.
    [Theory]
    [InlineData(BothFlags, true)]
    [InlineData(StrongAuthenticationMethods.DeviceKey, false)]
    [InlineData(StrongAuthenticationMethods.DeviceKeyApproval, false)]
    public async Task AStepUpRuleCountsTheApprovalOfABrowserWhosePolicyAllowsIt(
        StrongAuthenticationMethods allowed,
        bool counts
    )
    {
        await using Fixture f = await Fixture.StartAsync(
            Source.None,
            allowed,
            rules:
            [
                new(
                    "step-mfa",
                    AccessPoint.StepUp,
                    AccessOutcome.RequireMultiFactor
                )
                {
                    Zone = ZoneCondition.OutsideZone,
                    ZoneId = "office",
                },
            ]
        );
        (LoginClient browser, JsonElement signed) = await f.LoginAsync();
        browser.Remember(signed);

        using HttpResponseMessage response = await browser.PostAsync(
            "/auth/identity/step-up/totp/complete",
            new { challengeId = "x", code = "000000" }
        );

        // With a factor to give, the point lets it go on to the factor.
        JsonElement error = await LoginHost.ErrorAsync(
            response,
            counts ? HttpStatusCode.BadRequest : HttpStatusCode.Forbidden
        );
        Assert.Equal(
            counts ? InvalidProof : "Authentication.MfaSetupRequired",
            error.GetProperty("code").GetString()
        );
        Assert.Equal(
            allowed == StrongAuthenticationMethods.DeviceKey,
            error.TryGetProperty("factorElsewhere", out _)
        );
    }

    [Theory]
    [InlineData(BothFlags)]
    [InlineData(StrongAuthenticationMethods.DeviceKey)]
    public async Task TheSessionLoginRefusesAPrimaryProofWhereTheApprovalIsTheFactor(
        StrongAuthenticationMethods allowed
    )
    {
        await using Fixture f = await Fixture.StartAsync(
            Source.Access,
            allowed
        );
        LoginClient browser = await f.Host.ClientAsync(SessionProfile.Browser);
        using HttpResponseMessage minted = await browser.PostAsync(
            "/fixture/proof",
            new { }
        );

        using HttpResponseMessage response = await browser.PostAsync(
            "/auth/session/browser/login",
            new
            {
                userId = TestUserIds.Text("user-1"),
                proof = (await LoginHost.ValueAsync(minted)).GetString(),
                requestId = InteractiveSessionService.NewRequestId(),
            }
        );

        Assert.Equal(
            allowed == BothFlags
                ? HttpStatusCode.Unauthorized
                : HttpStatusCode.Forbidden,
            response.StatusCode
        );
        string body = await response.Content.ReadAsStringAsync();
        Assert.Contains(
            allowed == BothFlags
                ? "Authentication.MfaLoginRequired"
                : "Authentication.MfaSetupRequired",
            body,
            StringComparison.Ordinal
        );
        Assert.Equal(
            allowed != BothFlags,
            body.Contains("factorElsewhere", StringComparison.Ordinal)
        );
        // The refused session was started and revoked at once.
        Assert.Equal(0, await f.SessionsAsync(live: true));
    }

    [Fact]
    public async Task AnAllowedTotpIsOfferedBesideTheApprovalAndAnUnallowedOneIsNot()
    {
        await using Fixture beside = await Fixture.StartAsync(
            Source.Global,
            BothFlags | StrongAuthenticationMethods.Totp
        );
        await beside.SeedTotpAsync();
        await using Fixture masked = await Fixture.StartAsync(Source.Global);
        await masked.SeedTotpAsync();

        Assert.Equal(
            ["deviceKeyApproval", "totp", "recovery"],
            await beside.OfferAsync(SessionProfile.Browser)
        );
        // A TOTP that does not count would sign in without the key.
        Assert.Equal(
            ["deviceKeyApproval", "recovery"],
            await masked.OfferAsync(SessionProfile.Browser)
        );
    }

    [Fact]
    public async Task ATotpAskedOnlyBecauseItIsEnrolledBringsNoApproval()
    {
        await using Fixture f = await Fixture.StartAsync(
            Source.None,
            BothFlags | StrongAuthenticationMethods.Totp
        );
        await f.SeedTotpAsync();

        Login login = await f.LoginAsync();

        Assert.Equal(["totp", "recovery"], login.Methods);
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await f.BeginCodeAsync(login)
        );
    }

    [Fact]
    public async Task PollsOfAWaitingApprovalSpendNothingAndNeverConflict()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        JsonElement started = await f.BeginAsync(login);
        LoginContinuationRecord before = await f.ContinuationAsync();
        Assert.Equal(1, before.Attempts);
        string same = InteractiveSessionService.NewRequestId();

        foreach (
            (string? request, bool open) in new (string?, bool)[]
            {
                (same, false),
                (same, false),
                (null, false),
                (null, true),
                (same, false),
            }
        )
        {
            if (open)
            {
                await f.OpenAsync(started);
            }
            Assert.NotEqual(
                "signedIn",
                (await f.PolledAsync(login, started, request))
                    .GetProperty("status")
                    .GetString()
            );
        }
        // In parallel, over one connection each.
        string[] waiting = await Task.WhenAll(
            Enumerable
                .Range(0, 6)
                .Select(async index =>
                    (
                        await f.PolledAsync(
                            login,
                            started,
                            index % 2 == 0 ? same : null
                        )
                    )
                        .GetProperty("status")
                        .GetString()!
                )
        );
        Assert.All(waiting, status => Assert.Equal("opened", status));

        LoginContinuationRecord after = await f.ContinuationAsync();
        Assert.Equal(before.Attempts, after.Attempts);
        Assert.Equal(before.Version, after.Version);
        await f.ApproveAsync(started);
        Assert.Equal(
            "signedIn",
            (await f.PolledAsync(login, started, same))
                .GetProperty("status")
                .GetString()
        );
    }

    [Fact]
    public async Task ARetryOfTheRedeemingPollGetsTheSameSessionAndAnotherRequestNone()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        JsonElement started = await f.BeginAsync(login);
        await f.ApproveAsync(started);
        string request = InteractiveSessionService.NewRequestId();
        // The answer of the first is lost with its cookies.
        (Dictionary<string, string>, string) saved = login.Client.Save();
        JsonElement first = await f.PolledAsync(login, started, request);
        login.Client.Restore(saved);
        // The approval is not read again: it is not even there.
        await f.DropChallengesAsync();

        JsonElement again = await f.PolledAsync(login, started, request);

        Assert.Equal("signedIn", again.GetProperty("status").GetString());
        Assert.Equal(
            first.GetProperty("session").GetProperty("id").GetGuid(),
            again.GetProperty("session").GetProperty("id").GetGuid()
        );
        login.Client.Restore(saved);
        Assert.Equal(InvalidProof, await f.PollCodeAsync(login, started));
        Assert.Equal(1, await f.SessionsAsync());
    }

    [Fact]
    public async Task ParallelRedeemingPollsStartOneSession()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        JsonElement started = await f.BeginAsync(login);
        await f.ApproveAsync(started);

        string?[] codes = await Task.WhenAll(
            Enumerable
                .Range(0, 5)
                .Select(async _ =>
                {
                    using HttpResponseMessage response = await f.PollAsync(
                        login,
                        started
                    );
                    return response.IsSuccessStatusCode
                        ? null
                        : await CodeAsync(response);
                })
        );

        Assert.Single(codes, code => code is null);
        Assert.Equal(4, codes.Count(code => code == InvalidProof));
        Assert.Equal(1, await f.SessionsAsync());
    }

    // The rival redeems after this poll read the approval and before it
    // checks that the continuation still names it.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task APollThatLosesToTheRedeemingOneIsNeverToldOfARefusal(
        bool sameRequest
    )
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        JsonElement started = await f.BeginAsync(login);
        await f.ApproveAsync(started);
        string request = InteractiveSessionService.NewRequestId();
        (Dictionary<string, string>, string) saved = login.Client.Save();
        JsonElement winner = default;
        f.Consuming.BeforeSecondFind = async () =>
        {
            winner = await f.PolledAsync(login, started, request);
            login.Client.Restore(saved);
        };

        if (sameRequest)
        {
            JsonElement loser = await f.PolledAsync(login, started, request);
            Assert.Equal(
                winner.GetProperty("session").GetProperty("id").GetGuid(),
                loser.GetProperty("session").GetProperty("id").GetGuid()
            );
        }
        else
        {
            Assert.Equal(InvalidProof, await f.PollCodeAsync(login, started));
        }

        Assert.NotEqual(default, winner);
        Assert.Equal(1, await f.SessionsAsync());
    }

    [Fact]
    public async Task TheAppFindsTheNewestCodeOfEachWaitingSignIn()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        await f.BeginAsync(login);
        JsonElement started = await f.BeginAsync(login);
        JsonElement other = await f.BeginAsync(await f.LoginAsync());

        ImmutableArray<DeviceKeyApprovalRequest> listed = [];
        await f.PhoneAsync(async service =>
            listed = await service.PendingDeviceKeyApprovalsAsync(default)
        );

        Assert.Equal(
            [Id(other), Id(started)],
            listed.Select(request => request.ApprovalId)
        );
        Assert.All(listed, request =>
            Assert.Equal(DeviceKeyApprovalPurpose.SignIn, request.Purpose)
        );
        await f.ApproveAsync(started);
        Assert.Equal(
            "signedIn",
            (await f.PolledAsync(login, started))
                .GetProperty("status")
                .GetString()
        );
    }

    // Only once the password is right, and once the approval is the current
    // one of the sign-in.
    [Fact]
    public async Task ASignInWakesThePhoneOnceItsApprovalIsCurrent()
    {
        await using Fixture f = await Fixture.StartAsync(more: services =>
            services.AddTasselliApprovalPush(options =>
                options.Relay = "https://relay.example.com"
            )
        );
        await f.StopWakingAsync();
        ApprovalWakeQueue queue =
            f.Host.App.Services.GetRequiredService<ApprovalWakeQueue>();
        string handle = AuthenticationRules.Token();
        // The session that stored the handle.
        Login earlier = await f.LoginAsync();
        JsonElement approved = await f.BeginAsync(earlier);
        await f.ApproveAsync(approved);
        await f.PolledAsync(earlier, approved);
        Guid session = await f.SessionIdAsync();
        await f.ChangeAsync(account =>
            account with
            {
                DeviceKeys =
                [
                    .. account.DeviceKeys.Select(key =>
                        key with
                        {
                            PushHandle = handle,
                            PushSessionId = session,
                        }
                    ),
                ],
            }
        );
        Login login = await f.LoginAsync();
        Assert.False(queue.TryTake(out _));

        JsonElement started = await f.BeginAsync(login);

        Assert.True(started.GetProperty("notified").GetBoolean());
        Assert.True(queue.TryTake(out ApprovalWake? wake));
        Assert.Equal(handle, wake.Handle);
        Assert.Equal(
            started.GetProperty("expiresAt").GetDateTimeOffset(),
            wake.ExpiresAt
        );

        JsonElement silent = await LoginHost.ValueAsync(
            await login.Client.PostAsync(
                login.Client.Path(Route),
                new { continuation = login.Continuation, push = false }
            )
        );
        Assert.False(silent.GetProperty("notified").GetBoolean());
        // A begin that loses its continuation wakes nobody.
        f.Consuming.BeforeSecondFind = null;
        f.Consuming.LoseReservation = true;
        Assert.Equal(InvalidProof, await f.BeginCodeAsync(login));
        Assert.False(queue.TryTake(out _));
    }

    [Fact]
    public async Task ANewCodeReplacesTheOneBeforeIt()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        JsonElement old = await f.BeginAsync(login);
        await f.ApproveAsync(old);

        JsonElement current = await f.BeginAsync(login);

        Assert.Equal(Refused, await f.PollCodeAsync(login, old));
        Assert.Equal(0, await f.SessionsAsync());
        await f.ApproveAsync(current);
        Assert.Equal(
            "signedIn",
            (await f.PolledAsync(login, current))
                .GetProperty("status")
                .GetString()
        );
    }

    [Fact]
    public async Task EveryCodeSpendsAnAttemptThatARefusalAndAnExpiryDoNotGiveBack()
    {
        await using Fixture f = await Fixture.StartAsync(configure: options =>
        {
            options.ContinuationLifetime = TimeSpan.FromMinutes(15);
            // Room for the subject, so the continuation's own bound is met.
            options.SecondFactorPairLimit = new(TimeSpan.FromHours(1), 50);
            options.SecondFactorSubjectLimits =
            [
                new(TimeSpan.FromHours(1), 50),
            ];
        });
        Login login = await f.LoginAsync();

        JsonElement refused = await f.BeginAsync(login);
        await f.PhoneAsync(service =>
            service.RefuseDeviceKeyApprovalAsync(Id(refused), false, default)
        );
        Assert.Equal(Refused, await f.PollCodeAsync(login, refused));
        JsonElement expired = await f.BeginAsync(login);
        f.Host.F.Clock.Advance(TimeSpan.FromMinutes(3));
        Assert.Equal(
            "Authentication.ApprovalExpired",
            await f.PollCodeAsync(login, expired)
        );
        Assert.Equal(2, (await f.ContinuationAsync()).Attempts);
        for (int code = 0; code < 3; code++)
        {
            await f.BeginAsync(login);
        }

        Assert.Equal(InvalidProof, await f.BeginCodeAsync(login));
        Assert.Equal(5, (await f.ContinuationAsync()).Attempts);
    }

    [Fact]
    public async Task ACodeNeverOutlivesItsContinuation()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        DateTimeOffset end = login
            .Prompt.GetProperty("expiresAt")
            .GetDateTimeOffset();
        DateTimeOffset now = f.Host.F.Clock.GetUtcNow();

        Assert.Equal(
            now.AddMinutes(2),
            (await f.BeginAsync(login))
                .GetProperty("expiresAt")
                .GetDateTimeOffset()
        );
        f.Host.F.Clock.Advance(end - now - TimeSpan.FromSeconds(40));
        JsonElement late = await f.BeginAsync(login);
        Assert.Equal(end, late.GetProperty("expiresAt").GetDateTimeOffset());
        await f.ApproveAsync(late);
        f.Host.F.Clock.Advance(TimeSpan.FromSeconds(41));

        Assert.Equal(InvalidProof, await f.PollCodeAsync(login, late));
        Assert.Equal(0, await f.SessionsAsync());
    }

    [Fact]
    public async Task ABlockedSubjectIsToldOnlyByThePollThatRedeems()
    {
        await using Fixture f = await Fixture.StartAsync();
        f.Block();
        Login login = await f.LoginAsync();
        JsonElement started = await f.BeginAsync(login);
        Assert.Equal(
            "pending",
            (await f.PolledAsync(login, started))
                .GetProperty("status")
                .GetString()
        );

        await f.ApproveAsync(started);

        Assert.Equal(
            "Authentication.AccountBlocked",
            await f.PollCodeAsync(login, started)
        );
        Assert.Equal(0, await f.SessionsAsync());
    }

    [Fact]
    public async Task ADenyIsAnsweredOnlyByThePollThatRedeems()
    {
        await using Fixture f = await Fixture.StartAsync(
            Source.Access,
            deniedInside: true
        );
        Login login = await f.LoginAsync();
        JsonElement started = await f.BeginAsync(login);
        f.Peer.Address = Inside;
        Assert.Equal(
            "pending",
            (await f.PolledAsync(login, started))
                .GetProperty("status")
                .GetString()
        );

        await f.ApproveAsync(started);

        Assert.Equal(
            "Authentication.AccessDenied",
            await f.PollCodeAsync(login, started)
        );
        f.Peer.Address = Outside;
        Assert.Equal(InvalidProof, await f.PollCodeAsync(login, started));
        Assert.Equal(0, await f.SessionsAsync());
    }

    [Fact]
    public async Task ARequestToRememberTheDeviceIsRefusedBeforeAnythingIsSpent()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        JsonElement started = await f.BeginAsync(login);
        await f.ApproveAsync(started);

        Assert.Equal(
            "Authentication.InvalidInput",
            await f.PollCodeAsync(login, started, remember: true)
        );
        Assert.Equal(
            "signedIn",
            (await f.PolledAsync(login, started))
                .GetProperty("status")
                .GetString()
        );
    }

    [Fact]
    public async Task ARememberedTotpNeverReplacesTheRequiredApproval()
    {
        AccessPeer peer = new() { Address = Inside };
        var provider = new DeviceKeyPolicyTests.FixedProvider(new MfaPolicy());
        await using LoginHost host = await RememberedFactorHttpTests.StartAsync(
            peer,
            more: services =>
            {
                Fixture.AddApprovals(services);
                services.AddSingleton<IIdentityPolicyProvider>(provider);
            },
            identity: options =>
            {
                options.StepUpMethods |= BothFlags;
                options.AccountChange.Mode = AccountChangeMode.FreshFactor;
            }
        );
        using ECDsa key = DeviceKeyLoginHttpTests.NewKey();
        string totp = await host.SeedFactorsAsync();
        await DeviceKeyLoginHttpTests.SeedKeyAsync(host, key);
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        JsonElement prompt = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        Assert.True(prompt.GetProperty("rememberFactorOffered").GetBoolean());
        host.F.Clock.Advance(TimeSpan.FromSeconds(31));
        using (
            HttpResponseMessage remembered = await client.PostAsync(
                client.Path("/second-factor/totp"),
                new
                {
                    continuation = prompt
                        .GetProperty("continuation")
                        .GetString(),
                    code = host.Code(totp),
                    requestId = InteractiveSessionService.NewRequestId(),
                    rememberFactor = true,
                }
            )
        )
        {
            client.Remember(await LoginHost.ValueAsync(remembered));
        }
        JsonElement skipped = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );
        Assert.Equal("signedIn", skipped.GetProperty("status").GetString());
        client.Remember(skipped);

        provider.Policy = new()
        {
            Required = true,
            AllowedFactors = BothFlags,
            AllowRecoveryFactorReplacement = true,
        };
        JsonElement asked = await LoginHost.ValueAsync(
            await client.LoginAsync()
        );

        Assert.Equal(["deviceKeyApproval", "recovery"], Methods(asked));
        Assert.False(asked.TryGetProperty("rememberFactorOffered", out _));
    }

    [Fact]
    public async Task ARecoveryCodeSignsInBesideTheApprovalAndClosesTheCode()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        JsonElement started = await f.BeginAsync(login);
        await f.ApproveAsync(started);

        JsonElement value = await LoginHost.ValueAsync(
            await login.Client.SecondFactorAsync(
                "recovery",
                login.Continuation,
                Recovery,
                InteractiveSessionService.NewRequestId()
            )
        );

        Assert.Equal("signedIn", value.GetProperty("status").GetString());
        Assert.Equal(1, await f.SessionsAsync());
        using HttpResponseMessage late = await f.PollAsync(login, started);
        Assert.False(late.IsSuccessStatusCode);
        Assert.Equal(1, await f.SessionsAsync());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnAccountThatMovedAfterThePasswordGetsNoSession(
        bool security
    )
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        JsonElement started = await f.BeginAsync(login);
        await f.ApproveAsync(started);
        await f.ChangeAsync(account =>
            security
                ? account with
                {
                    SecurityVersion = account.SecurityVersion + 1,
                }
                : account with
                {
                    SessionVersion = account.SessionVersion + 1,
                }
        );

        using HttpResponseMessage response = await f.PollAsync(login, started);

        Assert.False(response.IsSuccessStatusCode);
        Assert.Equal(0, await f.SessionsAsync());
    }

    // The approval is spent and the process stops before the continuation is.
    [Fact]
    public async Task ACrashBetweenTheApprovalAndTheContinuationNeedsANewCode()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        JsonElement started = await f.BeginAsync(login);
        await f.ApproveAsync(started);
        string request = InteractiveSessionService.NewRequestId();
        f.Consuming.Before = () =>
            throw new InvalidOperationException("The process stopped.");

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.PollAsync(login, started, request)
        );

        Assert.Equal(
            InvalidProof,
            await f.PollCodeAsync(login, started, request)
        );
        Assert.Equal(InvalidProof, await f.PollCodeAsync(login, started));
        Assert.Equal(0, await f.SessionsAsync());
        JsonElement next = await f.BeginAsync(login);
        await f.ApproveAsync(next);
        await f.PolledAsync(login, next, request);
        Assert.Equal(1, await f.SessionsAsync());
    }

    [Fact]
    public async Task ANewCodeThatLandsAfterTheRedemptionLeavesOneSessionAtMost()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        JsonElement old = await f.BeginAsync(login);
        await f.ApproveAsync(old);
        JsonElement current = default;
        f.Consuming.Before = async () => current = await f.BeginAsync(login);

        Assert.Equal(InvalidProof, await f.PollCodeAsync(login, old));

        Assert.Equal(0, await f.SessionsAsync());
        await f.ApproveAsync(current);
        await f.PolledAsync(login, current);
        Assert.Equal(1, await f.SessionsAsync());
    }

    [Fact]
    public async Task ADecoyThatIsApprovedIsReportedAndGetsNoSession()
    {
        var catalog = new FakeDecoyCatalog();
        var attempts = new RecordingAttemptObserver();
        await using Fixture f = await Fixture.StartAsync(more: services =>
        {
            services.AddSingleton<IDecoyCatalog>(catalog);
            services.AddSingleton<IAuthenticationAttemptObserver>(attempts);
        });
        // A decoy's password never gets this far: the entry is planted while
        // the second factor is open.
        Login login = await f.LoginAsync();
        catalog.AddAccount(f.Host.F.Subject, LoginHostDefaults.Login);
        JsonElement started = await f.BeginAsync(login);
        await f.PolledAsync(login, started);
        await f.ApproveAsync(started);
        int before = attempts.Attempts.Count;

        // An id that is not the continuation's code is no attempt.
        Assert.Equal(
            InvalidProof,
            await f.PollCodeAsync(
                login,
                JsonSerializer.SerializeToElement(
                    new { approvalId = new string('A', 43) }
                )
            )
        );
        Assert.Equal(before, attempts.Attempts.Count);
        Assert.Equal(InvalidProof, await f.PollCodeAsync(login, started));

        Assert.Equal(before + 1, attempts.Attempts.Count);
        Assert.Equal(
            AuthenticationAttemptOutcome.ProofVerified,
            attempts.Attempts.Last().Outcome
        );
        Assert.Equal(0, await f.SessionsAsync());
    }

    [Fact]
    public async Task AnotherBrowserCannotUseTheContinuationOrItsCode()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        JsonElement started = await f.BeginAsync(login);
        await f.ApproveAsync(started);
        Login thief = login with
        {
            Client = await f.Host.ClientAsync(SessionProfile.Browser),
        };

        Assert.Equal(InvalidProof, await f.BeginCodeAsync(thief));
        Assert.Equal(InvalidProof, await f.PollCodeAsync(thief, started));
        // Another continuation of the subject does not own the code either.
        Assert.Equal(
            InvalidProof,
            await f.PollCodeAsync(await f.LoginAsync(), started)
        );
        Assert.Equal(0, await f.SessionsAsync());
    }

    [Fact]
    public async Task TheLoginRoutesAnswerTheirShapes()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();

        JsonElement started = await f.BeginAsync(login);
        Assert.Equal(
            ["approvalId", "link", "number", "expiresAt", "retryAfterSeconds"],
            Names(started)
        );
        Assert.Equal(
            "https://app.example.com/approve#" + Id(started),
            started.GetProperty("link").GetString()
        );
        using (HttpResponseMessage waiting = await f.PollAsync(login, started))
        {
            Assert.Equal(HttpStatusCode.Accepted, waiting.StatusCode);
            JsonElement value = await LoginHost.ValueAsync(waiting);
            Assert.Equal(["status", "retryAfterSeconds"], Names(value));
            Assert.Equal("pending", value.GetProperty("status").GetString());
            Assert.Equal(2, value.GetProperty("retryAfterSeconds").GetInt32());
        }
        await f.ApproveAsync(started);

        using HttpResponseMessage signed = await f.PollAsync(login, started);
        Assert.Equal(HttpStatusCode.OK, signed.StatusCode);
        Assert.Equal(
            ["status", "session", "csrfToken"],
            Names(await LoginHost.ValueAsync(signed))
        );
    }

    [Fact]
    public async Task TheLoginRoutesAreStrictAndNeedTheBrowsersCsrfToken()
    {
        await using Fixture f = await Fixture.StartAsync();
        Login login = await f.LoginAsync();
        LoginClient client = login.Client;
        string begin = client.Path(Route);
        string complete = begin + "/complete";

        foreach (string path in new[] { begin, complete })
        {
            foreach (
                object body in new object[]
                {
                    new { },
                    new { continuation = login.Continuation, extra = 1 },
                    new { continuation = new string('a', 5000) },
                }
            )
            {
                using HttpResponseMessage malformed = await client.PostAsync(
                    path,
                    body
                );
                Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
                Assert.Equal(
                    "Authentication.InvalidInput",
                    await CodeAsync(malformed)
                );
            }
            using HttpResponseMessage rejected = await client.PostAsync(
                path,
                new { continuation = login.Continuation },
                LoginHttpTests.ClientFault.Rejected
            );
            Assert.Equal(HttpStatusCode.Forbidden, rejected.StatusCode);
        }
        Assert.Equal(0, (await f.ContinuationAsync()).Attempts);
    }

    // A block answers as a wrong proof before the body, and a policy that
    // cannot be read answers 503.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ABlockedSourceOrAnUnreadablePolicyIsAnsweredBeforeTheBody(
        bool unavailable
    )
    {
        await using Fixture f = await Fixture.StartAsync(
            Source.Access,
            more: services =>
                services.Configure<TasselliAccessOptions>(options =>
                    options.StandingBlocks = [
                        new StandingBlock(
                            "approval-routes",
                            "test",
                            [Blocked + "/32"]
                        ),
                    ]
                )
        );
        LoginClient client = await f.Host.ClientAsync(SessionProfile.Browser);
        f.Peer.Address = unavailable ? Outside : Blocked;
        f.Peer.OriginalFor = unavailable;

        foreach (string path in new[] { Route, Route + "/complete" })
        {
            using HttpResponseMessage response = await client.PostAsync(
                client.Path(path),
                new { }
            );
            Assert.Equal(
                unavailable
                    ? HttpStatusCode.ServiceUnavailable
                    : HttpStatusCode.BadRequest,
                response.StatusCode
            );
            Assert.Equal(
                unavailable
                    ? "Authentication.AccessPolicyUnavailable"
                    : InvalidProof,
                await CodeAsync(response)
            );
        }
    }

    [Fact]
    public async Task ANativeClientAndAHostWithoutApprovalsHaveNoLoginRoutes()
    {
        await using (Fixture f = await Fixture.StartAsync())
        {
            LoginClient native = await f.Host.ClientAsync(
                SessionProfile.Native
            );
            using HttpResponseMessage prompt = await native.LoginAsync();
            Assert.DoesNotContain(
                "deviceKeyApproval",
                await prompt.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
            await NoneAsync(native);
        }

        await using LoginHost host = await DeviceKeyLoginHttpTests.StartAsync();
        await NoneAsync(await host.ClientAsync(SessionProfile.Browser));

        static async Task NoneAsync(LoginClient client)
        {
            foreach (string path in new[] { Route, Route + "/complete" })
            {
                using HttpResponseMessage response = await client.PostAsync(
                    client.Path(path),
                    new { }
                );
                Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
            }
        }
    }

    private static string[] Names(JsonElement value) =>
        [.. value.EnumerateObject().Select(member => member.Name)];

    private static string Id(JsonElement started) =>
        started.GetProperty("approvalId").GetString()!;

    private static string[] Methods(JsonElement prompt) =>
        [
            .. prompt
                .GetProperty("methods")
                .EnumerateArray()
                .Select(item => item.GetString()!),
        ];

    private static async Task<string> CodeAsync(HttpResponseMessage response)
    {
        using var json = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync()
        );
        return json
            .RootElement.GetProperty("error")
            .GetProperty("code")
            .GetString()!;
    }

    public enum Source
    {
        None,
        Global,
        Roles,
        Provider,
        Access,
    }

    private sealed record Login(LoginClient Client, JsonElement Prompt)
    {
        public string Continuation =>
            Prompt.GetProperty("continuation").GetString()!;

        public string[] Methods => DeviceKeyApprovalLoginTests.Methods(Prompt);
    }

    // A host with approvals and one subject: a password, a key of ios and a
    // recovery code.
    private sealed class Fixture : IAsyncDisposable
    {
        private readonly ECDsa _key = DeviceKeyLoginHttpTests.NewKey();

        public LoginHost Host { get; private set; } = null!;
        public AccessPeer Peer { get; } = new() { Address = Outside };
        public ConsumeProbe Consuming { get; } = new();

        public static async Task<Fixture> StartAsync(
            Source source = Source.Global,
            StrongAuthenticationMethods allowed = BothFlags,
            bool deniedInside = false,
            Action<TasselliIdentityOptions>? configure = null,
            Action<IServiceCollection>? more = null,
            ImmutableArray<AccessRule>? rules = null
        )
        {
            var f = new Fixture();
            f.Host = await DeviceKeyLoginHttpTests.StartAsync(
                options =>
                {
                    options.StepUpMethods |= BothFlags;
                    options.AccountChange.Mode = AccountChangeMode.FreshFactor;
                    options.Mfa.AllowedFactors = allowed;
                    options.Mfa.Required = source == Source.Global;
                    options.Mfa.RequiredRoles =
                        source == Source.Roles ? ["staff"] : [];
                    configure?.Invoke(options);
                },
                more: services =>
                {
                    AddApprovals(services);
                    f.Consuming.Decorate(services);
                    if (source == Source.Provider)
                    {
                        services.AddSingleton<IIdentityPolicyProvider>(
                            new DeviceKeyPolicyTests.FixedProvider(
                                new()
                                {
                                    Required = true,
                                    AllowedFactors = allowed,
                                    AllowRecoveryFactorReplacement = true,
                                }
                            )
                        );
                    }
                    more?.Invoke(services);
                },
                peer: source == Source.Access || rules is not null
                    ? f.Peer
                    : null,
                rules: source != Source.Access ? rules
                    : deniedInside
                        ?
                        [
                            LoginAccessHttpTests.Rule(
                                AccessOutcome.RequireMultiFactor
                            ),
                            LoginAccessHttpTests.Rule(AccessOutcome.Deny) with
                            {
                                Zone = ZoneCondition.InsideZone,
                            },
                        ]
                    :
                    [
                        LoginAccessHttpTests.Rule(
                            AccessOutcome.RequireMultiFactor
                        ),
                    ],
                map: Map
            );
            f.Host.Facts.Principals[f.Host.F.Subject] = new(
                f.Host.F.Subject,
                ["staff"]
            );
            await f.Host.SeedAsync();
            await DeviceKeyLoginHttpTests.SeedKeyAsync(f.Host, f._key);
            await f.ChangeAsync(account =>
                account with
                {
                    RecoveryHashes = [AuthenticationRules.Hash(Recovery)],
                }
            );
            return f;
        }

        public static void AddApprovals(IServiceCollection services)
        {
            services.Configure<StrongAuthenticationOptions>(options =>
                options.Methods |= BothFlags
            );
            services.AddTasselliDeviceKeys(options =>
                options.Clients = ["ios"]
            );
            services.AddTasselliDeviceKeyApprovals(options =>
                options.Link = "https://app.example.com/approve"
            );
        }

        public Task SeedTotpAsync() =>
            ChangeAsync(account =>
                account with
                {
                    Totp = new(
                        "totp",
                        "Authenticator",
                        Totp.CreateSecret(),
                        0,
                        Host.F.Clock.GetUtcNow()
                    ),
                }
            );

        public void Block() =>
            Host.Resolver.Add(
                LoginHostDefaults.Login,
                Host.F.Subject,
                "suspended"
            );

        public async Task ChangeAsync(
            Func<AuthenticationAccount, AuthenticationAccount> change
        )
        {
            AuthenticationAccount account = await Host.F.AccountAsync();
            Assert.True(
                await Host.F.Store.TryCommitAsync(
                    new(
                        change(account),
                        account.Version,
                        null,
                        Host.F.Clock.GetUtcNow(),
                        1,
                        "Test.Seeded"
                    ),
                    default
                )
            );
        }

        // The methods a password login is asked for, signedIn when it needs
        // none, or the code of the error that ends it.
        public async Task<string[]> OfferAsync(
            SessionProfile profile,
            string client = "ios"
        )
        {
            LoginClient caller = await Host.ClientAsync(profile, client);
            using HttpResponseMessage response = await caller.LoginAsync();
            if (!response.IsSuccessStatusCode)
            {
                return [await CodeAsync(response)];
            }
            JsonElement value = await LoginHost.ValueAsync(response);
            return value.TryGetProperty("methods", out _)
                ? Methods(value)
                : [value.GetProperty("status").GetString()!];
        }

        public async Task<Login> LoginAsync()
        {
            LoginClient client = await Host.ClientAsync(SessionProfile.Browser);
            return new(
                client,
                await LoginHost.ValueAsync(await client.LoginAsync())
            );
        }

        public async Task<JsonElement> BeginAsync(Login login) =>
            await LoginHost.ValueAsync(await PostBeginAsync(login));

        public async Task<string> BeginCodeAsync(Login login)
        {
            using HttpResponseMessage response = await PostBeginAsync(login);
            Assert.False(response.IsSuccessStatusCode);
            return await CodeAsync(response);
        }

        public Task<HttpResponseMessage> PollAsync(
            Login login,
            JsonElement started,
            string? request = null,
            bool remember = false
        ) =>
            login.Client.PostAsync(
                login.Client.Path(Route + "/complete"),
                remember
                    ? new
                    {
                        continuation = login.Continuation,
                        approvalId = Id(started),
                        requestId = request
                            ?? InteractiveSessionService.NewRequestId(),
                        rememberFactor = true,
                    }
                    : new
                    {
                        continuation = login.Continuation,
                        approvalId = Id(started),
                        requestId = request
                            ?? InteractiveSessionService.NewRequestId(),
                    }
            );

        public async Task<JsonElement> PolledAsync(
            Login login,
            JsonElement started,
            string? request = null
        ) =>
            await LoginHost.ValueAsync(
                await PollAsync(login, started, request)
            );

        public async Task<string> PollCodeAsync(
            Login login,
            JsonElement started,
            string? request = null,
            bool remember = false
        )
        {
            using HttpResponseMessage response = await PollAsync(
                login,
                started,
                request,
                remember
            );
            Assert.False(response.IsSuccessStatusCode);
            return await CodeAsync(response);
        }

        // One operation of the app, on the phone's own session.
        public async Task PhoneAsync(
            Func<StrongAuthenticationService, Task> operation
        )
        {
            await using AsyncServiceScope scope =
                Host.App.Services.CreateAsyncScope();
            AuthenticationAccount account = await Host.F.AccountAsync();
            await scope
                .ServiceProvider.GetRequiredService<AuthenticationActorScope>()
                .RunAsAsync(
                    new AuthenticationActor(
                        account.Subject,
                        "phone-binding",
                        Host.F.Clock.GetUtcNow(),
                        AuthenticationAssurance.Primary,
                        account.SecurityVersion
                    )
                    {
                        ClientId = "ios",
                        SessionId = Guid.NewGuid(),
                    },
                    () =>
                        operation(
                            scope.ServiceProvider.GetRequiredService<StrongAuthenticationService>()
                        )
                );
        }

        public Task OpenAsync(JsonElement started) =>
            PhoneAsync(service =>
                service.OpenDeviceKeyApprovalAsync(Id(started), default)
            );

        public Task ApproveAsync(JsonElement started) =>
            PhoneAsync(async service =>
            {
                await service.OpenDeviceKeyApprovalAsync(Id(started), default);
                DeviceKeyChallenge message =
                    await service.BeginDeviceKeyApprovalAsync(
                        Id(started),
                        DeviceKeyHarness.KeyId(_key),
                        started.GetProperty("number").GetString()!,
                        default
                    );
                await service.CompleteDeviceKeyApprovalAsync(
                    message.ChallengeId,
                    DeviceKeyHarness.Sign(_key, message),
                    default
                );
            });

        public async Task<int> SessionsAsync(bool live = false)
        {
            await using PasswordContext context =
                Host.F.Factory.CreateDbContext();
            return await context
                .Set<InteractiveSessionRecord>()
                .CountAsync(row => !live || row.RevokedUtcTicks == null);
        }

        public async Task<Guid> SessionIdAsync()
        {
            await using PasswordContext context =
                Host.F.Factory.CreateDbContext();
            return (
                await context.Set<InteractiveSessionRecord>().SingleAsync()
            ).Id;
        }

        public async Task<LoginContinuationRecord> ContinuationAsync()
        {
            await using PasswordContext context =
                Host.F.Factory.CreateDbContext();
            return await context.Set<LoginContinuationRecord>().SingleAsync();
        }

        // The queue then keeps what the begins put in it.
        public Task StopWakingAsync() =>
            Host
                .App.Services.GetServices<IHostedService>()
                .OfType<ApprovalWakeService>()
                .Single()
                .StopAsync(default);

        public async Task DropChallengesAsync()
        {
            await using PasswordContext context =
                Host.F.Factory.CreateDbContext();
            Assert.NotEqual(
                0,
                await context
                    .Set<AuthenticationChallengeRecord>()
                    .ExecuteDeleteAsync()
            );
        }

        public async ValueTask DisposeAsync()
        {
            _key.Dispose();
            await Host.DisposeAsync();
        }

        private static Task<HttpResponseMessage> PostBeginAsync(Login login) =>
            login.Client.PostAsync(
                login.Client.Path(Route),
                new { continuation = login.Continuation }
            );

        private static void Map(WebApplication app)
        {
            app.MapGet("/fixture/method", (HttpContext http) =>
                {
                    http.Response.Headers.CacheControl = "no-store";
                    return Results.Json(
                        new
                        {
                            isSuccess = true,
                            value = http
                                .Features.Get<SessionHttpIdentityFeature>()!
                                .Identity.Session.Authentication.Method.ToString(),
                        }
                    );
                })
                .RequireAuthorization();
            // A password proof of a host route that names no access point.
            app.MapPost(
                "/fixture/proof",
                async (
                    HttpContext http,
                    SessionHttpTransport transport,
                    PasswordCredentialService passwords
                ) =>
                {
                    http.Response.Headers.CacheControl = "no-store";
                    PasswordLoginResult result =
                        await passwords.VerifyLoginAsync(
                            new(
                                LoginHostDefaults.Login,
                                PasswordFixture.Password,
                                transport.ReadClient(
                                    http,
                                    SessionProfile.Browser
                                )
                            )
                        );
                    return Results.Json(
                        new { isSuccess = true, value = result.Proof!.Token }
                    );
                }
            );
        }
    }

    // Runs a rival once: right before the continuation is consumed, or before
    // the second read of it from now on.
    private sealed class ConsumeProbe
    {
        private int _finds;

        public Func<Task>? Before { get; set; }

        public Func<Task>? BeforeSecondFind { get; set; }

        public bool LoseReservation { get; set; }

        public void Decorate(IServiceCollection services)
        {
            ServiceDescriptor inner = services.Last(item =>
                item.ServiceType == typeof(ILoginContinuationStore)
            );
            services.Add(
                new ServiceDescriptor(
                    typeof(ILoginContinuationStore),
                    provider => new Store(
                        (ILoginContinuationStore)(
                            inner.ImplementationFactory is { } create
                                ? create(provider)
                                : ActivatorUtilities.CreateInstance(
                                    provider,
                                    inner.ImplementationType!
                                )
                        ),
                        this
                    ),
                    inner.Lifetime
                )
            );
        }

        private sealed class Store(
            ILoginContinuationStore inner,
            ConsumeProbe probe
        ) : ILoginContinuationStore
        {
            public Task CreateAsync(
                LoginContinuation continuation,
                CancellationToken cancellationToken
            ) => inner.CreateAsync(continuation, cancellationToken);

            public async Task<LoginContinuation?> FindAsync(
                Guid id,
                CancellationToken cancellationToken
            )
            {
                if (probe.BeforeSecondFind is { } rival && ++probe._finds == 2)
                {
                    probe.BeforeSecondFind = null;
                    await rival();
                }
                return await inner.FindAsync(id, cancellationToken);
            }

            public Task<LoginContinuation?> TryReserveAttemptAsync(
                Guid id,
                long version,
                string challengeId,
                string? requestHash,
                DateTimeOffset now,
                int maximumAttempts,
                CancellationToken cancellationToken
            ) =>
                probe.LoseReservation
                    ? Task.FromResult<LoginContinuation?>(null)
                    : inner.TryReserveAttemptAsync(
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
                if (probe.Before is { } rival)
                {
                    probe.Before = null;
                    await rival();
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
    }
}
