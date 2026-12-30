using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0011 over HTTP: what /state, the action filter and a refusal name as a
// method of a browser whose subject holds only a device key, and the step-up
// and app routes.
public sealed partial class SessionHttpTests
{
    private const string ApprovalStepUp =
        Identity + "/step-up/device-key-approval";
    private const string Approvals = Identity + "/device-key-approvals";

    private static string[] BrowserApprovalPaths =>
        [ApprovalStepUp, ApprovalStepUp + "/complete"];

    private static string[] AppApprovalPaths =>
        [
            Approvals + "/open",
            Approvals + "/begin",
            Approvals + "/complete",
            Approvals + "/pending",
            Approvals + "/refuse",
        ];

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnActionOffersTheApprovalToABrowserWhosePolicyAllowsIt(
        bool allowed
    )
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(
            host,
            projects,
            more: ApprovalServices,
            identity: ApprovalIdentity(allowed)
        );
        using ECDsa key = NewDeviceKey();
        Guid id = projects.Add("Billing API");
        Caller browser = await Caller.LoginAsync(host, SessionProfile.Browser);
        Caller android = await Caller.LoginAsync(
            host,
            SessionProfile.Native,
            "android"
        );
        await SeedDeviceKeyAsync(host, key, "ios");
        string path = "/projects/" + id + "/delete";

        Assert.True(await ElsewhereAsync(android, path));
        if (!allowed)
        {
            Assert.True(await ElsewhereAsync(browser, path));
            return;
        }
        JsonElement challenge = await ChallengeAsync(
            await browser.SendAsync(path, new { })
        );
        Assert.Equal(
            ["deviceKeyApproval"],
            Strings(challenge.GetProperty("methods"))
        );
        await SeedTotpAsync(host);
        Assert.Equal(
            ["deviceKeyApproval", "totp"],
            Strings(
                (
                    await ChallengeAsync(await browser.SendAsync(path, new { }))
                ).GetProperty("methods")
            )
        );
        // The phone itself, and any other native client, never.
        Assert.Equal(
            ["totp"],
            Strings(
                (
                    await ChallengeAsync(await android.SendAsync(path, new { }))
                ).GetProperty("methods")
            )
        );
    }

    [Fact]
    public async Task AnActionThatAsksPhishingResistantOffersNoApproval()
    {
        await using var host = new HttpFixture();
        var projects = new Projects();
        await StartProjectsAsync(
            host,
            projects,
            more: ApprovalServices,
            identity: ApprovalIdentity(true),
            map: app =>
                app.MapPost("/resistant/{id:guid}", (Guid id) =>
                        Results.NoContent()
                    )
                    .RequireTasselliActionConfirmation(
                        "project.resistant",
                        action =>
                        {
                            Acknowledge(action, projects);
                            action.Assurance = new(
                                AuthenticationAssurance.PhishingResistant,
                                TimeSpan.FromMinutes(5)
                            );
                        }
                    )
        );
        using ECDsa key = NewDeviceKey();
        Caller browser = await Caller.LoginAsync(host, SessionProfile.Browser);
        await SeedDeviceKeyAsync(host, key, "ios");

        using HttpResponseMessage refused = await browser.SendAsync(
            "/resistant/" + projects.Add("Billing API"),
            new { }
        );

        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        string body = await refused.Content.ReadAsStringAsync();
        Assert.Contains(
            "Authentication.MfaSetupRequired",
            body,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "deviceKeyApproval",
            body,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task StateOfAHostWithoutApprovalsNeverNamesOne()
    {
        await using var host = new HttpFixture();
        var provider = new DeviceKeyPolicyTests.FixedProvider(
            new MfaPolicy
            {
                AllowedFactors =
                    StrongAuthenticationMethods.Totp
                    | StrongAuthenticationMethods.DeviceKey
                    | StrongAuthenticationMethods.DeviceKeyApproval,
            }
        );
        await StartIdentityAsync(
            host,
            Admitted(host),
            DeviceKeyIdentity(null),
            more: services =>
            {
                DeviceKeyServices(services);
                services.AddSingleton<IIdentityPolicyProvider>(provider);
            }
        );
        Caller browser = await Caller.LoginAsync(host, SessionProfile.Browser);

        JsonElement state = await ValueAsync(
            await browser.SendAsync(Identity + "/state")
        );

        Assert.Equal(
            ["totp", "deviceKey"],
            Strings(state.GetProperty("mfa").GetProperty("allowedFactors"))
        );
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task StateNamesTheApprovalOnABrowserWhosePolicyAllowsIt(
        bool required,
        bool allowed
    )
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(
            host,
            Admitted(host),
            options =>
            {
                ApprovalIdentity(allowed)(options);
                options.Mfa.Required = required;
                options.AllowRecoverySessions = true;
                options.AllowRecoveryFactorReplacement = true;
            },
            more: ApprovalServices
        );
        using ECDsa key = NewDeviceKey();
        Caller browser = await Caller.LoginAsync(host, SessionProfile.Browser);
        Caller android = await Caller.LoginAsync(
            host,
            SessionProfile.Native,
            "android"
        );
        await SeedDeviceKeyAsync(host, key, "ios");

        JsonElement state = await ValueAsync(
            await browser.SendAsync(Identity + "/state")
        );
        JsonElement mfa = state.GetProperty("mfa");
        Assert.Equal(
            allowed,
            Strings(mfa.GetProperty("allowedFactors"))
                .Contains("deviceKeyApproval")
        );
        Assert.Equal(
            required && !allowed,
            mfa.GetProperty("setupRequired").GetBoolean()
        );
        Assert.Equal(
            required && !allowed,
            mfa.TryGetProperty("factorElsewhere", out _)
        );
        JsonElement stepUp = state.GetProperty("stepUp");
        Assert.Equal(
            required && allowed ? "multiFactor" : "primary",
            stepUp.GetProperty("assurance").GetString()
        );
        Assert.Equal(
            (allowed, required) switch
            {
                (true, true) => ["deviceKeyApproval"],
                (true, false) => ["deviceKeyApproval", "primary"],
                _ => ["primary"],
            },
            Strings(stepUp.GetProperty("methods"))
        );

        JsonElement other = await ValueAsync(
            await android.SendAsync(Identity + "/state")
        );
        Assert.DoesNotContain(
            "deviceKeyApproval",
            other.GetRawText(),
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheAppAloneIsShownTheLocationOfTheBrowser(bool centered)
    {
        var resolver = new FakeLocations(
            new ApproximateLocation("IT", "Lombardy", "Milan", 50)
            {
                Latitude = centered ? 45.4642 : null,
                Longitude = centered ? 9.19 : null,
            }
        );
        await using ApprovalHttp f = await ApprovalHttp.StartAsync(
            more: services =>
                services.AddSingleton<IApproximateLocationResolver>(resolver)
        );
        f.Host.Peer = "8.8.8.8";

        JsonElement started = await f.BeginAsync();
        Assert.Equal(
            ["approvalId", "link", "number", "expiresAt", "retryAfterSeconds"],
            Names(started)
        );
        await f.WaitsAsync(started, "pending");
        JsonElement location = (await f.OpenAsync(started)).GetProperty(
            "location"
        );
        // WaitsAsync names every field of the answer to a poll.
        await f.WaitsAsync(started, "opened");

        Assert.Equal(
            centered
                ? """{"country":"IT","region":"Lombardy","city":"Milan","radiusKilometers":50,"latitude":45.5,"longitude":9.2}"""
                : """{"country":"IT","region":"Lombardy","city":"Milan","radiusKilometers":50,"latitude":null,"longitude":null}""",
            location.GetRawText()
        );
        Assert.Equal([IPAddress.Parse("8.8.8.8")], resolver.Asked);
    }

    // The peer of every request is the public address of a BFF.
    [Theory]
    [InlineData(false, false, "8.8.4.4")]
    [InlineData(true, false, null)]
    [InlineData(true, true, "8.8.8.8")]
    public async Task WithTheForwardingOnOnlyAnAddressTheBffVouchedForIsLookedUp(
        bool forwarding,
        bool authenticated,
        string? asked
    )
    {
        var resolver = new FakeLocations(
            new ApproximateLocation("IT", null, null, 50)
        );
        await using ApprovalHttp f = await ApprovalHttp.StartAsync(
            more: services =>
                services
                    .AddSingleton<IApproximateLocationResolver>(resolver)
                    .AddSingleton<IStartupFilter>(
                        new BffFilter(forwarding, authenticated)
                    )
        );
        f.Host.Peer = null;

        JsonElement started = await f.BeginAsync();
        JsonElement location = (await f.OpenAsync(started)).GetProperty(
            "location"
        );

        Assert.Equal(asked, resolver.Asked.SingleOrDefault()?.ToString());
        Assert.Equal(
            asked is null ? JsonValueKind.Null : JsonValueKind.Object,
            location.ValueKind
        );
    }

    [Fact]
    public async Task AnApprovedStepUpGivesTheBrowserAProofOverHttp()
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync();

        JsonElement started = await ValueAsync(
            await f.Browser.SendAsync(ApprovalStepUp, new { })
        );
        Assert.Equal(
            ["approvalId", "link", "number", "expiresAt", "retryAfterSeconds"],
            Names(started)
        );
        string id = started.GetProperty("approvalId").GetString()!;
        string number = started.GetProperty("number").GetString()!;
        Assert.Equal(43, id.Length);
        Assert.Equal(
            "https://app.example.com/approve#" + id,
            started.GetProperty("link").GetString()
        );
        Assert.Equal(2, number.Length);
        Assert.Equal(2, started.GetProperty("retryAfterSeconds").GetInt32());
        Assert.Equal(
            f.Now.AddMinutes(2),
            started.GetProperty("expiresAt").GetDateTimeOffset()
        );
        await f.WaitsAsync(started, "pending");

        JsonElement opened = await f.OpenAsync(started);
        Assert.Equal(
            [
                "approvalId",
                "purpose",
                "origin",
                "action",
                "requestedAt",
                "expiresAt",
                "location",
            ],
            Names(opened)
        );
        Assert.Equal(id, opened.GetProperty("approvalId").GetString());
        Assert.Equal("step-up", opened.GetProperty("purpose").GetString());
        Assert.Equal(
            "https://example.test",
            opened.GetProperty("origin").GetString()
        );
        Assert.Equal(
            JsonValueKind.Null,
            opened.GetProperty("action").ValueKind
        );
        Assert.Equal(
            JsonValueKind.Null,
            opened.GetProperty("location").ValueKind
        );
        Assert.Equal(
            f.Now,
            opened.GetProperty("requestedAt").GetDateTimeOffset()
        );
        await f.WaitsAsync(started, "opened");

        JsonElement message = await ValueAsync(
            await f.NumberAsync(started, number)
        );
        Assert.Equal(["message", "expiresAt"], Names(message));
        string[] lines = MessageLines(message);
        Assert.Equal(12, lines.Length);
        Assert.Equal("tasselli-device-key-approval/1", lines[0]);
        Assert.Equal("purpose:step-up", lines[1]);
        Assert.Equal("approval:" + id, lines[5]);
        Assert.Equal("number:" + number, lines[9]);
        await f.WaitsAsync(started, "opened");

        using (HttpResponseMessage signed = await f.SignAsync(started, message))
        {
            Assert.Equal(HttpStatusCode.NoContent, signed.StatusCode);
            Assert.Equal("no-store", signed.Headers.CacheControl?.ToString());
        }
        using HttpResponseMessage answer = await f.PollAsync(started);
        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        JsonElement proof = await ValueAsync(answer);
        Assert.Equal(["proof", "assurance", "expiresAt"], Names(proof));
        Assert.Equal("multiFactor", proof.GetProperty("assurance").GetString());

        // Spent: a second tab, or a retry of a lost answer.
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await f.PollAsync(started),
                HttpStatusCode.BadRequest
            )
        );
        // No account change proof: the approval was not begun as one.
        Assert.NotEqual(
            HttpStatusCode.OK,
            await f.RegenerateAsync(proof.GetProperty("proof").GetString()!)
        );
    }

    [Fact]
    public async Task AnApprovedAccountChangeAuthorizesTheChange()
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync();

        JsonElement started = await f.BeginAsync(
            new { purpose = AccountChangePurpose }
        );
        Assert.Equal(
            "account-change",
            (await f.OpenAsync(started)).GetProperty("purpose").GetString()
        );
        JsonElement message = await ValueAsync(await f.NumberAsync(started));
        Assert.Equal("purpose:account-change", MessageLines(message)[1]);
        (await f.SignAsync(started, message)).Dispose();

        Assert.Equal(
            HttpStatusCode.OK,
            await f.RegenerateAsync(await f.ProofAsync(started))
        );
    }

    [Fact]
    public async Task AnApprovedActionRunsOnce()
    {
        var projects = new Projects();
        await using ApprovalHttp f = await ApprovalHttp.StartAsync(projects);
        string path = "/projects/" + projects.Add("Billing API") + "/delete";
        JsonElement challenge = await ChallengeAsync(
            await f.Browser.SendAsync(path, new { })
        );
        string action = challenge.GetProperty("challengeId").GetString()!;
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await f.Browser.SendAsync(
                    ApprovalStepUp,
                    new
                    {
                        actionChallengeId = action,
                        purpose = AccountChangePurpose,
                    }
                ),
                HttpStatusCode.BadRequest
            )
        );

        JsonElement started = await f.BeginAsync(
            new { actionChallengeId = action }
        );
        JsonElement opened = await f.OpenAsync(started);
        Assert.Equal("action", opened.GetProperty("purpose").GetString());
        string named = opened.GetProperty("action").GetString()!;
        JsonElement message = await ValueAsync(await f.NumberAsync(started));
        Assert.Equal(
            ["action:" + named, "confirmation:" + action],
            MessageLines(message)[10..]
        );
        (await f.SignAsync(started, message)).Dispose();
        string ticket = await TicketAsync(
            f.Browser,
            challenge,
            "billing api",
            (StepUpHeader, await f.ProofAsync(started))
        );

        using HttpResponseMessage done = await f.Browser.SendAsync(
            path,
            new { },
            (TicketHeader, ticket)
        );
        Assert.Equal(HttpStatusCode.NoContent, done.StatusCode);
        Assert.Equal(1, projects.Effects);
    }

    // A session that must change its password steps up only for that, and its
    // polls name an approval begun for it.
    [Fact]
    public async Task APasswordChangeRequiredBrowserIsApprovedOnlyForAnAccountChange()
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync();
        JsonElement other = await f.BeginAsync();
        f.Restrict(
            new(
                SessionRestrictionKind.PasswordChangeRequired,
                TimeSpan.FromHours(1)
            )
        );
        Caller browser = await Caller.LoginAsync(
            f.Host,
            SessionProfile.Browser
        );
        f.Restrict(null);
        string restricted = await RestrictedShapeAsync(browser);

        Assert.Equal(
            restricted,
            await ShapeAsync(await browser.SendAsync(ApprovalStepUp, new { }))
        );
        Assert.Equal(
            restricted,
            await ShapeAsync(
                await browser.SendAsync(
                    ApprovalStepUp + "/complete",
                    new { approvalId = other.GetProperty("approvalId") }
                )
            )
        );
        f.Browser = browser;
        JsonElement started = await f.BeginAsync(
            new { purpose = AccountChangePurpose }
        );
        await f.WaitsAsync(started, "pending");
        await f.ApproveAsync(started);
        Assert.Equal(
            HttpStatusCode.OK,
            await f.RegenerateAsync(await f.ProofAsync(started))
        );
    }

    [Fact]
    public async Task TheAppFindsAWaitingApprovalWithoutACode()
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync();
        async Task<string> PendingAsync()
        {
            using HttpResponseMessage response = await f.AppAsync(
                "pending",
                new { }
            );
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            return (await ValueAsync(response)).GetRawText();
        }
        Assert.Equal("""{"requests":[]}""", await PendingAsync());
        JsonElement started = await f.BeginAsync(
            new { purpose = AccountChangePurpose }
        );

        string listed = await PendingAsync();

        Assert.Equal(
            $$"""{"requests":[{"approvalId":"{{Id(started)}}","purpose":"account-change","requestedAt":{{JsonSerializer.Serialize(f.Now)}},"expiresAt":{{started.GetProperty("expiresAt").GetRawText()}}}]}""",
            listed
        );
        await f.WaitsAsync(started, "pending");
        await f.ApproveAsync(started);
        Assert.Equal("""{"requests":[]}""", await PendingAsync());
    }

    [Fact]
    public async Task ThePhoneIsWokenAndFindsTheApproval()
    {
        var waker = new PhoneWaker();
        await using ApprovalHttp f = await ApprovalHttp.StartAsync(
            more: waker.Register
        );
        JsonElement before = await f.BeginAsync();
        Assert.Equal(
            [
                "approvalId",
                "link",
                "number",
                "expiresAt",
                "retryAfterSeconds",
                "notified",
            ],
            Names(before)
        );
        Assert.False(before.GetProperty("notified").GetBoolean());
        string handle = AuthenticationRules.Token();
        Assert.Equal(HttpStatusCode.NoContent, await f.PushAsync(handle));

        JsonElement started = await f.BeginAsync(
            new { purpose = AccountChangePurpose }
        );
        Assert.True(started.GetProperty("notified").GetBoolean());
        Assert.Equal(handle, await waker.NextAsync());
        JsonElement listed = await ValueAsync(
            await f.AppAsync("pending", new { })
        );
        Assert.Equal(
            Id(started),
            listed
                .GetProperty("requests")[0]
                .GetProperty("approvalId")
                .GetString()
        );

        // Not wanted, and then not possible.
        Assert.False(
            (await f.BeginAsync(new { push = false }))
                .GetProperty("notified")
                .GetBoolean()
        );
        Assert.Equal(HttpStatusCode.NoContent, await f.PushAsync(null));
        Assert.False(
            (await f.BeginAsync()).GetProperty("notified").GetBoolean()
        );
        Assert.Equal(0, waker.Waiting);
    }

    // The phone rings only while the session that stored its handle is live.
    [Theory]
    [InlineData("logout")]
    [InlineData("one")]
    [InlineData("others")]
    [InlineData("all")]
    [InlineData("expired")]
    public async Task AnEndedSessionIsNotWoken(string how)
    {
        var waker = new PhoneWaker();
        await using ApprovalHttp f = await ApprovalHttp.StartAsync(
            more: waker.Register
        );
        string handle = AuthenticationRules.Token();
        await f.PushAsync(handle);
        // A refresh goes on with the session.
        await f.Phone.RefreshAsync();
        Assert.True(await NotifiedAsync());
        Assert.Equal(handle, await waker.NextAsync());

        const string route = "/auth/session/browser/revoke";
        if (how == "logout")
        {
            await EndedAsync(f.Phone.LogoutAsync());
        }
        else if (how == "one")
        {
            string id = f
                .Phone.Login.GetProperty("session")
                .GetProperty("id")
                .GetString()!;
            await EndedAsync(f.Browser.SendAsync(route + "/" + id, new { }));
        }
        else if (how == "expired")
        {
            f.Host.State.Base.Clock.Advance(TimeSpan.FromDays(15));
        }
        else
        {
            await EndedAsync(f.Browser.SendAsync(route + "-" + how, new { }));
        }
        if (how is "all" or "expired")
        {
            f.Browser = await Caller.LoginAsync(f.Host, SessionProfile.Browser);
        }

        Assert.False(await NotifiedAsync());
        Assert.Equal(0, waker.Waiting);

        async Task<bool> NotifiedAsync() =>
            (await f.BeginAsync()).GetProperty("notified").GetBoolean();

        static async Task EndedAsync(Task<HttpResponseMessage> request)
        {
            using HttpResponseMessage response = await request;
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        }
    }

    [Fact]
    public async Task AHandleTheWakerDoesNotKnowIsForgotten()
    {
        var waker = new PhoneWaker { Outcome = WakeOutcome.Forget };
        await using ApprovalHttp f = await ApprovalHttp.StartAsync(
            more: waker.Register
        );
        await f.PushAsync(AuthenticationRules.Token());

        await f.BeginAsync();
        await waker.NextAsync();

        StrongAuthenticationTests.AuthenticationFixture state = f.Host
            .State
            .Base;
        var guard = System.Diagnostics.Stopwatch.StartNew();
        while (
            (await state.Store.ReadAsync(state.Subject, default))!
                .DeviceKeys.Single()
                .PushHandle
                is not null
        )
        {
            Assert.True(guard.Elapsed < TimeSpan.FromSeconds(60));
            await Task.Delay(20);
        }
        Assert.False(
            (await f.BeginAsync()).GetProperty("notified").GetBoolean()
        );
    }

    [Fact]
    public async Task ThePushRouteIsStrictAndMappedOnlyWithThePush()
    {
        await using (ApprovalHttp none = await ApprovalHttp.StartAsync())
        {
            using HttpResponseMessage missing = await none.AppAsync(
                "push",
                new { keyId = "k", handle = (string?)null }
            );
            Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
            // The page may always say that it wants no wake-up.
            Assert.False(
                (await none.BeginAsync(new { push = false })).TryGetProperty(
                    "notified",
                    out _
                )
            );
        }
        await using ApprovalHttp f = await ApprovalHttp.StartAsync(
            more: new PhoneWaker().Register
        );
        string handle = AuthenticationRules.Token();
        string keyId = f.KeyId;
        foreach (
            object body in new object[]
            {
                new { keyId },
                new { handle },
                new { keyId, handle = "short" },
                new
                {
                    keyId,
                    handle,
                    extra = 1,
                },
                Padded(
                    $$"""{"keyId":"{{keyId}}","handle":"{{handle}}"}""",
                    4097
                ),
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await EnvelopeAsync(
                    await f.AppAsync("push", body),
                    HttpStatusCode.BadRequest
                )
            );
        }
        Assert.Equal(
            "Authentication.MethodUnavailable",
            await EnvelopeAsync(
                await f.Browser.SendAsync(
                    Approvals + "/push",
                    new { keyId, handle }
                ),
                HttpStatusCode.Forbidden
            )
        );
        f.Restrict(
            new(SessionRestrictionKind.SetupRequired, TimeSpan.FromMinutes(10))
        );
        Caller phone = await Caller.LoginAsync(f.Host, SessionProfile.Native);
        Assert.Equal(
            "Authentication.SessionRestricted",
            await SessionCodeAsync(
                await phone.SendAsync(
                    Approvals + "/push",
                    new { keyId, handle }
                ),
                HttpStatusCode.Forbidden
            )
        );
        RouteEndpoint route = IdentityRoutes(f.Host)
            .Single(item =>
                item.RoutePattern.RawText!.EndsWith(
                    "/push",
                    StringComparison.Ordinal
                )
            );
        Assert.NotNull(route.Metadata.GetMetadata<TasselliDenialMetadata>());
    }

    [Fact]
    public async Task AWrongNumberIsAMismatchAndTheLastOneRefusesTheApproval()
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync();
        JsonElement started = await f.BeginAsync();
        await f.OpenAsync(started);
        string number = started.GetProperty("number").GetString()!;
        string wrong = number == "10" ? "11" : "10";

        for (int attempt = 0; attempt < 2; attempt++)
        {
            Assert.Equal(
                "Authentication.ApprovalMismatch",
                await EnvelopeAsync(
                    await f.NumberAsync(started, wrong),
                    HttpStatusCode.BadRequest
                )
            );
        }
        Assert.Equal(
            "Authentication.ApprovalRefused",
            await EnvelopeAsync(
                await f.NumberAsync(started, wrong),
                HttpStatusCode.Conflict
            )
        );

        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await f.NumberAsync(started, number),
                HttpStatusCode.BadRequest
            )
        );
        await f.RefusedAsync(started);
    }

    [Theory]
    [InlineData("cancelled")]
    [InlineData("notMe")]
    public async Task ARefusalReachesTheBrowserWithoutItsReason(string reason)
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync();
        JsonElement started = await f.BeginAsync();
        await f.OpenAsync(started);
        foreach (string unknown in new[] { "", "NotMe", "other" })
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await EnvelopeAsync(
                    await f.RefuseAsync(started, unknown),
                    HttpStatusCode.BadRequest
                )
            );
        }
        await f.WaitsAsync(started, "opened");

        using (HttpResponseMessage done = await f.RefuseAsync(started, reason))
        {
            Assert.Equal(HttpStatusCode.NoContent, done.StatusCode);
        }

        using HttpResponseMessage refused = await f.PollAsync(started);
        string body = await refused.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
        Assert.Contains("Authentication.ApprovalRefused", body);
        Assert.DoesNotContain(reason, body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ANewCodeAnExpiryAndAnUnknownIdHaveTheirOwnAnswers()
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync();
        JsonElement old = await f.BeginAsync();
        JsonElement started = await f.BeginAsync();

        await f.RefusedAsync(old);
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await f.AppAsync("open", new { approvalId = Id(old) }),
                HttpStatusCode.BadRequest
            )
        );
        f.Host.State.Base.Clock.Advance(TimeSpan.FromMinutes(3));
        Assert.Equal(
            "Authentication.ApprovalExpired",
            await EnvelopeAsync(
                await f.PollAsync(started),
                HttpStatusCode.Conflict
            )
        );
        foreach (string id in new[] { Id(started), new string('A', 43), "x" })
        {
            Assert.Equal(
                "Authentication.InvalidProof",
                await EnvelopeAsync(
                    await f.AppAsync("open", new { approvalId = id }),
                    HttpStatusCode.BadRequest
                )
            );
        }
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await f.Browser.SendAsync(
                    ApprovalStepUp + "/complete",
                    new { approvalId = new string('A', 43) }
                ),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Fact]
    public async Task AnotherBrowserAndAnotherPhoneGetNothingFromAnApprovalId()
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync();
        JsonElement started = await f.BeginAsync();
        await f.OpenAsync(started);
        Caller phone = await Caller.LoginAsync(f.Host, SessionProfile.Native);
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await phone.SendAsync(
                    Approvals + "/open",
                    new { approvalId = Id(started) }
                ),
                HttpStatusCode.BadRequest
            )
        );
        JsonElement message = await ValueAsync(await f.NumberAsync(started));
        // A signature of another key approves nothing.
        using ECDsa other = NewDeviceKey();
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await f.SignAsync(started, message, other),
                HttpStatusCode.BadRequest
            )
        );
        (await f.SignAsync(started, message)).Dispose();

        Caller thief = await Caller.LoginAsync(f.Host, SessionProfile.Browser);
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await thief.SendAsync(
                    ApprovalStepUp + "/complete",
                    new { approvalId = Id(started) }
                ),
                HttpStatusCode.BadRequest
            )
        );
        // The approval is still its requester's.
        Assert.NotEmpty(await f.ProofAsync(started));
    }

    [Fact]
    public async Task AKeyThatIsNotOfThisClientIsUnavailable()
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync();
        JsonElement started = await f.BeginAsync();
        await f.OpenAsync(started);

        Assert.Equal(
            "Authentication.MethodUnavailable",
            await EnvelopeAsync(
                await f.AppAsync(
                    "begin",
                    new
                    {
                        approvalId = Id(started),
                        keyId = new string('A', 43),
                        number = started.GetProperty("number").GetString(),
                    }
                ),
                HttpStatusCode.Forbidden
            )
        );
    }

    [Fact]
    public async Task BeginningPastTheLimitAnswersAttemptsExceeded()
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync(
            more: services =>
                services.Configure<DeviceKeyApprovalOptions>(options =>
                    options.BeginLimit = new(TimeSpan.FromHours(1), 2)
                )
        );
        await f.BeginAsync();
        await f.BeginAsync();

        using HttpResponseMessage refused = await f.Browser.SendAsync(
            ApprovalStepUp,
            new { }
        );

        Assert.NotNull(refused.Headers.RetryAfter);
        Assert.Equal(
            "Authentication.AttemptsExceeded",
            await EnvelopeAsync(refused, HttpStatusCode.TooManyRequests)
        );
    }

    [Fact]
    public async Task ASubjectWithoutTheMethodOrAKeyCannotBegin()
    {
        await using var host = new HttpFixture();
        await StartIdentityAsync(
            host,
            Admitted(host),
            ApprovalIdentity(false),
            more: ApprovalServices
        );
        Caller browser = await Caller.LoginAsync(host, SessionProfile.Browser);
        using ECDsa key = NewDeviceKey();

        for (int keys = 0; keys < 2; keys++)
        {
            Assert.Equal(
                "Authentication.MethodUnavailable",
                await EnvelopeAsync(
                    await browser.SendAsync(ApprovalStepUp, new { }),
                    HttpStatusCode.Forbidden
                )
            );
            await SeedDeviceKeyAsync(host, key, "ios");
        }
    }

    [Fact]
    public async Task EachApprovalRouteRefusesTheOtherProfileBeforeTheBody()
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync();
        Caller android = await Caller.LoginAsync(
            f.Host,
            SessionProfile.Native,
            "android"
        );
        foreach (
            (Caller caller, string[] paths) in new[]
            {
                (f.Phone, BrowserApprovalPaths),
                (android, BrowserApprovalPaths),
                (f.Browser, AppApprovalPaths),
                // A native client the device key option does not list.
                (android, AppApprovalPaths),
            }
        )
        {
            foreach (string path in paths)
            {
                Assert.Equal(
                    "Authentication.MethodUnavailable",
                    await EnvelopeAsync(
                        await caller.SendAsync(path, new RawJson("{")),
                        HttpStatusCode.Forbidden
                    )
                );
            }
        }
    }

    [Fact]
    public async Task ApprovalBodiesAreStrictAndAtMostFourKilobytes()
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync();
        const int cap = 4 * 1024;
        string id = new('A', 43);
        (Caller Caller, string Path, string Body)[] requests =
        [
            (f.Browser, ApprovalStepUp, """{"purpose":null}"""),
            (
                f.Browser,
                ApprovalStepUp + "/complete",
                $$"""{"approvalId":"{{id}}"}"""
            ),
            (f.Phone, Approvals + "/pending", "{}"),
            (f.Phone, Approvals + "/open", $$"""{"approvalId":"{{id}}"}"""),
            (
                f.Phone,
                Approvals + "/begin",
                $$"""{"approvalId":"{{id}}","keyId":"k","number":"10"}"""
            ),
            (
                f.Phone,
                Approvals + "/complete",
                $$"""{"approvalId":"{{id}}","signature":"AAAA"}"""
            ),
            (
                f.Phone,
                Approvals + "/refuse",
                $$"""{"approvalId":"{{id}}","reason":"notMe"}"""
            ),
        ];

        foreach ((Caller caller, string path, string body) in requests)
        {
            object[] malformed =
            [
                Padded(body, cap + 1),
                new RawJson(body[..^1] + ",\"extra\":1}"),
                new RawJson("[]"),
            ];
            foreach (object sent in malformed)
            {
                Assert.Equal(
                    "Authentication.InvalidInput",
                    await EnvelopeAsync(
                        await caller.SendAsync(path, sent),
                        HttpStatusCode.BadRequest
                    )
                );
            }
            // At the cap the body is read.
            using HttpResponseMessage read = await caller.SendAsync(
                path,
                Padded(body, cap)
            );
            Assert.DoesNotContain(
                "Authentication.InvalidInput",
                await read.Content.ReadAsStringAsync(),
                StringComparison.Ordinal
            );
        }
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await f.AppAsync("pending", new { extra = 1 }),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await f.Browser.SendAsync(
                    ApprovalStepUp,
                    new { purpose = "account-change" }
                ),
                HttpStatusCode.BadRequest
            )
        );
    }

    [Theory]
    [InlineData(SessionRestrictionKind.EnrollmentOnly)]
    [InlineData(SessionRestrictionKind.SetupRequired)]
    [InlineData(SessionRestrictionKind.PasswordChangeRequired)]
    public async Task ARestrictedSessionAnswersNoApproval(
        SessionRestrictionKind kind
    )
    {
        await using ApprovalHttp f = await ApprovalHttp.StartAsync();
        JsonElement started = await f.BeginAsync();
        f.Restrict(new(kind, TimeSpan.FromMinutes(10)));
        Caller phone = await Caller.LoginAsync(f.Host, SessionProfile.Native);
        f.Restrict(null);

        foreach (string path in AppApprovalPaths)
        {
            Assert.Equal(
                "Authentication.SessionRestricted",
                await SessionCodeAsync(
                    await phone.SendAsync(
                        path,
                        new { approvalId = Id(started) }
                    ),
                    HttpStatusCode.Forbidden
                )
            );
        }
        await f.WaitsAsync(started, "pending");
    }

    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task ImpersonationIsRefusedOnEveryApprovalRoute(
        SessionProfile profile
    )
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(
            host,
            new Authorizer(),
            configure: ApprovalIdentity(true),
            more: ApprovalServices
        );
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(host, profile, device);

        foreach (string path in BrowserApprovalPaths.Concat(AppApprovalPaths))
        {
            Assert.Equal(
                (HttpStatusCode.Conflict, ImpersonationActions.StepUp),
                await RefusalAsync(await caller.SendAsync(path, new { }))
            );
        }
    }

    // The StepUp point is asked by the poll that mints: a waiting browser
    // writes no audit row, and a Deny leaves the approval unspent.
    [Theory]
    [InlineData(AccessOutcome.RequireMultiFactor)]
    [InlineData(AccessOutcome.Deny)]
    public async Task OnlyThePollThatMintsIsJudgedAtTheStepUpPoint(
        AccessOutcome outcome
    )
    {
        AccessPeer peer = new() { Address = ZoneInside };
        await using ApprovalHttp f = await ApprovalHttp.StartAsync(
            zone: (peer, ZoneRule(outcome, AccessPoint.StepUp))
        );
        JsonElement started = await f.BeginAsync();
        peer.Address = ZoneOutside;

        for (int poll = 0; poll < 3; poll++)
        {
            await f.WaitsAsync(started, "pending");
        }
        await f.OpenAsync(started);
        await f.WaitsAsync(started, "opened");
        Assert.Empty(await ZoneRowsAsync(f.Host));

        await f.ApproveAsync(started);
        if (outcome == AccessOutcome.Deny)
        {
            Assert.Equal(
                "Authentication.AccessDenied",
                await EnvelopeAsync(
                    await f.PollAsync(started),
                    HttpStatusCode.Forbidden
                )
            );
            peer.Address = ZoneInside;
        }
        Assert.NotEmpty(await f.ProofAsync(started));
        Assert.Single(await ZoneRowsAsync(f.Host));
    }

    [Fact]
    public async Task ApprovalRoutesDeclareTheirRequirementsAndAreMappedOnlyWhenRegistered()
    {
        await using (var host = new HttpFixture())
        {
            // Device keys alone bring none of them.
            await StartDeviceKeysAsync(host);
            Assert.DoesNotContain(IdentityRoutes(host), IsApproval);
        }

        await using ApprovalHttp f = await ApprovalHttp.StartAsync();
        RouteEndpoint[] routes = [.. IdentityRoutes(f.Host).Where(IsApproval)];
        Assert.Equal(
            [
                "POST /auth/identity/device-key-approvals/begin",
                "POST /auth/identity/device-key-approvals/complete",
                "POST /auth/identity/device-key-approvals/open",
                "POST /auth/identity/device-key-approvals/pending",
                "POST /auth/identity/device-key-approvals/refuse",
                "POST /auth/identity/step-up/device-key-approval",
                "POST /auth/identity/step-up/device-key-approval/complete",
            ],
            routes.Select(Describe).Order(StringComparer.Ordinal)
        );
        Assert.All(routes, route =>
        {
            Assert.NotNull(
                route.Metadata.GetMetadata<TasselliDenialMetadata>()
            );
            Assert.Null(
                route.Metadata.GetMetadata<TasselliAssuranceMetadata>()
            );
            // Only the browser's step-up admits a restricted session.
            Assert.Equal(
                route.RoutePattern.RawText!.Contains(
                    "/step-up/",
                    StringComparison.Ordinal
                ),
                route.Metadata.GetMetadata<IAllowRestrictedSessionMetadata>()
                    is not null
            );
        });
    }

    private static bool IsApproval(RouteEndpoint route) =>
        route.RoutePattern.RawText!.Contains(
            "device-key-approval",
            StringComparison.Ordinal
        );

    private static string Id(JsonElement started) =>
        started.GetProperty("approvalId").GetString()!;

    private static string[] Names(JsonElement value) =>
        [.. value.EnumerateObject().Select(member => member.Name)];

    private static async Task<bool> ElsewhereAsync(Caller caller, string path)
    {
        using HttpResponseMessage refused = await caller.SendAsync(
            path,
            new { }
        );
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        using var json = JsonDocument.Parse(
            await refused.Content.ReadAsStringAsync()
        );
        JsonElement error = json.RootElement.GetProperty("error");
        Assert.Equal(
            "Authentication.MfaSetupRequired",
            error.GetProperty("code").GetString()
        );
        return error.TryGetProperty("factorElsewhere", out JsonElement hint)
            && hint.GetBoolean();
    }

    private static Action<TasselliIdentityOptions> ApprovalIdentity(
        bool allowed
    ) =>
        DeviceKeyIdentity(options =>
        {
            options.StepUpMethods |=
                StrongAuthenticationMethods.DeviceKeyApproval;
            options.AccountChange.Mode = AccountChangeMode.FreshFactor;
            if (allowed)
            {
                options.Mfa.AllowedFactors |=
                    StrongAuthenticationMethods.DeviceKeyApproval;
            }
        });

    private static void ApprovalServices(IServiceCollection services)
    {
        DeviceKeyServices(services);
        services.Configure<StrongAuthenticationOptions>(options =>
            options.Methods |= StrongAuthenticationMethods.DeviceKeyApproval
        );
        services.AddTasselliDeviceKeyApprovals(options =>
        {
            options.Link = "https://app.example.com/approve";
            options.LocationTimeout = TimeSpan.FromSeconds(3);
        });
    }

    // A BFF at 8.8.4.4 that names 8.8.8.8 as the browser, with or without the
    // secret that vouches for it.
    private sealed class BffFilter(bool forwarding, bool authenticated)
        : IStartupFilter
    {
        private const string Secret = "bff-secret-of-32-characters-or-more";

        public Action<IApplicationBuilder> Configure(
            Action<IApplicationBuilder> next
        ) =>
            app =>
            {
                app.Use(
                    (http, call) =>
                    {
                        http.Connection.RemoteIpAddress = IPAddress.Parse(
                            "8.8.4.4"
                        );
                        http.Request.Headers["X-Bff-Client-IP"] = "8.8.8.8";
                        if (authenticated)
                        {
                            http.Request.Headers["X-Bff-Secret"] = Secret;
                        }
                        return call(http);
                    }
                );
                app.UseBffClientIp(
                    new BffClientIpOptions
                    {
                        TrustBffClientIpHeader = forwarding,
                        BffClientIpSecret = forwarding ? Secret : null,
                    }
                );
                next(app);
            };
    }

    // The phone's side of the push: what it was woken with, in order.
    private sealed class PhoneWaker : IApprovalWaker
    {
        private readonly System.Threading.Channels.Channel<string> _woken =
            System.Threading.Channels.Channel.CreateUnbounded<string>();

        public WakeOutcome Outcome { get; init; }
        public int Waiting => _woken.Reader.Count;

        public void Register(IServiceCollection services) =>
            services
                .AddSingleton<IApprovalWaker>(this)
                .AddTasselliApprovalPush(_ => { });

        public async Task<string> NextAsync() =>
            await _woken
                .Reader.ReadAsync()
                .AsTask()
                .WaitAsync(TimeSpan.FromSeconds(60));

        public ValueTask<WakeOutcome> WakeAsync(
            string handle,
            TimeSpan expiresIn,
            CancellationToken cancellationToken
        )
        {
            _woken.Writer.TryWrite(handle);
            return ValueTask.FromResult(Outcome);
        }
    }

    // A host with approvals, a browser and the ios app of one subject, whose
    // only factor is the app's key.
    private sealed class ApprovalHttp : IAsyncDisposable
    {
        private readonly ECDsa _key = NewDeviceKey();
        private readonly IdentityFactsSource _facts;

        public HttpFixture Host { get; } = new();
        public Caller Browser { get; set; } = null!;
        public Caller Phone { get; private set; } = null!;
        public string KeyId => DeviceKeyHarness.KeyId(_key);
        public DateTimeOffset Now => Host.State.Base.Clock.GetUtcNow();

        private ApprovalHttp() => _facts = Admitted(Host);

        public static async Task<ApprovalHttp> StartAsync(
            Projects? projects = null,
            Action<IServiceCollection>? more = null,
            (AccessPeer Peer, AccessRule Rule)? zone = null
        )
        {
            var f = new ApprovalHttp();
            void Services(IServiceCollection services)
            {
                ApprovalServices(services);
                if (zone is { } access)
                {
                    ZoneServices(f.Host, access.Peer, access.Rule)(services);
                }
                more?.Invoke(services);
            }
            await (
                projects is null
                    ? StartIdentityAsync(
                        f.Host,
                        f._facts,
                        ApprovalIdentity(true),
                        more: Services
                    )
                    : StartProjectsAsync(
                        f.Host,
                        projects,
                        more: Services,
                        identity: ApprovalIdentity(true)
                    )
            );
            f.Browser = await Caller.LoginAsync(f.Host, SessionProfile.Browser);
            f.Phone = await Caller.LoginAsync(f.Host, SessionProfile.Native);
            await SeedDeviceKeyAsync(f.Host, f._key, "ios");
            return f;
        }

        // The restriction of the subject's next logins.
        public void Restrict(SessionRestrictionPolicy? restriction)
        {
            AuthenticationSubject subject = Host.State.Base.Subject;
            _facts.Principals[subject] = new(subject, [])
            {
                Restriction = restriction,
            };
        }

        public async Task<JsonElement> BeginAsync(object? body = null) =>
            await ValueAsync(
                await Browser.SendAsync(ApprovalStepUp, body ?? new { })
            );

        public Task<HttpResponseMessage> PollAsync(JsonElement started) =>
            Browser.SendAsync(
                ApprovalStepUp + "/complete",
                new { approvalId = Id(started) }
            );

        // The 202 of an approval the app has not given.
        public async Task WaitsAsync(JsonElement started, string status)
        {
            using HttpResponseMessage response = await PollAsync(started);
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            JsonElement value = await ValueAsync(response);
            Assert.Equal(["status", "retryAfterSeconds"], Names(value));
            Assert.Equal(status, value.GetProperty("status").GetString());
            Assert.Equal(2, value.GetProperty("retryAfterSeconds").GetInt32());
        }

        public async Task RefusedAsync(JsonElement started) =>
            Assert.Equal(
                "Authentication.ApprovalRefused",
                await EnvelopeAsync(
                    await PollAsync(started),
                    HttpStatusCode.Conflict
                )
            );

        public async Task<string> ProofAsync(JsonElement started) =>
            (await ValueAsync(await PollAsync(started)))
                .GetProperty("proof")
                .GetString()!;

        public async Task<HttpStatusCode> PushAsync(string? handle)
        {
            using HttpResponseMessage response = await AppAsync(
                "push",
                new { keyId = KeyId, handle }
            );
            return response.StatusCode;
        }

        public Task<HttpResponseMessage> AppAsync(string route, object body) =>
            Phone.SendAsync(Approvals + "/" + route, body);

        public async Task<JsonElement> OpenAsync(JsonElement started) =>
            await ValueAsync(
                await AppAsync("open", new { approvalId = Id(started) })
            );

        public Task<HttpResponseMessage> NumberAsync(
            JsonElement started,
            string? number = null
        ) =>
            AppAsync(
                "begin",
                new
                {
                    approvalId = Id(started),
                    keyId = DeviceKeyHarness.KeyId(_key),
                    number = number
                        ?? started.GetProperty("number").GetString(),
                }
            );

        public Task<HttpResponseMessage> SignAsync(
            JsonElement started,
            JsonElement message,
            ECDsa? key = null
        ) =>
            AppAsync(
                "complete",
                new
                {
                    approvalId = Id(started),
                    signature = DeviceKeyHarness.Sign(
                        key ?? _key,
                        MessageOf(message)
                    ),
                }
            );

        public Task<HttpResponseMessage> RefuseAsync(
            JsonElement started,
            string reason
        ) => AppAsync("refuse", new { approvalId = Id(started), reason });

        public async Task ApproveAsync(JsonElement started)
        {
            await OpenAsync(started);
            JsonElement message = await ValueAsync(await NumberAsync(started));
            using HttpResponseMessage signed = await SignAsync(
                started,
                message
            );
            Assert.Equal(HttpStatusCode.NoContent, signed.StatusCode);
        }

        // New recovery codes, an account change that asks for a proof.
        public async Task<HttpStatusCode> RegenerateAsync(string proof)
        {
            using HttpResponseMessage response = await Browser.SendAsync(
                Identity + "/factors/recovery-codes",
                new { },
                (StepUpHeader, proof)
            );
            return response.StatusCode;
        }

        public async ValueTask DisposeAsync()
        {
            _key.Dispose();
            await Host.DisposeAsync();
        }
    }
}
