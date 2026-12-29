using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0011, Audit, detection and metrics: the three signals and the two
// counters, and what never leaves the host. The meter is process wide, so
// these tests run alone.
[Collection(AccessMetricsCollection.Name)]
public sealed class DeviceKeyApprovalTelemetryTests
{
    private const string InvalidProof = "Authentication.InvalidProof";
    private const string StepUp = "/auth/identity/step-up/device-key-approval";
    private const string App = "/auth/identity/device-key-approvals/";

    [Theory]
    [InlineData("step-up")]
    [InlineData("action")]
    [InlineData("account-change")]
    public async Task ARequestAnApprovalAndItsRedemptionAreCountedByPurpose(
        string purpose
    )
    {
        using var sink = new TelemetrySink();
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync();
        var row = Guid.NewGuid();
        h.Actions.Open = FakeActions.Challenge(row, h.SessionId);

        DeviceKeyApprovalStarted started = await h.BeginAsync(
            action: purpose == "action" ? FakeActions.IdOf(row) : null,
            accountChange: purpose == "account-change"
        );
        await h.AdvanceAsync(started, ApprovalStep.Approved);
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);

        Assert.Equal(
            [
                "requests " + purpose,
                "outcomes " + purpose + " approved",
                "outcomes " + purpose + " redeemed",
            ],
            sink.Counted
        );
        Assert.Empty(h.Signals.Written);
    }

    [Fact]
    public async Task ARefusalJudgedAgainAfterALostWriteIsCountedOnce()
    {
        using var sink = new TelemetrySink();
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        h.Store.BeforeUpdate = () => h.OpenAsync(started.ApprovalId);

        await h.Phone.RefuseDeviceKeyApprovalAsync(
            started.ApprovalId,
            true,
            default
        );

        Assert.Null(h.Store.BeforeUpdate);
        Assert.Equal(
            ["requests step-up", "outcomes step-up reported"],
            sink.Counted
        );
        Assert.Single(h.Signals.Written);
    }

    [Fact]
    public async Task AReportSignalsHighAndACancellationNothing()
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync();
        await RefuseAsync(h, false);
        Assert.Empty(h.Signals.Written);

        await SignalsHourlyAsync(
            h,
            () => RefuseAsync(h, true),
            SecurityRules.DeviceKeyApprovalReported,
            SecuritySeverity.High,
            h.Subject
        );
    }

    [Fact]
    public async Task OnlyTheLastWrongNumberSignals()
    {
        using var sink = new TelemetrySink();
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync();
        h.Options.MaximumNumberAttempts = 2;

        await SignalsHourlyAsync(
            h,
            async () =>
            {
                DeviceKeyApprovalStarted started = await h.BeginAsync();
                await h.OpenAsync(started.ApprovalId);
                string wrong = started.Number == "10" ? "11" : "10";
                int before = h.Signals.Written.Count;
                Assert.Equal(
                    "Authentication.ApprovalMismatch",
                    await DeviceKeyApprovalHarness.CodeAsync(() =>
                        h.NumberAsync(started.ApprovalId, wrong)
                    )
                );
                Assert.Equal(before, h.Signals.Written.Count);
                Assert.Equal(
                    "Authentication.ApprovalRefused",
                    await DeviceKeyApprovalHarness.CodeAsync(() =>
                        h.NumberAsync(started.ApprovalId, wrong)
                    )
                );
            },
            SecurityRules.DeviceKeyApprovalMismatch,
            SecuritySeverity.Medium,
            h.Subject
        );
        Assert.Equal(
            3,
            sink.Counted.Count(item => item == "outcomes step-up mismatch")
        );
    }

    // The signal names the session that used the code, not whose code it is.
    [Fact]
    public async Task ACodeOfAnotherSubjectSignalsLowForTheSessionThatOpenedIt()
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync();
        await h.SeedAsync(h.Stranger, h.Credential(h.Key, "ios"));

        Task OpenAsync(string id) =>
            h.PhoneOf(
                    actor: h.Actor("stranger-phone", "ios") with
                    {
                        Subject = h.Stranger,
                    }
                )
                .OpenDeviceKeyApprovalAsync(id, default);

        // An id nobody holds is not foreign.
        Assert.Equal(
            InvalidProof,
            await DeviceKeyApprovalHarness.CodeAsync(() =>
                OpenAsync(new string('A', 43))
            )
        );
        Assert.Empty(h.Signals.Written);
        await SignalsHourlyAsync(
            h,
            async () =>
            {
                string id = (await h.BeginAsync()).ApprovalId;
                Assert.Equal(
                    InvalidProof,
                    await DeviceKeyApprovalHarness.CodeAsync(() =>
                        OpenAsync(id)
                    )
                );
            },
            SecurityRules.DeviceKeyApprovalForeign,
            SecuritySeverity.Low,
            h.Stranger
        );
    }

    [Fact]
    public async Task AnExpiryIsCountedOnceHoweverOftenItIsPolled()
    {
        using var sink = new TelemetrySink();
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        h.Clock.Advance(TimeSpan.FromMinutes(3));

        for (int poll = 0; poll < 3; poll++)
        {
            Assert.Equal(
                "Authentication.ApprovalExpired",
                await DeviceKeyApprovalHarness.CodeAsync(() =>
                    h.PollAsync(started.ApprovalId)
                )
            );
            // Another hour is no new expiry.
            h.Clock.Advance(TimeSpan.FromMinutes(40));
        }

        Assert.Equal(
            ["requests step-up", "outcomes step-up expired"],
            sink.Counted
        );
    }

    // A sign-in, a report, an exhausted number and an account change, all over
    // HTTP with a real key.
    [Fact]
    public async Task NoIdNumberKeyLinkLocationOrMessageReachesLogsTagsTracesOrAudit()
    {
        using var sink = new TelemetrySink();
        await using LoginHost host = await StartAsync(sink);
        host.Peer = "8.8.8.8";
        using ECDsa key = DeviceKeyLoginHttpTests.NewKey();
        string keyId = DeviceKeyHarness.KeyId(key);
        await host.SeedAsync();
        await DeviceKeyLoginHttpTests.SeedKeyAsync(host, key);
        LoginClient phone = await PhoneAsync(host, key);
        List<string> secrets =
        [
            keyId,
            DeviceKeyHarness.PublicKey(key),
            "Lombardy",
            "Milan",
            "Latitude",
        ];

        async Task<JsonElement> BeginAsync(
            LoginClient client,
            string path,
            object body
        )
        {
            JsonElement started = await LoginHost.ValueAsync(
                await client.PostAsync(path, body)
            );
            secrets.Add(Text(started, "approvalId"));
            secrets.Add(Text(started, "link"));
            // The location is for the app that opens it, never the browser.
            Assert.DoesNotContain("Milan", started.GetRawText());
            Assert.False(started.TryGetProperty("location", out _));
            return started;
        }

        async Task<HttpStatusCode> AppAsync(string route, object body)
        {
            using HttpResponseMessage response = await phone.PostAsync(
                App + route,
                body
            );
            return response.StatusCode;
        }

        async Task<HttpStatusCode> OpenAsync(JsonElement started)
        {
            using HttpResponseMessage response = await phone.PostAsync(
                App + "open",
                new { approvalId = Text(started, "approvalId") }
            );
            Assert.Equal(
                "Milan",
                Text(
                    (await LoginHost.ValueAsync(response)).GetProperty(
                        "location"
                    ),
                    "city"
                )
            );
            return response.StatusCode;
        }

        async Task ApproveAsync(JsonElement started)
        {
            string approvalId = Text(started, "approvalId");
            Assert.Equal(HttpStatusCode.OK, await OpenAsync(started));
            Assert.Equal(
                HttpStatusCode.BadRequest,
                await AppAsync(
                    "begin",
                    new
                    {
                        approvalId,
                        keyId,
                        number = Wrong(started),
                    }
                )
            );
            string message = Text(
                await LoginHost.ValueAsync(
                    await phone.PostAsync(
                        App + "begin",
                        new
                        {
                            approvalId,
                            keyId,
                            number = Text(started, "number"),
                        }
                    )
                ),
                "message"
            );
            string signature = DeviceKeyHarness.Sign(
                key,
                Base64Url.DecodeFromChars(message)
            );
            secrets.Add(message);
            secrets.Add(signature);
            Assert.Equal(
                HttpStatusCode.NoContent,
                await AppAsync("complete", new { approvalId, signature })
            );
        }

        LoginClient browser = await host.ClientAsync(SessionProfile.Browser);
        string continuation = Text(
            await LoginHost.ValueAsync(await browser.LoginAsync()),
            "continuation"
        );
        string route = browser.Path("/second-factor/device-key-approval");
        JsonElement login = await BeginAsync(
            browser,
            route,
            new { continuation }
        );
        await ApproveAsync(login);
        JsonElement signed = await LoginHost.ValueAsync(
            await browser.PostAsync(
                route + "/complete",
                new
                {
                    continuation,
                    approvalId = Text(login, "approvalId"),
                    requestId = InteractiveSessionService.NewRequestId(),
                }
            )
        );
        Assert.Equal("signedIn", Text(signed, "status"));
        browser.Remember(signed);

        JsonElement reported = await BeginAsync(browser, StepUp, new { });
        Assert.Equal(HttpStatusCode.OK, await OpenAsync(reported));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await AppAsync(
                "refuse",
                new
                {
                    approvalId = Text(reported, "approvalId"),
                    reason = "notMe",
                }
            )
        );

        JsonElement guessed = await BeginAsync(browser, StepUp, new { });
        await OpenAsync(guessed);
        for (int attempt = 0; attempt < 3; attempt++)
        {
            Assert.Equal(
                attempt < 2
                    ? HttpStatusCode.BadRequest
                    : HttpStatusCode.Conflict,
                await AppAsync(
                    "begin",
                    new
                    {
                        approvalId = Text(guessed, "approvalId"),
                        keyId,
                        number = Wrong(guessed),
                    }
                )
            );
        }

        JsonElement change = await BeginAsync(
            browser,
            StepUp,
            new { purpose = "accountChange" }
        );
        await ApproveAsync(change);
        JsonElement proof = await LoginHost.ValueAsync(
            await browser.PostAsync(
                StepUp + "/complete",
                new { approvalId = Text(change, "approvalId") }
            )
        );
        secrets.Add(Text(proof, "proof"));

        Assert.Equal(
            [
                "location resolved",
                "requests sign-in",
                "outcomes sign-in approved",
                "outcomes sign-in redeemed",
                "location resolved",
                "requests step-up",
                "outcomes step-up reported",
                "location resolved",
                "requests step-up",
                "outcomes step-up mismatch",
                "location resolved",
                "requests account-change",
                "outcomes account-change approved",
                "outcomes account-change redeemed",
            ],
            sink.Counted
        );
        Assert.Equal(
            [
                SecurityRules.DeviceKeyApprovalReported,
                SecurityRules.DeviceKeyApprovalMismatch,
            ],
            sink.Signals.Select(signal => signal.Rule)
        );
        string[] audit = await AuditAsync(host);
        foreach (
            string code in new[]
            {
                "Authentication.DeviceKeyApproved",
                "Authentication.DeviceKeyApprovalReported",
                "Authentication.DeviceKeyApprovalRefused",
            }
        )
        {
            Assert.Contains(audit, row => row.Contains(code));
        }
        // The sink saw the spans and the log lines of these requests.
        Assert.Contains("second_factor", string.Join(' ', sink.Texts));
        Assert.Contains(sink.Texts, text =>
            text.StartsWith("Request starting", StringComparison.Ordinal)
            && text.Contains(App + "begin", StringComparison.Ordinal)
        );
        string[] exported = [.. sink.Texts, .. audit];
        Assert.All(secrets, secret =>
            Assert.DoesNotContain(exported, text =>
                text.Contains(secret, StringComparison.Ordinal)
            )
        );
        // No single value has the shape of a number, right or wrong.
        Assert.DoesNotContain(sink.Values, value =>
            value.Length == 2 && value.All(char.IsAsciiDigit)
        );
    }

    private static Task<LoginHost> StartAsync(TelemetrySink sink)
    {
        const StrongAuthenticationMethods both =
            StrongAuthenticationMethods.DeviceKey
            | StrongAuthenticationMethods.DeviceKeyApproval;
        return DeviceKeyLoginHttpTests.StartAsync(
            options =>
            {
                options.StepUpMethods |= both;
                options.AccountChange.Mode = AccountChangeMode.FreshFactor;
                options.Mfa.Required = true;
                options.Mfa.AllowedFactors = both;
            },
            more: services =>
            {
                services.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |= both
                );
                services.AddTasselliDeviceKeyApprovals(options =>
                {
                    options.Link = "https://app.example.com/approve";
                    options.LocationTimeout = TimeSpan.FromSeconds(3);
                });
                services.AddSingleton<IApproximateLocationResolver>(
                    new FakeLocations(
                        new ApproximateLocation("IT", "Lombardy", "Milan", 50)
                        {
                            Latitude = 45.4642,
                            Longitude = 9.19,
                        }
                    )
                );
                services.AddSingleton<ISecuritySignalWriter>(sink);
                services.AddLogging(logging =>
                    logging.SetMinimumLevel(LogLevel.Trace).AddProvider(sink)
                );
            }
        );
    }

    // The app, signed in with its own key.
    private static async Task<LoginClient> PhoneAsync(LoginHost host, ECDsa key)
    {
        LoginClient phone = await host.ClientAsync(SessionProfile.Native);
        string continuation = Text(
            await LoginHost.ValueAsync(await phone.LoginAsync()),
            "continuation"
        );
        JsonElement challenge = await DeviceKeyLoginHttpTests.BeginAsync(
            phone,
            continuation,
            DeviceKeyHarness.KeyId(key)
        );
        phone.Remember(
            await LoginHost.ValueAsync(
                await DeviceKeyLoginHttpTests.CompleteAsync(
                    phone,
                    continuation,
                    challenge,
                    key
                )
            )
        );
        return phone;
    }

    private static async Task<string[]> AuditAsync(LoginHost host)
    {
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        return
        [
            .. (
                await context.Set<AuthenticationAuditRecord>().ToArrayAsync()
            ).Select(row => JsonSerializer.Serialize(row)),
        ];
    }

    // The act signals once in an hour, again in the next, always for subject
    // and with no id in its detail.
    private static async Task SignalsHourlyAsync(
        DeviceKeyApprovalHarness h,
        Func<Task> act,
        string rule,
        SecuritySeverity severity,
        AuthenticationSubject subject
    )
    {
        await act();
        await act();
        SecuritySignal signal = Assert.Single(h.Signals.Written);
        Assert.Equal(rule, signal.Rule);
        Assert.Equal(severity, signal.Severity);
        Assert.Equal(
            AuthenticationRules.SubjectKey(subject),
            signal.SubjectKey
        );
        Assert.DoesNotContain(h.KeyId, signal.ToString());
        h.Clock.Advance(TimeSpan.FromHours(1));
        await act();
        Assert.Equal([rule, rule], h.Signals.Written.Select(item => item.Rule));
    }

    private static async Task RefuseAsync(
        DeviceKeyApprovalHarness h,
        bool notMe
    )
    {
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.OpenAsync(started.ApprovalId);
        await h.Phone.RefuseDeviceKeyApprovalAsync(
            started.ApprovalId,
            notMe,
            default
        );
    }

    private static string Text(JsonElement value, string name) =>
        value.GetProperty(name).GetString()!;

    private static string Wrong(JsonElement started) =>
        Text(started, "number") == "10" ? "11" : "10";
}
