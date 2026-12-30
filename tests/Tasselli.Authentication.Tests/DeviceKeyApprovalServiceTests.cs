using System.Buffers.Text;
using System.Globalization;
using System.Text;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// The approval state machine (RFC 0011) over the in-memory store: every move,
// who may make it and what refuses it.
public sealed class DeviceKeyApprovalServiceTests
{
    private const string InvalidProof = "Authentication.InvalidProof";
    private const string Refused = "Authentication.ApprovalRefused";
    private const string Expired = "Authentication.ApprovalExpired";
    private const string Mismatch = "Authentication.ApprovalMismatch";
    private const string Unavailable = "Authentication.MethodUnavailable";

    [Fact]
    public async Task AnApprovedStepUpIsRedeemedOnceByTheBrowserThatAsked()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DateTimeOffset begun = h.Clock.GetUtcNow();

        DeviceKeyApprovalStarted started = await h.BeginAsync();
        string id = started.ApprovalId;
        Assert.Equal("https://app.example.com/approve#" + id, started.Link);
        Assert.Equal(43, id.Length);
        Assert.Equal(begun.AddMinutes(2), started.ExpiresAt);
        Assert.Equal(2, started.RetryAfterSeconds);
        Assert.Equal(
            new(DeviceKeyApprovalStatus.Pending, 2, null),
            await h.PollAsync(id)
        );

        h.Clock.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(
            new(
                id,
                DeviceKeyApprovalPurpose.StepUp,
                "https://app.example.com",
                null,
                begun,
                started.ExpiresAt,
                null
            ),
            await h.OpenAsync(id)
        );
        // The session that opened it may open it again.
        await h.OpenAsync(id);
        Assert.Equal(
            new(DeviceKeyApprovalStatus.Opened, 2, null),
            await h.PollAsync(id)
        );

        DeviceKeyChallenge message = await h.NumberAsync(id, started.Number);
        Assert.Equal(started.ExpiresAt, message.ExpiresAt);
        Assert.Equal(
            [
                "tasselli-device-key-approval/1",
                "purpose:step-up",
                "client:ios",
                "key:" + h.KeyId,
                "binding:"
                    + AuthenticationRules.Hash(
                        "device-key-binding:phone-binding"
                    ),
                "approval:" + id,
                "expires:"
                    + started.ExpiresAt.UtcDateTime.ToString(
                        "yyyy-MM-ddTHH:mm:ssZ",
                        CultureInfo.InvariantCulture
                    ),
                "requester:"
                    + AuthenticationRules.Hash(
                        "device-key-requester:browser-binding"
                    ),
                "origin:https://app.example.com",
                "number:" + started.Number,
                "action:-",
                "confirmation:-",
            ],
            DeviceKeyApprovalHarness.Lines(message)
        );
        Assert.Equal(
            DeviceKeyApprovalStatus.Opened,
            (await h.PollAsync(id)).Status
        );

        await h.SignAsync(message);
        DeviceKeyApprovalPoll redeemed = await h.PollAsync(id);

        Assert.Equal(DeviceKeyApprovalStatus.Consumed, redeemed.Status);
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            redeemed.Ticket!.Assurance
        );
        AuthenticationAccount account = await h.AccountAsync();
        Assert.Equal(
            h.Clock.GetUtcNow(),
            account.DeviceKeys.Single(key => key.Id == h.KeyId).LastUsedAt
        );
        Assert.Null(
            account.DeviceKeys.Single(key => key.Id != h.KeyId).LastUsedAt
        );
        Assert.Equal(InvalidProof, await CodeAsync(() => h.PollAsync(id)));
        VerifiedAuthentication proof = await h.Browser.RedeemAsync(
            redeemed.Ticket.Token,
            h.Subject,
            AuthenticationPurpose.StepUp
        );
        Assert.Equal(
            StrongAuthenticationMethods.DeviceKeyApproval,
            proof.Method
        );
        Assert.Equal(AuthenticationAssurance.MultiFactor, proof.Assurance);
        Assert.Equal(
            [
                "Authentication.DeviceKeyVerified",
                "Authentication.DeviceKeyApproved",
                "Authentication.Verified",
                "Authentication.ProofRedeemed",
            ],
            await h.AuditAsync()
        );
    }

    [Fact]
    public async Task AnActionApprovalNamesTheActionAndProvesOnlyIt()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        var actionId = Guid.NewGuid();
        h.Actions.Open = FakeActions.Challenge(actionId, h.SessionId);
        string challengeId = FakeActions.IdOf(actionId);

        DeviceKeyApprovalStarted started = await h.BeginAsync(
            action: challengeId
        );
        DeviceKeyApprovalDetails details = await h.OpenAsync(
            started.ApprovalId
        );
        Assert.Equal(DeviceKeyApprovalPurpose.Action, details.Purpose);
        Assert.Equal("project.delete", details.Action);
        DeviceKeyChallenge message = await h.NumberAsync(
            started.ApprovalId,
            started.Number
        );
        string[] lines = DeviceKeyApprovalHarness.Lines(message);
        Assert.Equal("purpose:action", lines[1]);
        Assert.Equal("action:project.delete", lines[10]);
        Assert.Equal("confirmation:" + challengeId, lines[11]);
        await h.SignAsync(message);
        string token = (await h.PollAsync(started.ApprovalId)).Ticket!.Token;

        Assert.Equal(
            InvalidProof,
            await CodeAsync(() =>
                h.Browser.RedeemAsync(
                    token,
                    h.Subject,
                    AuthenticationPurpose.StepUp
                )
            )
        );
        Assert.NotNull(await VerifyActionAsync(h, token, challengeId));
    }

    [Fact]
    public async Task AProofBegunWithoutTheActionDoesNotVerifyIt()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        string token = await TicketAsync(h);

        Assert.Equal(
            InvalidProof,
            await CodeAsync(() =>
                VerifyActionAsync(h, token, FakeActions.IdOf(Guid.NewGuid()))
            )
        );
    }

    [Fact]
    public async Task AnActionThatIsNotOpenForThisSessionBeginsNothing()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        var actionId = Guid.NewGuid();
        h.Actions.Open = FakeActions.Challenge(actionId, Guid.NewGuid());

        Assert.Equal(
            "Authentication.ActionChallengeExpired",
            await CodeAsync(() =>
                h.BeginAsync(action: FakeActions.IdOf(actionId))
            )
        );
        Assert.Equal(
            "Authentication.InvalidInput",
            await CodeAsync(() => h.BeginAsync(action: "x"))
        );
        Assert.Empty(h.Limiter.Acquired);
    }

    [Fact]
    public async Task AnAccountChangeApprovalProvesOnlyAnAccountChange()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync(
            accountChange: true
        );
        Assert.Equal(
            DeviceKeyApprovalPurpose.AccountChange,
            (await h.OpenAsync(started.ApprovalId)).Purpose
        );
        DeviceKeyChallenge message = await h.NumberAsync(
            started.ApprovalId,
            started.Number
        );
        Assert.Equal(
            "purpose:account-change",
            DeviceKeyApprovalHarness.Lines(message)[1]
        );
        await h.SignAsync(message);
        string token = (await h.PollAsync(started.ApprovalId)).Ticket!.Token;

        Assert.Equal(
            InvalidProof,
            await CodeAsync(() =>
                h.Browser.RedeemAsync(
                    token,
                    h.Subject,
                    AuthenticationPurpose.StepUp
                )
            )
        );
        AccountChangeProof proof = await h.Browser.RedeemAccountChangeAsync(
            token,
            h.Subject,
            default
        );
        // The factor is the key that signed, so the cooldown of a recent key
        // holds for its approvals too.
        Assert.Equal(h.KeyId, proof.Proof.FactorId);
        Assert.Equal(
            StrongAuthenticationMethods.DeviceKeyApproval,
            proof.Proof.Method
        );
        Assert.Contains(
            "Authentication.AccountChangeProofDeviceKeyApproval",
            await h.AuditAsync()
        );
    }

    [Fact]
    public async Task AStepUpApprovalIsNoAccountChangeProof()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        string token = await TicketAsync(h);

        Assert.Equal(
            InvalidProof,
            await CodeAsync(() =>
                h.Browser.RedeemAccountChangeAsync(token, h.Subject, default)
            )
        );
    }

    [Fact]
    public async Task AnAccountChangeIsBegunAloneAndSessionModeIsFreshFactor()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        Assert.Equal(
            "Authentication.InvalidInput",
            await CodeAsync(() =>
                h.BeginAsync(
                    action: FakeActions.IdOf(Guid.NewGuid()),
                    accountChange: true
                )
            )
        );
        // Registered approvals leave no subject in Session mode.
        h.Identity.AccountChange.Mode = AccountChangeMode.Session;
        Assert.NotNull(await h.BeginAsync(accountChange: true));
    }

    [Fact]
    public async Task TheNumberHasTwoDigitsFromTenToNinetyNine()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        HashSet<int> drawn = [];
        for (int i = 0; i < 400; i++)
        {
            string number = (await h.BeginAsync()).Number;
            Assert.Equal(2, number.Length);
            drawn.Add(int.Parse(number, CultureInfo.InvariantCulture));
        }

        Assert.All(drawn, number => Assert.InRange(number, 10, 99));
        Assert.True(drawn.Count > 60);
    }

    [Fact]
    public async Task WrongNumbersRefuseTheApprovalAtTheLastAttempt()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        string id = started.ApprovalId;
        await h.OpenAsync(id);

        Assert.Equal(Mismatch, await WrongAsync(h, started));
        Assert.Equal(Mismatch, await WrongAsync(h, started));
        Assert.Equal(
            DeviceKeyApprovalStatus.Opened,
            (await h.PollAsync(id)).Status
        );
        Assert.Empty(await h.AuditAsync());
        Assert.Equal(Refused, await WrongAsync(h, started));

        Assert.Equal(
            ["Authentication.DeviceKeyApprovalRefused"],
            await h.AuditAsync()
        );
        Assert.Equal(
            InvalidProof,
            await CodeAsync(() => h.NumberAsync(id, started.Number))
        );
        Assert.Equal(Refused, await CodeAsync(() => h.PollAsync(id)));
    }

    [Fact]
    public async Task TheRightNumberIsTakenWhileAttemptsAreLeft()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.OpenAsync(started.ApprovalId);
        await WrongAsync(h, started);
        await WrongAsync(h, started);

        await h.SignAsync(
            await h.NumberAsync(started.ApprovalId, started.Number)
        );

        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
    }

    [Theory]
    [InlineData("")]
    [InlineData("7")]
    [InlineData("123")]
    [InlineData("ab")]
    [InlineData("\u0664\u0667")]
    public async Task ANumberThatIsNotTwoDigitsSpendsNothing(string number)
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.OpenAsync(started.ApprovalId);
        AuthenticationChallenge? row = await h.RowAsync(started.ApprovalId);

        Assert.Equal(
            "Authentication.InvalidInput",
            await CodeAsync(() => h.NumberAsync(started.ApprovalId, number))
        );

        Assert.Equal(row, await h.RowAsync(started.ApprovalId));
    }

    [Fact]
    public async Task TheAppNeverSeesTheNumber()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();

        Assert.DoesNotContain(
            typeof(DeviceKeyApprovalDetails).GetProperties(),
            property => property.Name == "Number"
        );
        Assert.DoesNotContain(started.Number, started.ToString());
        Assert.DoesNotContain(started.ApprovalId, started.ToString());
    }

    [Fact]
    public async Task ABadSignatureSpendsAnAttemptAndTheLastOneEndsTheApproval()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        h.MaximumAttempts = 2;
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        DeviceKeyChallenge message = (
            await h.AdvanceAsync(started, ApprovalStep.Numbered)
        )!;

        // The subject's key of another client, then no signature at all.
        Assert.Equal(
            InvalidProof,
            await CodeAsync(() => h.SignAsync(message, h.AndroidKey))
        );
        Assert.Equal(
            SecurityRules.DeviceKeySignature,
            Assert.Single(h.Signals.Written).Rule
        );
        Assert.Equal(1, (await h.RowAsync(started.ApprovalId))!.Attempts);
        Assert.Equal(
            InvalidProof,
            await CodeAsync(() =>
                h.Phone.CompleteDeviceKeyApprovalAsync(
                    started.ApprovalId,
                    "x",
                    default
                )
            )
        );
        Assert.Equal(
            [
                "Authentication.VerificationRejected",
                "Authentication.VerificationRejected",
            ],
            await h.AuditAsync()
        );

        Assert.Equal(
            Refused,
            await CodeAsync(() => h.PollAsync(started.ApprovalId))
        );

        // The right signature and the right number come too late.
        Assert.Equal(InvalidProof, await CodeAsync(() => h.SignAsync(message)));
        Assert.Equal(
            InvalidProof,
            await CodeAsync(() =>
                h.NumberAsync(started.ApprovalId, started.Number)
            )
        );
        Assert.Null(
            (await h.AccountAsync())
                .DeviceKeys.Single(key => key.Id == h.KeyId)
                .LastUsedAt
        );
    }

    [Theory]
    [InlineData(1, 0)]
    [InlineData(3, 2)]
    public async Task AnApprovalSignedAtTheLastAttemptIsStillRedeemed(
        int maximum,
        int failures
    )
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        h.MaximumAttempts = maximum;
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        DeviceKeyChallenge message = (
            await h.AdvanceAsync(started, ApprovalStep.Numbered)
        )!;
        for (int i = 0; i < failures; i++)
        {
            await CodeAsync(() => h.SignAsync(message, h.AndroidKey));
        }

        await h.SignAsync(message);

        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
    }

    [Fact]
    public async Task ASignatureOfAnotherMessageApprovesNothing()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        DeviceKeyChallenge message = (
            await h.AdvanceAsync(started, ApprovalStep.Numbered)
        )!;
        byte[] other = Encoding.ASCII.GetBytes(
            Encoding
                .ASCII.GetString(DeviceKeyHarness.Message(message))
                .Replace(
                    "purpose:step-up",
                    "purpose:sign-in",
                    StringComparison.Ordinal
                )
        );

        Assert.Equal(
            InvalidProof,
            await CodeAsync(() =>
                h.SignAsync(
                    message with
                    {
                        Message = Base64Url.EncodeToString(other),
                    }
                )
            )
        );
        Assert.Equal(
            DeviceKeyApprovalStatus.Opened,
            (await h.PollAsync(started.ApprovalId)).Status
        );
    }

    [Fact]
    public async Task ASignatureBeforeTheNumberApprovesNothing()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        foreach (
            ApprovalStep step in new[]
            {
                ApprovalStep.Pending,
                ApprovalStep.Opened,
            }
        )
        {
            await h.AdvanceAsync(started, step);
            Assert.Equal(
                InvalidProof,
                await CodeAsync(() =>
                    h.Phone.CompleteDeviceKeyApprovalAsync(
                        started.ApprovalId,
                        DeviceKeyHarness.Sign(h.Key, [1]),
                        default
                    )
                )
            );
        }
        Assert.Empty(await h.AuditAsync());
    }

    [Theory]
    [InlineData(ApprovalStepName.Pending, false)]
    [InlineData(ApprovalStepName.Pending, true)]
    [InlineData(ApprovalStepName.Opened, false)]
    [InlineData(ApprovalStepName.Numbered, true)]
    public async Task TheAppRefusesAnOpenApproval(string step, bool notMe)
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.AdvanceAsync(started, Enum.Parse<ApprovalStep>(step));

        await h.Phone.RefuseDeviceKeyApprovalAsync(
            started.ApprovalId,
            notMe,
            default
        );

        Assert.Equal(
            [
                notMe
                    ? "Authentication.DeviceKeyApprovalReported"
                    : "Authentication.DeviceKeyApprovalRefused",
            ],
            await h.AuditAsync()
        );
        Assert.Equal(
            Refused,
            await CodeAsync(() => h.PollAsync(started.ApprovalId))
        );
        await AssertAppRefusedAsync(h, started);
    }

    [Fact]
    public async Task AnApprovedRequestIsNoLongerTheAppsToChange()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.AdvanceAsync(started, ApprovalStep.Approved);

        await AssertAppRefusedAsync(h, started);

        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
    }

    [Theory]
    [InlineData(ApprovalStepName.Pending)]
    [InlineData(ApprovalStepName.Opened)]
    [InlineData(ApprovalStepName.Numbered)]
    [InlineData(ApprovalStepName.Approved)]
    public async Task AnExpiredApprovalIsOverInEveryState(string step)
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.AdvanceAsync(started, Enum.Parse<ApprovalStep>(step));
        string[] audit = await h.AuditAsync();

        h.Clock.Advance(started.ExpiresAt - h.Clock.GetUtcNow());

        Assert.Equal(
            Expired,
            await CodeAsync(() => h.PollAsync(started.ApprovalId))
        );
        await AssertAppRefusedAsync(h, started);
        Assert.Equal(audit, await h.AuditAsync());
    }

    [Fact]
    public async Task OnlyTheRequesterPolls()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.AdvanceAsync(started, ApprovalStep.Approved);
        AuthenticationChallenge? row = await h.RowAsync(started.ApprovalId);
        AuthenticationActor actor = h.Actor(
            DeviceKeyApprovalHarness.BrowserBinding,
            null
        );
        StrongAuthenticationService[] others =
        [
            h.BrowserOf("other-browser"),
            h.BrowserOf(actor: actor with { Subject = h.Stranger }),
            h.BrowserOf(
                policy: DeviceKeyApprovalHarness.Policy(
                    StrongAuthenticationMethods.DeviceKeyApproval,
                    application: "other-product"
                )
            ),
            h.Service(
                actor with
                {
                    Subject = new("other", h.Subject.UserId),
                },
                h.BrowserPolicy,
                "other"
            ),
        ];

        foreach (StrongAuthenticationService other in others)
        {
            Assert.Equal(
                InvalidProof,
                await CodeAsync(() =>
                    other.PollDeviceKeyApprovalStepUpAsync(
                        started.ApprovalId,
                        default
                    )
                )
            );
        }

        Assert.Equal(row, await h.RowAsync(started.ApprovalId));
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
    }

    [Fact]
    public async Task ASessionOfAnotherAccountHostOrPhoneCannotAnswer()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        await h.SeedAsync(h.Stranger, h.Credential(h.Key, "ios"));
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.OpenAsync(started.ApprovalId);
        AuthenticationChallenge? row = await h.RowAsync(started.ApprovalId);
        AuthenticationActor actor = h.Actor(
            DeviceKeyApprovalHarness.PhoneBinding,
            "ios"
        );
        var elsewhere = new AuthenticationSubject("other", h.Subject.UserId);
        await h.SeedAsync(elsewhere, h.Credential(h.Key, "ios"));
        AuthenticationPolicy policy = DeviceKeyApprovalHarness.Policy(
            StrongAuthenticationMethods.Totp
        );
        StrongAuthenticationService[] others =
        [
            h.PhoneOf(actor: actor with { Subject = h.Stranger }),
            h.PhoneOf(policy: policy with { ApplicationId = "other-product" }),
            h.Service(actor with { Subject = elsewhere }, policy, "other"),
            // A second phone, after the first one opened it.
            h.PhoneOf("second-phone"),
        ];

        foreach (StrongAuthenticationService other in others)
        {
            foreach (
                Func<Task> operation in h.AppOperations(
                    started.ApprovalId,
                    started.Number,
                    other
                )
            )
            {
                Assert.Equal(InvalidProof, await CodeAsync(operation));
            }
        }

        Assert.Equal(row, await h.RowAsync(started.ApprovalId));
        Assert.Empty(await h.AuditAsync());
    }

    [Fact]
    public async Task TheAppNeedsAListedClientAndItsOwnKey()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        foreach (string? client in new[] { "tablet", null })
        {
            StrongAuthenticationService other = h.PhoneOf(
                actor: h.Actor(DeviceKeyApprovalHarness.PhoneBinding, client)
            );
            foreach (
                Func<Task> operation in h.AppOperations(
                    started.ApprovalId,
                    started.Number,
                    other
                )
            )
            {
                Assert.Equal(Unavailable, await CodeAsync(operation));
            }
        }

        // A key of the subject's other client, named on this one.
        await h.OpenAsync(started.ApprovalId);
        Assert.Equal(
            Unavailable,
            await CodeAsync(() =>
                h.Phone.BeginDeviceKeyApprovalAsync(
                    started.ApprovalId,
                    DeviceKeyHarness.KeyId(h.AndroidKey),
                    started.Number,
                    default
                )
            )
        );
        Assert.Equal(
            SecurityRules.DeviceKeyForeign,
            Assert.Single(h.Signals.Written).Rule
        );
    }

    [Fact]
    public async Task ASessionWithoutAKeyOnItsClientOpensNothing()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        await h.SeedAsync(h.Subject, h.Credential(h.AndroidKey, "android"));
        DeviceKeyApprovalStarted started = await h.BeginAsync();

        Assert.Equal(
            Unavailable,
            await CodeAsync(() => h.OpenAsync(started.ApprovalId))
        );
        Assert.Equal(
            DeviceKeyApprovalStatus.Pending,
            (await h.PollAsync(started.ApprovalId)).Status
        );
    }

    [Fact]
    public async Task ANativeSessionIsNeverARequester()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        StrongAuthenticationService native = h.BrowserOf(
            actor: h.Actor(DeviceKeyApprovalHarness.BrowserBinding, "ios")
        );
        DeviceKeyApprovalStarted started = await h.BeginAsync();

        Assert.Equal(
            Unavailable,
            await CodeAsync(() =>
                native.BeginDeviceKeyApprovalStepUpAsync(
                    null,
                    false,
                    null,
                    true,
                    default
                )
            )
        );
        Assert.Equal(
            Unavailable,
            await CodeAsync(() =>
                native.PollDeviceKeyApprovalStepUpAsync(
                    started.ApprovalId,
                    default
                )
            )
        );
        Assert.Equal(
            Unavailable,
            await CodeAsync(() =>
                native.BeginDeviceKeyApprovalLoginAsync(
                    Guid.NewGuid(),
                    h.Clock.GetUtcNow().AddMinutes(5),
                    new(0, 0, 0),
                    null,
                    null,
                    default
                )
            )
        );
    }

    [Fact]
    public async Task AnImpersonationSessionNeitherAsksNorAnswers()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        var staff = new SessionActor(h.Stranger, Guid.NewGuid());
        StrongAuthenticationService browser = h.BrowserOf(
            actor: h.Actor(DeviceKeyApprovalHarness.BrowserBinding, null) with
            {
                Impersonator = staff,
            }
        );
        StrongAuthenticationService phone = h.PhoneOf(
            actor: h.Actor(DeviceKeyApprovalHarness.PhoneBinding, "ios") with
            {
                Impersonator = staff,
            }
        );

        foreach (
            Func<Task> operation in h.AppOperations(
                    started.ApprovalId,
                    started.Number,
                    phone
                )
                .Append(() =>
                    browser.BeginDeviceKeyApprovalStepUpAsync(
                        null,
                        false,
                        null,
                        true,
                        default
                    )
                )
                .Append(() =>
                    browser.PollDeviceKeyApprovalStepUpAsync(
                        started.ApprovalId,
                        default
                    )
                )
        )
        {
            Assert.Equal(
                "Impersonation.ActorRefused",
                await CodeAsync(operation)
            );
        }
    }

    [Theory]
    [InlineData(ApprovalStepName.Pending, 0)]
    [InlineData(ApprovalStepName.Opened, 1)]
    [InlineData(ApprovalStepName.Numbered, 2)]
    [InlineData(ApprovalStepName.Approved, 0)]
    [InlineData(ApprovalStepName.Approved, 1)]
    [InlineData(ApprovalStepName.Approved, 2)]
    public async Task AMovedAccountVersionRefusesTheApproval(
        string step,
        int version
    )
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.AdvanceAsync(started, Enum.Parse<ApprovalStep>(step));

        await h.ChangeAsync(h.Subject, account => version switch
            {
                0 => account with { SecurityVersion = 1 },
                1 => account with { SessionVersion = 1 },
                _ => account with { CredentialVersion = 1 },
            });

        Assert.Equal(
            Refused,
            await CodeAsync(() => h.PollAsync(started.ApprovalId))
        );
        await AssertAppRefusedAsync(h, started);
    }

    [Theory]
    [InlineData(ApprovalStepName.Pending)]
    [InlineData(ApprovalStepName.Numbered)]
    [InlineData(ApprovalStepName.Approved)]
    public async Task ANewCodeReplacesThePreviousOneOfTheBrowser(string step)
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted other = await h.BeginAsync("other-browser");
        DeviceKeyApprovalStarted old = await h.BeginAsync();
        await h.AdvanceAsync(old, Enum.Parse<ApprovalStep>(step));

        DeviceKeyApprovalStarted current = await h.BeginAsync();

        Assert.Equal(
            Refused,
            await CodeAsync(() => h.PollAsync(old.ApprovalId))
        );
        await AssertAppRefusedAsync(h, old);
        await h.AdvanceAsync(current, ApprovalStep.Approved);
        Assert.NotNull((await h.PollAsync(current.ApprovalId)).Ticket);
        // Another browser of the subject keeps its own.
        Assert.Equal(
            DeviceKeyApprovalStatus.Pending,
            (await h.PollAsync(other.ApprovalId, "other-browser")).Status
        );
    }

    [Fact]
    public async Task APointerWriteWhoseAnswerIsLostKeepsTheNewApproval()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        // As a retried commit reports: stored, and yet not this call's.
        h.Store.LoseNextUpdateAnswer = true;

        DeviceKeyApprovalStarted started = await h.BeginAsync();

        Assert.False(h.Store.LoseNextUpdateAnswer);
        Assert.Equal(
            DeviceKeyApprovalStatus.Pending,
            (await h.PollAsync(started.ApprovalId)).Status
        );
        await h.AdvanceAsync(started, ApprovalStep.Approved);
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
    }

    [Fact]
    public async Task ThePointerAloneRefusesAReplacedApproval()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted old = await h.BeginAsync();
        await h.AdvanceAsync(old, ApprovalStep.Approved);
        AuthenticationChallenge row = (await h.RowAsync(old.ApprovalId))!;
        await h.BeginAsync();
        // As if the begin's write on the old row had lost.
        AuthenticationChallenge refused = (await h.RowAsync(old.ApprovalId))!;
        Assert.True(
            await h.Store.UpdateChallengeAsync(
                row,
                refused.Version,
                h.Clock.GetUtcNow(),
                null,
                default
            )
        );

        // Still Approved in its row, and still not redeemable.
        Assert.Equal(
            Refused,
            await CodeAsync(() => h.PollAsync(old.ApprovalId))
        );
    }

    [Fact]
    public async Task ThePointerRowIsNoApprovalAndNoOtherChallenge()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        string pointer = DeviceKeyApprovalHarness.PointerId();
        AuthenticationChallenge row = (await h.RowAsync(pointer))!;
        Assert.Equal(started.ApprovalId, row.VerifierState);
        Assert.Equal(StrongAuthenticationMethods.None, row.Method);
        Assert.Equal(h.Subject, row.Subject);

        Func<Task>[] operations =
        [
            .. h.AppOperations(pointer, started.Number),
            () => h.PollAsync(pointer),
            () =>
                h.Browser.PollDeviceKeyApprovalLoginAsync(
                    pointer,
                    Guid.NewGuid(),
                    new(0, 0, 0),
                    null,
                    true,
                    default
                ),
            () => h.Browser.CompleteVerificationAsync(pointer, "123456"),
            () => h.Browser.CompletePasskeyStepUpAsync(pointer, "{}"),
        ];
        foreach (Func<Task> operation in operations)
        {
            Assert.Equal(InvalidProof, await CodeAsync(operation));
        }

        Assert.Equal(row, await h.RowAsync(pointer));
    }

    [Fact]
    public async Task AnApprovalIdCompletesNoOtherFactor()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.AdvanceAsync(started, ApprovalStep.Approved);

        Assert.Equal(
            InvalidProof,
            await CodeAsync(() =>
                h.Browser.CompleteVerificationAsync(
                    started.ApprovalId,
                    "123456"
                )
            )
        );
        Assert.Equal(
            Unavailable,
            await CodeAsync(() =>
                h.Browser.BeginVerificationAsync(
                    StrongAuthenticationMethods.DeviceKeyApproval
                )
            )
        );
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
    }

    [Theory]
    [InlineData("")]
    [InlineData("x")]
    [InlineData("Q2hhbGxlbmdlLWlkLWV4YW1wbGUtMDEyMzQ1Njc4OTA")]
    [InlineData("Q2hhbGxlbmdlLWlkLWV4YW1wbGUtMDEyMzQ1Njc4O\n")]
    public async Task AnUnknownIdIsAnInvalidProof(string id)
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();

        foreach (
            Func<Task> operation in h.AppOperations(id, "10")
                .Append(() => h.PollAsync(id))
        )
        {
            Assert.Equal(InvalidProof, await CodeAsync(operation));
        }
    }

    [Fact]
    public async Task AFullBeginLimitLeavesTheCurrentApproval()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        ActionLimitKey key = Assert.Single(h.Limiter.Acquired);
        Assert.Equal("device-key-approval.begin.subject", key.Name);
        Assert.Equal(20, key.Max);
        h.Limiter.Full = true;

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                h.BeginAsync()
            );

        Assert.Equal("Authentication.AttemptsExceeded", error.Code);
        Assert.Equal(42, error.RetryAfterSeconds);
        Assert.Equal(
            DeviceKeyApprovalStatus.Pending,
            (await h.PollAsync(started.ApprovalId)).Status
        );
    }

    [Theory]
    [InlineData("registration")]
    [InlineData("methods")]
    [InlineData("policy")]
    [InlineData("level")]
    [InlineData("key")]
    [InlineData("client")]
    public async Task TheMethodIsUnavailableUnlessItIsOnAndAllowed(string off)
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        switch (off)
        {
            case "registration":
                h.Registered = false;
                break;
            case "methods":
                h.Methods &= ~StrongAuthenticationMethods.DeviceKeyApproval;
                break;
            case "policy":
                h.BrowserPolicy = h.BrowserPolicy with
                {
                    Methods = StrongAuthenticationMethods.Totp,
                };
                break;
            case "level":
                h.BrowserPolicy = h.BrowserPolicy with
                {
                    RequiredAssurance =
                        AuthenticationAssurance.PhishingResistant,
                };
                break;
            case "key":
                await h.SeedAsync(h.Subject);
                break;
            default:
                h.DeviceKeys.Clients = ["tablet"];
                break;
        }

        Assert.Equal(Unavailable, await CodeAsync(() => h.BeginAsync()));
        Assert.Empty(h.Limiter.Acquired);
    }

    [Fact]
    public async Task AnApprovalNeverMeetsPhishingResistant()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.AdvanceAsync(started, ApprovalStep.Approved);
        h.BrowserPolicy = h.BrowserPolicy with
        {
            RequiredAssurance = AuthenticationAssurance.PhishingResistant,
        };

        Assert.Equal(
            "Authentication.AssuranceInsufficient",
            await CodeAsync(() => h.PollAsync(started.ApprovalId))
        );
    }

    [Fact]
    public async Task ASignInApprovalIsCurrentWhileItsContinuationNamesIt()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        LoginContinuation continuation = Continuation(h);
        h.Continuations.Set(continuation);
        DeviceKeyApprovalStarted started = await LoginAsync(h, continuation);
        string id = started.ApprovalId;
        // Before the flow reserves the attempt with its id.
        Assert.Equal(InvalidProof, await CodeAsync(() => h.OpenAsync(id)));
        h.Continuations.Set(continuation with { ChallengeId = id });

        Assert.Equal(
            DeviceKeyApprovalPurpose.SignIn,
            (await h.OpenAsync(id)).Purpose
        );
        Assert.Equal(
            DeviceKeyApprovalStatus.Opened,
            (await LoginPollAsync(h, id, continuation.Id)).Status
        );
        DeviceKeyChallenge message = await h.NumberAsync(id, started.Number);
        Assert.Equal(
            "purpose:sign-in",
            DeviceKeyApprovalHarness.Lines(message)[1]
        );
        await h.SignAsync(message);

        // Not through the step-up poll, nor for another continuation.
        Assert.Equal(InvalidProof, await CodeAsync(() => h.PollAsync(id)));
        Assert.Equal(
            InvalidProof,
            await CodeAsync(() => LoginPollAsync(h, id, Guid.NewGuid()))
        );
        AuthenticationTicket ticket = (
            await LoginPollAsync(h, id, continuation.Id)
        ).Ticket!;
        VerifiedAuthentication proof = await h.Browser.RedeemAsync(
            ticket.Token,
            h.Subject,
            AuthenticationPurpose.Login
        );
        Assert.Equal(
            StrongAuthenticationMethods.DeviceKeyApproval,
            proof.Method
        );
        // A sign-in leaves the browser's step-up pointer alone.
        Assert.Null(await h.RowAsync(DeviceKeyApprovalHarness.PointerId()));
    }

    [Theory]
    [InlineData("replaced")]
    [InlineData("consumed")]
    [InlineData("expired")]
    [InlineData("subject")]
    [InlineData("missing")]
    public async Task ASignInApprovalEndsWithItsContinuation(string how)
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        LoginContinuation continuation = Continuation(h);
        DeviceKeyApprovalStarted started = await LoginAsync(h, continuation);
        LoginContinuation named = continuation with
        {
            ChallengeId = started.ApprovalId,
        };
        h.Continuations.Set(named);
        await h.AdvanceAsync(started, ApprovalStep.Opened);
        Guid id = continuation.Id;
        h.Continuations.Set(
            how switch
            {
                "replaced" => named with { ChallengeId = "totp-challenge" },
                "consumed" => named with { ConsumedAt = h.Clock.GetUtcNow() },
                "expired" => named with { ExpiresAt = h.Clock.GetUtcNow() },
                "subject" => named with { Subject = h.Stranger },
                _ => named,
            }
        );
        if (how == "missing")
        {
            h.Continuations.Clear();
        }

        await AssertAppRefusedAsync(h, started);
        Assert.Equal(
            Refused,
            await CodeAsync(() => LoginPollAsync(h, started.ApprovalId, id))
        );
    }

    [Fact]
    public async Task ASignInApprovalEndsNoLaterThanItsContinuation()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        LoginContinuation continuation = Continuation(h) with
        {
            ExpiresAt = h.Clock.GetUtcNow().AddSeconds(45),
        };

        Assert.Equal(
            continuation.ExpiresAt,
            (await LoginAsync(h, continuation)).ExpiresAt
        );
        h.Clock.Advance(TimeSpan.FromSeconds(45));
        Assert.Equal(
            InvalidProof,
            await CodeAsync(() => LoginAsync(h, continuation))
        );
    }

    [Fact]
    public async Task ASignInWithoutMintSpendsTheApprovalAndProvesNothing()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        LoginContinuation continuation = Continuation(h);
        DeviceKeyApprovalStarted started = await LoginAsync(h, continuation);
        string id = started.ApprovalId;
        h.Continuations.Set(continuation with { ChallengeId = id });
        await h.AdvanceAsync(started, ApprovalStep.Approved);

        Assert.Equal(
            new(DeviceKeyApprovalStatus.Consumed, 0, null),
            await LoginPollAsync(h, id, continuation.Id, mint: false)
        );

        Assert.Empty((await h.AccountAsync()).Completions);
        Assert.Equal(
            InvalidProof,
            await CodeAsync(() => LoginPollAsync(h, id, continuation.Id))
        );
    }

    [Fact]
    public async Task ASignInBeginsOnlyAtTheEpochOfItsPrimary()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        await h.ChangeAsync(h.Subject, account =>
            account with
            {
                SessionVersion = 1,
            }
        );

        Assert.Equal(
            InvalidProof,
            await CodeAsync(() => LoginAsync(h, Continuation(h)))
        );
    }

    [Fact]
    public async Task AStepUpApprovalIsNotRedeemedByASignIn()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.AdvanceAsync(started, ApprovalStep.Approved);

        Assert.Equal(
            InvalidProof,
            await CodeAsync(() =>
                LoginPollAsync(h, started.ApprovalId, Guid.NewGuid())
            )
        );
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
    }

    [Fact]
    public async Task AReplacedSignInApprovalIsMarkedRefused()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        LoginContinuation continuation = Continuation(h);
        DeviceKeyApprovalStarted started = await LoginAsync(h, continuation);
        h.Continuations.Set(
            continuation with
            {
                ChallengeId = started.ApprovalId,
            }
        );

        await h.Browser.RefuseReplacedApprovalAsync(
            started.ApprovalId,
            default
        );
        // A first begin replaces nothing, or another factor's challenge.
        await h.Browser.RefuseReplacedApprovalAsync(null, default);
        await h.Browser.RefuseReplacedApprovalAsync("primary", default);

        Assert.Equal(
            Refused,
            await CodeAsync(() =>
                LoginPollAsync(h, started.ApprovalId, continuation.Id)
            )
        );
        Assert.Empty(await h.AuditAsync());
    }

    private static Task<DeviceKeyApprovalHarness> CreateAsync() =>
        DeviceKeyApprovalHarness.CreateAsync();

    private static Task<string> CodeAsync(Func<Task> action) =>
        DeviceKeyApprovalHarness.CodeAsync(action);

    // Nothing the app can do with the id works, and nothing changes the row.
    private static async Task AssertAppRefusedAsync(
        DeviceKeyApprovalHarness h,
        DeviceKeyApprovalStarted started
    )
    {
        AuthenticationChallenge? row = await h.RowAsync(started.ApprovalId);
        foreach (
            Func<Task> operation in h.AppOperations(
                started.ApprovalId,
                started.Number
            )
        )
        {
            Assert.Equal(InvalidProof, await CodeAsync(operation));
        }
        Assert.Equal(row, await h.RowAsync(started.ApprovalId));
    }

    private static Task<string> WrongAsync(
        DeviceKeyApprovalHarness h,
        DeviceKeyApprovalStarted started
    ) =>
        CodeAsync(() =>
            h.NumberAsync(
                started.ApprovalId,
                started.Number == "10" ? "11" : "10"
            )
        );

    private static async Task<string> TicketAsync(DeviceKeyApprovalHarness h)
    {
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.AdvanceAsync(started, ApprovalStep.Approved);
        return (await h.PollAsync(started.ApprovalId)).Ticket!.Token;
    }

    private static Task<VerifiedAuthentication?> VerifyActionAsync(
        DeviceKeyApprovalHarness h,
        string token,
        string challengeId
    ) =>
        h.Browser.RedeemStepUpAsync(
            token,
            h.Subject,
            null,
            AuthenticationAssurance.Primary,
            default,
            challengeId
        );

    private static LoginContinuation Continuation(DeviceKeyApprovalHarness h) =>
        new(
            Guid.NewGuid(),
            "token-hash",
            h.Subject,
            "test-product",
            "binding-hash",
            LoginMethods.Password,
            h.Clock.GetUtcNow(),
            new(0, 0, 0),
            StrongAuthenticationMethods.DeviceKeyApproval,
            h.Clock.GetUtcNow(),
            h.Clock.GetUtcNow().AddMinutes(5)
        );

    private static Task<DeviceKeyApprovalStarted> LoginAsync(
        DeviceKeyApprovalHarness h,
        LoginContinuation continuation
    ) =>
        h.Browser.BeginDeviceKeyApprovalLoginAsync(
            continuation.Id,
            continuation.ExpiresAt,
            continuation.Epoch,
            null,
            h.Requester,
            default
        );

    private static Task<DeviceKeyApprovalPoll> LoginPollAsync(
        DeviceKeyApprovalHarness h,
        string id,
        Guid continuationId,
        bool mint = true
    ) =>
        h.Browser.PollDeviceKeyApprovalLoginAsync(
            id,
            continuationId,
            new(0, 0, 0),
            null,
            mint,
            default
        );

    // Theory data names a step by text: the enum is internal.
    private static class ApprovalStepName
    {
        public const string Pending = nameof(ApprovalStep.Pending);
        public const string Opened = nameof(ApprovalStep.Opened);
        public const string Numbered = nameof(ApprovalStep.Numbered);
        public const string Approved = nameof(ApprovalStep.Approved);
    }
}
