using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// What an approval is worth to the checks of a browser session (RFC 0011):
// the account change rule, a floor an access rule raised and an
// authentication that is too old.
public sealed class DeviceKeyApprovalChangeTests
{
    private const string InvalidProof = "Authentication.InvalidProof";
    private const string ProofRequired =
        "Authentication.AccountChangeProofRequired";
    private const string Elevated = "Authentication.StepUpRequired";
    private const string Reauthenticate =
        "Authentication.ReauthenticationRequired";

    // The session an approval signed in: MultiFactor and just now.
    [Fact]
    public async Task ASignInByApprovalChangesNothingWithoutAProofOfTheChange()
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync();
        AuthenticationActor actor = SignedIn(h);
        StrongAuthenticationService browser = h.BrowserOf(actor: actor);

        foreach (
            Func<Task> change in new Func<Task>[]
            {
                () => browser.RequirePasswordChangeAsync(actor, default),
                () => browser.BeginTotpEnrollmentAsync("Phone"),
                () => browser.RegenerateRecoveryCodesAsync(),
                () => browser.RemoveFactorAsync(h.KeyId),
            }
        )
        {
            AccountChangeProofRequiredError error = await RefusedAsync(change);
            Assert.Equal("multiFactor", error.Level);
            Assert.Equal(["deviceKeyApproval"], error.Methods);
        }
    }

    [Theory]
    [InlineData(StrongAuthenticationMethods.DeviceKey)]
    [InlineData(StrongAuthenticationMethods.DeviceKeyApproval)]
    public async Task AChangeNamesNoApprovalThePolicyDoesNotAllow(
        StrongAuthenticationMethods allowed
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync();
        h.Identity.Mfa.AllowedFactors = allowed;
        AuthenticationActor actor = SignedIn(h);

        AccountChangeProofRequiredError error = await RefusedAsync(() =>
            h.BrowserOf(actor: actor).RequirePasswordChangeAsync(actor, default)
        );

        Assert.Empty(error.Methods);
    }

    [Fact]
    public async Task ANativeSessionIsNeverToldOfAnApproval()
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync();
        AuthenticationActor actor = h.Actor(
            DeviceKeyApprovalHarness.PhoneBinding,
            "tablet"
        );

        AccountChangeProofRequiredError error = await RefusedAsync(() =>
            h.PhoneOf(actor: actor, policy: h.BrowserPolicy)
                .RequirePasswordChangeAsync(actor, default)
        );

        Assert.Empty(error.Methods);
    }

    [Fact]
    public async Task AnAccountChangeApprovalMeetsAMultiFactorChangeAndNoPhishingResistantOne()
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync();
        AuthenticationActor actor = SignedIn(h);

        var multiFactor = new AuthenticationActorScope();
        multiFactor.SetAccountChange(await ProofAsync(h));
        await h.BrowserOf(actor: actor, scope: multiFactor)
            .RequirePasswordChangeAsync(actor, default);

        var resistant = new AuthenticationActorScope();
        resistant.SetAccountChange(await ProofAsync(h));
        resistant.RaiseFloor(
            new(
                AuthenticationAssurance.PhishingResistant,
                TimeSpan.FromMinutes(5)
            )
        );
        AccountChangeProofRequiredError error = await RefusedAsync(() =>
            h.BrowserOf(actor: actor, scope: resistant)
                .RequirePasswordChangeAsync(actor, default)
        );
        Assert.Equal("phishingResistant", error.Level);
        Assert.Empty(error.Methods);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ARaisedFloorIsLoweredOnlyForASubjectWithNoFactorToGive(
        bool allowed
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync();
        h.Methods |= StrongAuthenticationMethods.Primary;
        if (!allowed)
        {
            h.Identity.Mfa.AllowedFactors =
                StrongAuthenticationMethods.DeviceKey;
        }
        string token = AuthenticationRules.Token();
        await h.ChangeAsync(h.Subject, account =>
            account with
            {
                Completions =
                [
                    new(
                        AuthenticationRules.Hash(token),
                        StrongAuthenticationMethods.Primary,
                        "test-product",
                        DeviceKeyApprovalHarness.BrowserBinding,
                        AuthenticationPurpose.StepUp,
                        AuthenticationAssurance.Primary,
                        h.Clock.GetUtcNow(),
                        h.Clock.GetUtcNow().AddMinutes(2),
                        account.SecurityVersion,
                        account.SessionVersion
                    )
                    {
                        SessionId = h.SessionId,
                    },
                ],
            }
        );
        var scope = new AuthenticationActorScope();
        scope.RaiseFloor(
            new(AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5))
        );
        Task<VerifiedAuthentication> RedeemAsync() =>
            h.BrowserOf(
                    policy: DeviceKeyApprovalHarness.Policy(
                        StrongAuthenticationMethods.Primary
                            | StrongAuthenticationMethods.DeviceKeyApproval,
                        AuthenticationAssurance.Primary
                    ),
                    scope: scope
                )
                .RedeemAsync(token, h.Subject, AuthenticationPurpose.StepUp);

        if (allowed)
        {
            Assert.Equal(
                InvalidProof,
                await DeviceKeyApprovalHarness.CodeAsync(RedeemAsync)
            );
            return;
        }
        Assert.Equal(
            AuthenticationAssurance.Primary,
            (await RedeemAsync()).Assurance
        );
    }

    [Theory]
    [InlineData(AuthenticationAssurance.MultiFactor, true, true, Elevated)]
    [InlineData(
        AuthenticationAssurance.MultiFactor,
        false,
        true,
        Reauthenticate
    )]
    [InlineData(
        AuthenticationAssurance.MultiFactor,
        true,
        false,
        Reauthenticate
    )]
    [InlineData(AuthenticationAssurance.Primary, true, true, Reauthenticate)]
    [InlineData(
        AuthenticationAssurance.PhishingResistant,
        true,
        true,
        Reauthenticate
    )]
    public async Task AnOldAuthenticationIsRenewedByAnApprovalOnlyWhereMultiFactorIsAsked(
        AuthenticationAssurance required,
        bool offered,
        bool browser,
        string code
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync();
        AuthenticationPolicy policy = DeviceKeyApprovalHarness.Policy(
            StrongAuthenticationMethods.Primary
                | StrongAuthenticationMethods.Totp
                | (
                    offered
                        ? StrongAuthenticationMethods.DeviceKeyApproval
                        : default
                ),
            required
        ) with
        {
            AllowStepUpFromExistingSession = true,
        };
        AuthenticationActor actor = SignedIn(h) with
        {
            ClientId = browser ? null : "tablet",
        };
        h.Clock.Advance(TimeSpan.FromHours(2));

        Assert.Equal(
            code,
            await DeviceKeyApprovalHarness.CodeAsync(() =>
                h.Service(actor, policy).RequireCurrentAssuranceAsync()
            )
        );
    }

    private static AuthenticationActor SignedIn(DeviceKeyApprovalHarness h) =>
        h.Actor(DeviceKeyApprovalHarness.BrowserBinding, null) with
        {
            Assurance = AuthenticationAssurance.MultiFactor,
        };

    private static async Task<AccountChangeProof> ProofAsync(
        DeviceKeyApprovalHarness h
    )
    {
        DeviceKeyApprovalStarted started = await h.BeginAsync(
            accountChange: true
        );
        await h.AdvanceAsync(started, ApprovalStep.Approved);
        return await h.Browser.RedeemAccountChangeAsync(
            (await h.PollAsync(started.ApprovalId)).Ticket!.Token,
            h.Subject,
            default
        );
    }

    private static async Task<AccountChangeProofRequiredError> RefusedAsync(
        Func<Task> change
    )
    {
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(change);
        Assert.Equal(ProofRequired, error.Code);
        return Assert.IsType<AccountChangeProofRequiredError>(
            error.ClientError
        );
    }
}
