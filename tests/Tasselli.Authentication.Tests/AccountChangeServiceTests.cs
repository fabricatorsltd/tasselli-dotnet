using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// RFC 0010 at the service: the options, the purpose-bound proof and its
// redemption.
public sealed partial class StrongAuthenticationTests
{
    [Fact]
    public void AccountChangeOptionsDefaultToSessionAndKeepTheirBounds()
    {
        var defaults = new TasselliAccountChangeOptions();
        Assert.Equal(AccountChangeMode.Session, defaults.Mode);
        Assert.Equal(
            AccountChangeRemovalLevel.MatchRemoved,
            defaults.RemovalLevel
        );
        Assert.Equal(TimeSpan.FromMinutes(5), defaults.MaximumAge);
        Assert.Equal(TimeSpan.FromHours(24), defaults.RecentFactorCooldown);
        Assert.Null(defaults.SignalAfter);
        Assert.Equal(
            AccountChangeMode.Session,
            new TasselliIdentityOptions().AccountChange.Mode
        );
        var tick = TimeSpan.FromTicks(1);
        Action<TasselliAccountChangeOptions>[] accepted =
        [
            options => options.Mode = AccountChangeMode.FreshFactor,
            options =>
                options.RemovalLevel = AccountChangeRemovalLevel.MultiFactor,
            options => options.MaximumAge = TimeSpan.FromMinutes(1),
            options => options.MaximumAge = TimeSpan.FromMinutes(10),
            options => options.RecentFactorCooldown = TimeSpan.Zero,
            options => options.RecentFactorCooldown = TimeSpan.FromHours(1),
            options => options.RecentFactorCooldown = TimeSpan.FromDays(7),
        ];
        Action<TasselliAccountChangeOptions>[] refused =
        [
            options => options.Mode = (AccountChangeMode)2,
            options => options.RemovalLevel = (AccountChangeRemovalLevel)2,
            options => options.MaximumAge = TimeSpan.FromMinutes(1) - tick,
            options => options.MaximumAge = TimeSpan.FromMinutes(10) + tick,
            options =>
                options.RecentFactorCooldown = TimeSpan.FromHours(1) - tick,
            options =>
                options.RecentFactorCooldown = TimeSpan.FromDays(7) + tick,
            options => options.RecentFactorCooldown = -tick,
        ];
        foreach (Action<TasselliAccountChangeOptions> configure in accepted)
        {
            var options = new TasselliIdentityOptions();
            configure(options.AccountChange);
            Assert.True(options.IsValid());
        }
        foreach (Action<TasselliAccountChangeOptions> configure in refused)
        {
            var options = new TasselliIdentityOptions();
            configure(options.AccountChange);
            Assert.False(options.IsValid());
        }
        Assert.False(
            new TasselliIdentityOptions { AccountChange = null! }.IsValid()
        );
    }

    [Fact]
    public void AnAccountChangePolicyOutOfBoundsIsAProviderBug()
    {
        foreach (
            AccountChangePolicy policy in new[]
            {
                new AccountChangePolicy(
                    (AccountChangeMode)2,
                    AccountChangeRemovalLevel.MatchRemoved
                ),
                new AccountChangePolicy(
                    AccountChangeMode.FreshFactor,
                    (AccountChangeRemovalLevel)2
                ),
                new AccountChangePolicy(
                    AccountChangeMode.FreshFactor,
                    AccountChangeRemovalLevel.MatchRemoved
                )
                {
                    RecentFactorCooldown = TimeSpan.FromMinutes(59),
                },
            }
        )
        {
            Assert.Throws<InvalidOperationException>(() =>
                IdentityPolicyRules.Check(
                    new MfaPolicy { AccountChange = policy }
                )
            );
        }
        MfaPolicy accepted = new()
        {
            AccountChange = new(
                AccountChangeMode.FreshFactor,
                AccountChangeRemovalLevel.MultiFactor
            )
            {
                RecentFactorCooldown = TimeSpan.Zero,
            },
        };
        Assert.Same(accepted, IdentityPolicyRules.Check(accepted));
    }

    [Fact]
    public async Task AnAccountChangeProofIsRedeemedOnlyAsOneAndEveryOtherRedemptionLeavesItUnspent()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        string totpId = (
            await fixture.Store.ReadAsync(fixture.Subject, default)
        )!
            .Totp!
            .Id;

        FreshFactor(fixture);

        fixture.Clock.Advance();
        AuthenticationOptions begun =
            await fixture.Service.BeginAccountChangeAsync(
                StrongAuthenticationMethods.Totp,
                default
            );
        AuthenticationTicket change =
            await fixture.Service.CompleteVerificationAsync(
                begun.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            );
        Assert.Equal(AuthenticationAssurance.MultiFactor, change.Assurance);

        // Every other consumer refuses it and leaves it unspent.
        Assert.Equal(
            "Authentication.InvalidProof",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.RedeemAsync(
                        change.Token,
                        fixture.Subject,
                        AuthenticationPurpose.StepUp
                    )
                )
            ).Code
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.RedeemStepUpAsync(
                        change.Token,
                        fixture.Subject,
                        null,
                        AuthenticationAssurance.Primary,
                        default
                    )
                )
            ).Code
        );
        AccountChangeProof redeemed =
            await fixture.Service.RedeemAccountChangeAsync(
                change.Token,
                fixture.Subject,
                default
            );
        Assert.True(redeemed.Proof.AccountChange);
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            redeemed.Proof.Assurance
        );
        Assert.Equal(StrongAuthenticationMethods.Totp, redeemed.Proof.Method);
        Assert.Equal(totpId, redeemed.Proof.FactorId);

        // One proof, one change.
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            fixture.Service.RedeemAccountChangeAsync(
                change.Token,
                fixture.Subject,
                default
            )
        );

        // A proof without the purpose is refused there, unspent.
        fixture.Clock.Advance();
        AuthenticationOptions plain =
            await fixture.Service.BeginVerificationAsync(
                StrongAuthenticationMethods.Totp
            );
        AuthenticationTicket stepUp =
            await fixture.Service.CompleteVerificationAsync(
                plain.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            );
        Assert.Equal(
            "Authentication.InvalidProof",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.RedeemAccountChangeAsync(
                        stepUp.Token,
                        fixture.Subject,
                        default
                    )
                )
            ).Code
        );
        await fixture.Service.RedeemAsync(
            stepUp.Token,
            fixture.Subject,
            AuthenticationPurpose.StepUp
        );
    }

    [Fact]
    public async Task AnAccountChangeDeviceKeyProofCannotNameAnAction()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        Assert.Equal(
            "Authentication.InvalidInput",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.BeginDeviceKeyStepUpAsync(
                        new string('k', 43),
                        "action",
                        true,
                        default
                    )
                )
            ).Code
        );
    }

    [Fact]
    public async Task AnActorWithoutASessionHoldsNoAccountChangeProof()
    {
        await using var fixture = new AuthenticationFixture();
        await fixture.InitializeAsync();
        TotpEnrollment enrollment = await fixture.EnrollTotpAsync();
        FreshFactor(fixture);
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            SessionId = null,
        };

        fixture.Clock.Advance();
        AuthenticationOptions begun =
            await fixture.Service.BeginAccountChangeAsync(
                StrongAuthenticationMethods.Totp,
                default
            );
        AuthenticationTicket change =
            await fixture.Service.CompleteVerificationAsync(
                begun.ChallengeId,
                fixture.Code(enrollment.SharedSecret)
            );
        Assert.Equal(
            "Authentication.InvalidProof",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    fixture.Service.RedeemAccountChangeAsync(
                        change.Token,
                        fixture.Subject,
                        default
                    )
                )
            ).Code
        );
    }

    // FreshFactor for the fixture's subject, whose actor holds a session.
    private static void FreshFactor(AuthenticationFixture fixture)
    {
        var facts = new IdentityFactsSource();
        facts.Principals[fixture.Subject] = new(fixture.Subject, []);
        var identity = new TasselliIdentityOptions();
        identity.AccountChange.Mode = AccountChangeMode.FreshFactor;
        fixture.Service.AccountChanges = new(
            new AuthenticationPolicyEvaluator(
                facts,
                fixture.Store,
                Microsoft.Extensions.Options.Options.Create(identity),
                Microsoft.Extensions.Options.Options.Create(
                    new StrongAuthenticationOptions
                    {
                        Authority = fixture.Subject.Authority,
                        Issuer = "Test product",
                        Methods =
                            StrongAuthenticationMethods.Totp
                            | StrongAuthenticationMethods.Recovery,
                    }
                ),
                Microsoft.Extensions.Options.Options.Create(
                    new InteractiveSessionOptions()
                ),
                fixture.Clock
            )
        );
        fixture.Authority.Actor = fixture.Authority.Actor with
        {
            SessionId = Guid.NewGuid(),
        };
    }
}
