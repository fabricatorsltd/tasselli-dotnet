using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.ActionConfirmation;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// Options copied by hand: each copy has every option.
public sealed class OptionCopyTests
{
    [Fact]
    public void ThePasswordOptionsOfTheIdentityReachThePasswordServices()
    {
        PasswordCredentialOptions source = null!;
        using ServiceProvider services = new ServiceCollection()
            .AddTasselliIdentity(options => source = Set(options.Password))
            .BuildServiceProvider();
        // Without the validation, which needs the stores of a whole host.
        _ = services
            .GetRequiredService<IOptions<TasselliIdentityOptions>>()
            .Value;
        var copy = new PasswordCredentialOptions();
        foreach (
            IConfigureOptions<PasswordCredentialOptions> item in services.GetServices<
                IConfigureOptions<PasswordCredentialOptions>
            >()
        )
        {
            item.Configure(copy);
        }

        OptionCopies.AssertComplete(source, copy);
    }

    [Fact]
    public void TheActionConfirmationStoreHasTheOptionsOfTheRegistration()
    {
        var source = new ActionConfirmationStoreOptions
        {
            ChallengeLifetime = TimeSpan.FromMinutes(6),
            TicketLifetime = TimeSpan.FromMinutes(3),
            MaximumAttempts = 4,
            ChallengesPerWindow = 21,
            ChallengeWindow = TimeSpan.FromMinutes(16),
            Cooldown = TimeSpan.FromMinutes(17),
            Retention = TimeSpan.FromDays(2),
        };
        using ServiceProvider services = new ServiceCollection()
            .AddTasselliActionConfirmation(options =>
            {
                options.ChallengeLifetime = source.ChallengeLifetime;
                options.TicketLifetime = source.TicketLifetime;
                options.MaximumAttempts = source.MaximumAttempts;
                options.ChallengesPerWindow = source.ChallengesPerWindow;
                options.ChallengeWindow = source.ChallengeWindow;
                options.Cooldown = source.Cooldown;
                options.Retention = source.Retention;
            })
            .BuildServiceProvider();

        OptionCopies.AssertComplete(
            source,
            services
                .GetRequiredService<IOptions<ActionConfirmationStoreOptions>>()
                .Value
        );
    }

    [Fact]
    public void TheMfaPolicyHasEveryOption()
    {
        var options = new TasselliIdentityOptions
        {
            AllowRecoverySessions = false,
            AllowRecoveryFactorReplacement = true,
        };
        options.Mfa.Required = true;
        options.Mfa.TenantRoles = ["owner"];
        options.Mfa.EnforceFrom = DateTimeOffset.UnixEpoch;
        options.Mfa.RestrictSetupRequiredSessions = false;
        options.Mfa.SetupSessionLifetime = TimeSpan.FromHours(2);
        options.Mfa.AllowedFactors = StrongAuthenticationMethods.Totp;

        MfaPolicy policy = OptionsIdentityPolicyProvider.Mfa(options, []);

        // RequiredRoles only decides Required.
        OptionCopies.AssertComplete(
            options.Mfa,
            policy,
            nameof(TasselliMfaOptions.RequiredRoles)
        );
        // The other way round: no part of the policy is left at its default,
        // except the one that has no option.
        OptionCopies.AssertComplete(
            policy,
            policy,
            nameof(MfaPolicy.AccountChange)
        );
        Assert.False(policy.AllowRecoverySessions);
        Assert.True(policy.AllowRecoveryFactorReplacement);
    }

    private static PasswordCredentialOptions Set(
        PasswordCredentialOptions options
    )
    {
        options.MinimumLength = 13;
        options.MaximumLength = 127;
        options.MinimumLengthWithSecondFactor = 9;
        options.MinimumCharacterClasses = 1;
        options.Enforcement = PasswordPolicyEnforcement.RequireChangeAtLogin;
        options.ChangeSessionLifetime = TimeSpan.FromHours(2);
        options.ReauthSubjectLimits = [Limit(1)];
        options.LoginPairLimit = Limit(2);
        options.LoginNameLimits = [Limit(3)];
        options.NetworkLimit = Limit(4);
        // The default follows the machine: never the value it has on this one.
        options.MaximumConcurrentVerifications =
            new PasswordCredentialOptions().MaximumConcurrentVerifications == 1
                ? 2
                : 1;
        options.DummyHash = "hash";
        options.ResetEnabled = true;
        options.ResetRequiresPassword = true;
        options.ResetLifetime = TimeSpan.FromHours(1);
        options.ResetPairLimit = Limit(5);
        options.ResetLoginLimits = [Limit(6)];
        options.ResetAccountLimits = [Limit(7)];
        options.ResetNetworkLimit = Limit(8);
        options.ResetMinimumDuration = TimeSpan.FromSeconds(1);
        options.ResetSessionEffect = FactorChangeSessionEffect.Preserve;
        return options;
    }

    private static AttemptLimit Limit(int max) =>
        new(TimeSpan.FromMinutes(7), max);
}
