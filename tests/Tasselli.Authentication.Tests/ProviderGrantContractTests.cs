using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// The provider grant store contracts (RFC 0009 phase two): defaults, bounds
// and the frozen rule name.
public sealed class ProviderGrantContractTests
{
    [Fact]
    public void TheDefaultsAreTheRfcValuesAndValid()
    {
        var options = new ProviderGrantStoreOptions();

        Assert.Equal(TimeSpan.FromHours(1), options.UnboundLifetime);
        Assert.False(options.DeleteUnrevokedOnErasure);
        Assert.Equal(12, options.MaximumUnlinkAttempts);
        Assert.True(options.IsValid());
        Assert.Equal("[provider grant store options]", options.ToString());
    }

    [Theory]
    [InlineData(299, 12, false)]
    [InlineData(300, 12, true)]
    [InlineData(86_400, 12, true)]
    [InlineData(86_401, 12, false)]
    [InlineData(3_600, 0, false)]
    [InlineData(3_600, 1, true)]
    [InlineData(3_600, 100, true)]
    [InlineData(3_600, 101, false)]
    public void TheBoundsAreEnforced(int seconds, int attempts, bool valid)
    {
        var options = new ProviderGrantStoreOptions
        {
            UnboundLifetime = TimeSpan.FromSeconds(seconds),
            MaximumUnlinkAttempts = attempts,
        };

        Assert.Equal(valid, options.IsValid());
    }

    [Fact]
    public void TheAbandonedRuleNameIsFrozenAndReserved()
    {
        Assert.Equal(
            "tasselli.provider-token.abandoned",
            SecurityRules.ProviderTokenAbandoned
        );
        Assert.True(
            SecurityRules.IsValid(SecurityRules.ProviderTokenAbandoned)
        );
        Assert.True(
            SecurityRules.IsReserved(SecurityRules.ProviderTokenAbandoned)
        );
    }
}
