using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

public sealed class StateProtectorTests
{
    // Values sealed by 0.37.0 open, and it opens the new ones.
    [Theory]
    [InlineData("http-session:client")]
    [InlineData("http-session:csrf")]
    [InlineData("http-session:oidc-outcome")]
    [InlineData("http-session:reauthentication")]
    [InlineData("session:0123")]
    public void AProtectorKeepsThePurposesOfEarlierVersions(string purpose)
    {
        var provider = new EphemeralDataProtectionProvider();
        IDataProtector earlier = provider.CreateProtector(
            "fabricators.strong-authentication.v1",
            purpose
        );
        var protector = new DataProtectionAuthenticationStateProtector(
            provider
        );

        Assert.Equal(
            "value",
            protector.Unprotect(purpose, earlier.Protect("value"))
        );
        Assert.Equal(
            "value",
            earlier.Unprotect(protector.Protect(purpose, "value"))
        );
        Assert.Throws<CryptographicException>(() =>
            protector.Unprotect(purpose + "x", earlier.Protect("value"))
        );
    }

    // A purpose with a session id is never kept: they have no bound.
    [Fact]
    public void OnlyTheFixedPurposesKeepTheirProtector()
    {
        var provider = new CountingProvider();
        var protector = new DataProtectionAuthenticationStateProtector(
            provider
        );
        provider.Created.Clear();

        for (int i = 0; i < 3; i++)
        {
            protector.Protect("http-session:client", "value");
            protector.Protect("http-session:csrf", "value");
            protector.Protect("session:0123", "value");
            protector.Protect("session-login:0123", "value");
        }

        Assert.Equal(3, provider.Created.Count(x => x == "session:0123"));
        Assert.Equal(3, provider.Created.Count(x => x == "session-login:0123"));
        Assert.Equal(6, provider.Created.Count);
    }

    private sealed class CountingProvider : IDataProtector
    {
        public List<string> Created { get; } = [];

        public IDataProtector CreateProtector(string purpose)
        {
            Created.Add(purpose);
            return this;
        }

        public byte[] Protect(byte[] plaintext) => plaintext;

        public byte[] Unprotect(byte[] protectedData) => protectedData;
    }
}
