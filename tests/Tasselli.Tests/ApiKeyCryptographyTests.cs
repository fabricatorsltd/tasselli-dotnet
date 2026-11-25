using Fabricators.Application.Security;
using Fabricators.Infrastructure.Security;
using Xunit;

namespace Fabricators.Foundation.Tests;

public sealed class ApiKeyCryptographyTests
{
    [Fact]
    public void Hasher_round_trips_and_rejects_wrong_or_malformed_values()
    {
        Sha256ApiKeyHasher hasher = new();
        string hash = hasher.Hash("fab_consumer_secret");

        Assert.Equal(64, hash.Length);
        Assert.True(hasher.Verify("fab_consumer_secret", hash));
        Assert.False(hasher.Verify("fab_consumer_wrong", hash));
        Assert.False(hasher.Verify("fab_consumer_secret", "not-hex"));
    }

    [Fact]
    public void Generator_returns_a_prefixed_256_bit_base64url_secret()
    {
        ApiKeyGenerator generator = new();

        GeneratedApiKey first = generator.Generate("Sports Mirror");
        GeneratedApiKey second = generator.Generate("Sports Mirror");

        Assert.StartsWith(
            "fab_sportsmirror_",
            first.Prefix,
            StringComparison.Ordinal
        );
        Assert.StartsWith(
            first.Prefix,
            first.Plaintext,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain('=', first.Plaintext);
        Assert.NotEqual(first.Plaintext, second.Plaintext);
        Assert.DoesNotContain(
            first.Plaintext,
            first.ToString(),
            StringComparison.Ordinal
        );
    }
}
