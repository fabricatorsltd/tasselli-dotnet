using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Security;
using Tasselli.Infrastructure.Security;
using Xunit;

namespace Tasselli.Tests;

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

    [Theory]
    [InlineData("k", 1)]
    [InlineData("k", 512)]
    [InlineData("k", 513)]
    [InlineData("\u00e9\u6f22", 1)]
    [InlineData("\u00e9\u6f22", 1000)]
    [InlineData("\ud83d", 3)]
    [InlineData("", 0)]
    public void Hashes_stay_the_lowercase_hex_sha256_of_the_utf8_text(
        string part,
        int count
    )
    {
        string text = string.Concat(Enumerable.Repeat(part, count));
        string expected = Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(text))
        );

        Assert.Equal(expected, new Sha256ApiKeyHasher().Hash(text));
        Assert.True(new Sha256ApiKeyHasher().Verify(text, expected));
        Assert.False(new Sha256ApiKeyHasher().Verify(text + "x", expected));
        Assert.Equal(expected, new Sha256RefreshTokenHasher().Hash(text));
    }

    [Fact]
    public void Refresh_tokens_are_32_random_bytes_in_unpadded_base64url()
    {
        RefreshTokenGenerator generator = new();
        string[] tokens =
        [
            .. Enumerable
                .Range(0, 200)
                .Select(_ => generator.Generate().Plaintext),
        ];

        Assert.Equal(200, tokens.Distinct().Count());
        Assert.All(tokens, token =>
        {
            Assert.Equal(43, token.Length);
            Assert.Equal(32, Base64Url.DecodeFromChars(token).Length);
        });
    }
}
