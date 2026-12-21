using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// Stored hashes and account keys outlive an upgrade, so what
// these helpers produce is compared with the plain form of each.
public sealed class SecretEncodingTests
{
    public static TheoryData<string> Texts =>
        [
            "",
            "token",
            "caf\u00e9 \u6f22\u5b57 \U0001f511",
            "lone \ud83d surrogate",
            new('a', 511),
            new('a', 512),
            new('a', 513),
            new('\u6f22', 171),
            new('\u6f22', 5000),
        ];

    [Theory]
    [MemberData(nameof(Texts))]
    public void AHashIsTheLowercaseHexSha256OfTheUtf8Text(string text)
    {
        Assert.Equal(Plain(text), AuthenticationRules.Hash(text));
    }

    [Theory]
    [InlineData("cloud")]
    [InlineData("caf\u00e9")]
    [InlineData("ends with \ud83d")]
    [InlineData(null)]
    public void AnAccountKeyIsTheHashOfAuthorityZeroAndUserId(string? authority)
    {
        // The longest authority in its longest encoding.
        authority ??= new('\u6f22', 128);
        var user = Guid.NewGuid();
        Assert.Equal(
            Plain(authority + "\0" + user.ToString("D")),
            AuthenticationRules.SubjectKey(new(authority, user))
        );
    }

    [Fact]
    public void AnInvalidSubjectHasNoAccountKey()
    {
        foreach (
            AuthenticationSubject subject in new AuthenticationSubject[]
            {
                new("cloud", Guid.Empty),
                new(" ", Guid.NewGuid()),
                new("a\u0085b", Guid.NewGuid()),
                new(new('a', 129), Guid.NewGuid()),
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                Assert
                    .Throws<StrongAuthenticationException>(() =>
                        AuthenticationRules.SubjectKey(subject)
                    )
                    .Code
            );
        }
    }

    [Fact]
    public void ATokenIs32RandomBytesInUnpaddedBase64Url()
    {
        string[] tokens =
        [
            .. Enumerable
                .Range(0, 200)
                .Select(_ => AuthenticationRules.Token()),
        ];
        Assert.Equal(200, tokens.Distinct().Count());
        Assert.All(tokens, token =>
        {
            byte[] bytes = Convert.FromBase64String(
                token.Replace('-', '+').Replace('_', '/') + "="
            );
            Assert.Equal(32, bytes.Length);
            Assert.Equal(
                Convert
                    .ToBase64String(bytes)
                    .TrimEnd('=')
                    .Replace('+', '-')
                    .Replace('/', '_'),
                token
            );
        });
    }

    private static string Plain(string text) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
}
