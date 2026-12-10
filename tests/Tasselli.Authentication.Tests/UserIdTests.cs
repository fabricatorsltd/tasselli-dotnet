using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

public sealed class UserIdTests
{
    private const string Canonical = "0f8fad5b-d9cb-469f-a165-70867728950e";

    // SHA-256 of "app" 0x00 Canonical, as 0.28 hashed the same text.
    private const string CanonicalKey =
        "b7ab55ee4334cd91e5fbef364071adace01e6034afd3b819d0514e99c87ac6f7";

    // SHA-256 of "app" 0x00 the uppercase text: the K of a 0.28 host that
    // stored the uppercase form.
    private const string UppercaseKey =
        "e388bdce030920ea1586a1ce625901eec830b7bb6eafee4a17fdb87fd5d2eef0";

    [Fact]
    public void TheAccountKeyOfACanonicalUserIdIsTheOneEarlierVersionsDerived()
    {
        var subject = new AuthenticationSubject("app", Guid.Parse(Canonical));

        Assert.Equal(CanonicalKey, AuthenticationRules.SubjectKey(subject));
        Assert.Equal(
            CanonicalKey,
            AuthenticationRules.Hash("app\0" + Canonical)
        );
        Assert.Equal(
            CanonicalKey,
            AuthenticationRules.LegacySubjectKey("app", Canonical)
        );
    }

    [Theory]
    [InlineData("0F8FAD5B-D9CB-469F-A165-70867728950E")]
    [InlineData("0f8fad5bd9cb469fa16570867728950e")]
    [InlineData("{0f8fad5b-d9cb-469f-a165-70867728950e}")]
    [InlineData("(0F8FAD5B-D9CB-469F-A165-70867728950E)")]
    [InlineData(
        "{0x0f8fad5b,0xd9cb,0x469f,{0xa1,0x65,0x70,0x86,0x77,0x28,0x95,0x0e}}"
    )]
    public void EveryGuidFormParsesToTheCanonicalUserIdAndKey(string text)
    {
        Assert.True(TasselliUserIds.TryParse(text, out Guid userId));

        Assert.Equal(Canonical, TasselliUserIds.Format(userId));
        Assert.Equal(Canonical, AuthenticationRules.UserId(userId));
        Assert.Equal(
            CanonicalKey,
            AuthenticationRules.SubjectKey(new("app", userId))
        );
    }

    [Fact]
    public void TextAndActorKeysAcceptExactlyTheirMaximumLength()
    {
        string longest = new string('a', 128);

        Assert.Same(longest, AuthenticationRules.Text(longest, 128));
        Assert.Same(longest, AuthenticationRules.ActorKey(longest));
        Assert.Throws<StrongAuthenticationException>(() =>
            AuthenticationRules.Text(longest + "a", 128)
        );
        Assert.Throws<StrongAuthenticationException>(() =>
            AuthenticationRules.ActorKey(longest + "a")
        );
    }

    [Fact]
    public void AnUppercaseLegacyUserIdKeepsItsOwnOldKey()
    {
        string upper = Canonical.ToUpperInvariant();

        Assert.Equal(
            UppercaseKey,
            AuthenticationRules.LegacySubjectKey("app", upper)
        );
        Assert.False(AuthenticationRules.IsCanonicalUserIdText(upper));
        Assert.True(AuthenticationRules.IsCanonicalUserIdText(Canonical));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("u1")]
    [InlineData("user@example.test")]
    [InlineData("42")]
    [InlineData(" 0f8fad5b-d9cb-469f-a165-70867728950e")]
    [InlineData("0f8fad5b-d9cb-469f-a165-70867728950e ")]
    [InlineData("0f8fad5b-d9cb-469f-a165-70867728950e\n")]
    [InlineData("\t0f8fad5b-d9cb-469f-a165-70867728950e")]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    [InlineData("0f8fad5b-d9cb-469f-a165-70867728950")]
    public void TextThatIsNoUserIdIsRefused(string? text)
    {
        Assert.False(TasselliUserIds.TryParse(text, out Guid userId));
        Assert.Equal(Guid.Empty, userId);
        Assert.Throws<FormatException>(() => TasselliUserIds.Parse(text!));
        Assert.Equal(
            "Authentication.InvalidInput",
            Assert
                .Throws<StrongAuthenticationException>(() =>
                    AuthenticationRules.ParseUserId(text)
                )
                .Code
        );
    }

    [Fact]
    public void GuidEmptyIsNeverAUserId()
    {
        Assert.Throws<ArgumentException>(() =>
            TasselliUserIds.Format(Guid.Empty)
        );
        Assert.Equal(
            "Authentication.InvalidInput",
            Assert
                .Throws<StrongAuthenticationException>(() =>
                    AuthenticationRules.SubjectKey(new("app", Guid.Empty))
                )
                .Code
        );
        Assert.False(
            AuthenticationRules.IsCanonicalUserIdText(Guid.Empty.ToString("D"))
        );
    }

    [Fact]
    public void TheDefaultGeneratorIssuesRandomVersionFourIds()
    {
        var seen = new HashSet<Guid>();
        for (int i = 0; i < 1_000; i++)
        {
            Guid id = TasselliUserIds.Random.New(DateTimeOffset.UnixEpoch);
            Assert.Equal(4, id.Version);
            Assert.Equal(0b10, id.Variant >> 2);
            Assert.True(seen.Add(id));
        }
        Assert.Equal(4, TasselliUserIds.New().Version);
    }

    [Fact]
    public void TheTimeOrderedGeneratorCarriesTheCreationTime()
    {
        var at = new DateTimeOffset(
            2026,
            11,
            25,
            9,
            30,
            15,
            123,
            TimeSpan.Zero
        );

        Guid id = TasselliUserIds.TimeOrdered.New(at);

        Assert.Equal(7, id.Version);
        Assert.Equal(0b10, id.Variant >> 2);
        Span<byte> bytes = stackalloc byte[16];
        Assert.True(id.TryWriteBytes(bytes, bigEndian: true, out _));
        long milliseconds = 0;
        for (int i = 0; i < 6; i++)
        {
            milliseconds = (milliseconds << 8) | bytes[i];
        }
        Assert.Equal(at.ToUnixTimeMilliseconds(), milliseconds);
    }
}
