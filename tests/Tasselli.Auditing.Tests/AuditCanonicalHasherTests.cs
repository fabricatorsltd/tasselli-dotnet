using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;

namespace Tasselli.Integrations.Tests;

// The hash-only writer against the public one, which keeps the bytes: the
// same hash for the same fields, and the same refusals.
public sealed class AuditCanonicalHasherTests
{
    private static readonly string[] Widths =
    [
        "a",
        "\u00e8",
        "\u20ac",
        "\ud83d\ude80",
        "\ue000",
        "\uffff",
    ];

    [Fact]
    public void RandomTextHashesAsTheWriterDoes()
    {
        for (int round = 0; round < 3_000; round++)
        {
            var text = new StringBuilder();
            int length = RandomNumberGenerator.GetInt32(1_500);
            while (text.Length < length)
            {
                text.Append(
                    Widths[RandomNumberGenerator.GetInt32(Widths.Length)]
                );
            }
            string value = text.ToString();
            string? other = round % 3 == 0 ? null : value[..0];
            AssertSame(value, other);
        }
    }

    // Every character width at every distance from the end of the buffer.
    [Fact]
    public void ACharacterAcrossTheBufferEdgeIsNotSplit()
    {
        foreach (string wide in Widths)
        {
            for (int pad = 0; pad <= AuditCanonicalHasher.BufferSize + 8; pad++)
            {
                AssertSame(new string('x', pad) + wide + wide + "y", wide);
            }
        }
    }

    // In code, since an attribute argument cannot carry a lone surrogate.
    [Fact]
    public void TextThatNoProviderStoresExactlyIsRefused()
    {
        string[] refused =
        [
            "\0",
            "a\0b",
            "\ud83d",
            "\ude80",
            "\ude80\ud83d",
            "\ud83d\ud83d\ude80",
            "\ud83d\ude80\0",
            "\ud83d\ude80\ude80",
        ];
        foreach (string value in refused)
        {
            AssertRefused(value);
        }
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        true
    )]
    [InlineData(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
        false
    )]
    [InlineData(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeF",
        false
    )]
    [InlineData(
        "g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        false
    )]
    public void AHashIsSixtyFourLowercaseHexDigits(string? value, bool valid) =>
        Assert.Equal(valid, AuditHashes.IsHash(value));

    [Theory]
    [InlineData("")]
    [InlineData("not hex")]
    [InlineData(
        "g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )]
    public void AMalformedHashIsRefused(string hex) =>
        Assert.Throws<AuditException>(() =>
            AuditHashes.Link("c", 1, hex, hex, AuditSealStatus.Sealed)
        );

    // A copy of the payload would pass the ceiling.
    [Fact]
    public void AnEntryIsHashedWithoutACopyOfItsPayload()
    {
        var content = new AuditRecordContent(
            Guid.NewGuid(),
            "Records:default",
            1,
            1,
            1,
            "batch",
            "key",
            "staff-1",
            1,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            Guid.NewGuid(),
            null,
            1,
            new string('x', 262_144)
        );
        _ = content.ComputeHash();
        long before = GC.GetAllocatedBytesForCurrentThread();
        _ = content.ComputeHash();
        Assert.InRange(
            GC.GetAllocatedBytesForCurrentThread() - before,
            0,
            4_096
        );
    }

    private static void AssertRefused(string value)
    {
        foreach (int pad in new[] { 0, 7, 480, 511, 5_000 })
        {
            string text = new string('x', pad) + value;
            Assert.False(AuditCanonicalWriter.IsValid(text));
            Assert.False(AuditCanonicalWriter.IsValid(text + "tail"));
            AuditException error = Assert.Throws<AuditException>(() =>
                Hash(text, null)
            );
            Assert.Equal(AuditErrorCodes.InvalidValue, error.Code);
        }
    }

    private static void AssertSame(string value, string? other) =>
        Assert.Equal(
            new AuditCanonicalWriter("entry")
                .Text(value)
                .NullableNumber64(value.Length)
                .Text(other)
                .NullableUuid(null)
                .Text(value)
                .Sha256(),
            Hash(value, other)
        );

    private static string Hash(string value, string? other)
    {
        using var hasher = new AuditCanonicalHasher(
            "entry",
            stackalloc byte[AuditCanonicalHasher.BufferSize]
        );
        hasher.Text(value);
        hasher.NullableNumber64(value.Length);
        hasher.Text(other);
        hasher.NullableUuid(null);
        hasher.Text(value);
        return hasher.Sha256();
    }
}
