using System.Diagnostics;
using Tasselli.Kernel.Common;
using Tasselli.Kernel.ValueObjects;
using Xunit;

namespace Tasselli.Tests;

/// <summary>The Email value object caps length before matching and matches in linear time.</summary>
public sealed class EmailValueObjectTests
{
    [Theory]
    [InlineData("anna@example.com")]
    [InlineData("a.b+c@sub.example.co")]
    [InlineData("o'neil@example.com")]
    [InlineData("a!#$%&*+-/=?^_`{|}~b@example.com")]
    [InlineData("用户@例子.公司")]
    [InlineData("𠮷@example.com")]
    public void Valid_addresses_are_accepted(string value)
    {
        Assert.True(Email.Create(value).IsSuccess);
    }

    [Theory]
    [InlineData("no-at-sign.example.com")]
    [InlineData("anna@example")]
    [InlineData("anna @example.com")]
    [InlineData("anna@example.com\n")]
    [InlineData("anna@example.com\0")]
    [InlineData("an\u0007na@example.com")]
    [InlineData("an\u200Bna@example.com")]
    [InlineData("anna@exam\u2060ple.com")]
    [InlineData("anna\uDB40\uDC41@example.com")]
    [InlineData("anna\uFE0F@example.com")]
    [InlineData("an\u034Fna@example.com")]
    [InlineData("anna@exam\u3164ple.com")]
    [InlineData("anna@example.co\uDB40\uDD00m")]
    [InlineData("anna@example.com<bob@example.org>")]
    [InlineData("anna@example.com,bob@example.org")]
    [InlineData("anna@example.com;bob@example.org")]
    [InlineData("anna@example.com(bob@example.org)")]
    [InlineData("anna(note)@example.com")]
    [InlineData("anna@example.com)")]
    [InlineData("team:anna@example.com")]
    [InlineData("anna@example.com:25")]
    [InlineData("\"anna\"@example.com")]
    [InlineData("anna\\@example.com")]
    [InlineData("anna@example.org@example.com")]
    [InlineData("anna@example.com@")]
    [InlineData("an\u17B4na@example.com")]
    [InlineData("an\u2065na@example.com")]
    [InlineData("anna@example\uFFF0.com")]
    [InlineData("anna@example.com\uDB40\uDDF0")]
    public void Malformed_addresses_are_rejected(string value)
    {
        Assert.Equal("email.invalid_format", Email.Create(value).Error.Code);
    }

    [Fact]
    public void Addresses_longer_than_320_characters_are_rejected_before_matching()
    {
        string value =
            new string('a', Email.MaxLength - "@example.com".Length + 1)
            + "@example.com";

        Assert.Equal("email.too_long", Email.Create(value).Error.Code);
        Assert.True(Email.Create(value[1..]).IsSuccess);
    }

    [Fact]
    public void Pathological_input_is_rejected_fast()
    {
        string value = new string('@', 40_000);
        var watch = Stopwatch.StartNew();

        Result<Email> result = Email.Create(value);

        watch.Stop();
        Assert.True(result.IsFailure);
        Assert.True(
            watch.ElapsedMilliseconds < 200,
            $"took {watch.ElapsedMilliseconds} ms"
        );
    }
}
