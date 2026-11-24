using System.Diagnostics;
using Fabricators.Kernel.Common;
using Fabricators.Kernel.ValueObjects;
using Xunit;

namespace Fabricators.Foundation.Tests;

/// <summary>The Email value object caps length before matching and matches in linear time.</summary>
public sealed class EmailValueObjectTests
{
    [Theory]
    [InlineData("anna@example.com")]
    [InlineData("a.b+c@sub.example.co")]
    public void Valid_addresses_are_accepted(string value)
    {
        Assert.True(Email.Create(value).IsSuccess);
    }

    [Theory]
    [InlineData("no-at-sign.example.com")]
    [InlineData("anna@example")]
    [InlineData("anna @example.com")]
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
