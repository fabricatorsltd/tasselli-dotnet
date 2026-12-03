using System.Diagnostics;
using Tasselli.Kernel.Validation;
using Xunit;

namespace Tasselli.Tests;

/// <summary>The slug validator caps length before matching and matches in linear time.</summary>
public sealed class SlugTests
{
    [Theory]
    [InlineData("a")]
    [InlineData("new-dashboard")]
    [InlineData("v2-beta-3")]
    [InlineData("0")]
    public void Kebab_case_slugs_are_accepted(string value)
    {
        Assert.True(Slug.IsValid(value));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("-a")]
    [InlineData("a-")]
    [InlineData("a--b")]
    [InlineData("A-b")]
    [InlineData("a_b")]
    [InlineData("a b")]
    [InlineData("a-b\n")]
    [InlineData("\u00e0-b")]
    [InlineData("a-\u0131")]
    public void Anything_else_is_rejected(string? value)
    {
        Assert.False(Slug.IsValid(value));
    }

    [Fact]
    public void Length_is_capped_before_matching()
    {
        Assert.True(Slug.IsValid(new string('a', Slug.DefaultMaxLength)));
        Assert.False(Slug.IsValid(new string('a', Slug.DefaultMaxLength + 1)));
        Assert.True(Slug.IsValid("abc", maxLength: 3));
        Assert.False(Slug.IsValid("abcd", maxLength: 3));
    }

    [Fact]
    public void A_limit_below_one_is_refused()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            Slug.IsValid("a", maxLength: 0)
        );
    }

    [Theory]
    [InlineData("a-")]
    [InlineData("a-a")]
    [InlineData("-")]
    public void Pathological_input_is_rejected_fast(string unit)
    {
        string value = string.Concat(Enumerable.Repeat(unit, 40_000)) + "!";
        // Warm the matcher first: a cold first match includes its compilation.
        _ = Slug.IsValid(value, maxLength: int.MaxValue);
        var watch = Stopwatch.StartNew();

        bool valid = Slug.IsValid(value, maxLength: int.MaxValue);

        watch.Stop();
        Assert.False(valid);
        Assert.True(
            watch.ElapsedMilliseconds < 200,
            $"took {watch.ElapsedMilliseconds} ms"
        );
    }
}
