using Tasselli.Kernel.AspNetCore;
using Xunit;

namespace Tasselli.Tests;

public sealed class ApiKeyMatcherTests
{
    [Fact]
    public void Matches_an_accepted_key()
    {
        Assert.True(ApiKeyMatcher.Matches("secret-abc", ["secret-abc"]));
    }

    [Fact]
    public void Rejects_a_wrong_key()
    {
        Assert.False(ApiKeyMatcher.Matches("secret-abc", ["secret-xyz"]));
    }

    [Fact]
    public void Rejects_a_key_that_only_differs_in_length()
    {
        Assert.False(ApiKeyMatcher.Matches("secret-abc", ["secret-abcd"]));
        Assert.False(ApiKeyMatcher.Matches("secret-abcd", ["secret-abc"]));
    }

    [Fact]
    public void Rejects_when_no_keys_are_configured()
    {
        Assert.False(ApiKeyMatcher.Matches("secret-abc", []));
    }

    [Fact]
    public void Rejects_an_empty_presented_key_unless_an_empty_key_is_accepted()
    {
        Assert.False(ApiKeyMatcher.Matches(string.Empty, ["secret-abc"]));
        Assert.True(ApiKeyMatcher.Matches(string.Empty, [string.Empty]));
    }

    [Fact]
    public void Matches_any_key_in_the_set()
    {
        string[] keys = ["one", "two", "three"];
        Assert.True(ApiKeyMatcher.Matches("two", keys));
        Assert.False(ApiKeyMatcher.Matches("four", keys));
    }

    // Around the size that no longer fits the stack buffer, in one byte and
    // in three bytes a character, next to keys of other lengths.
    [Theory]
    [InlineData('a', 255)]
    [InlineData('a', 256)]
    [InlineData('a', 257)]
    [InlineData('\u6f22', 85)]
    [InlineData('\u6f22', 86)]
    [InlineData('\u6f22', 400)]
    public void Matches_keys_of_any_size_and_alphabet(char letter, int length)
    {
        string key = new(letter, length);
        string other = new string(letter, length - 1) + "b";

        Assert.True(ApiKeyMatcher.Matches(key, [key]));
        Assert.True(ApiKeyMatcher.Matches(key, ["short", other, key]));
        Assert.True(ApiKeyMatcher.Matches(key, [key, other, "short"]));
        Assert.False(ApiKeyMatcher.Matches(key, ["short", other, key + "a"]));
        Assert.False(ApiKeyMatcher.Matches("short", [key, other]));
    }
}
