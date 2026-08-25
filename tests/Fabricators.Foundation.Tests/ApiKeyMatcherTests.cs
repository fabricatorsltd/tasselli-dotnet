using Fabricators.Kernel.AspNetCore;
using Xunit;

namespace Fabricators.Foundation.Tests;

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
}
