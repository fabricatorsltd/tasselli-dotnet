using Tasselli.Application.Security.OpenIdConnect;
using Xunit;

namespace Tasselli.Tests;

public sealed class OidcReturnPathAndIssuerTests
{
    [Theory]
    [InlineData("/")]
    [InlineData("/settings")]
    [InlineData("/settings/security")]
    public void A_path_without_a_query_is_local_for_every_flow(string path)
    {
        Assert.True(OidcReturnPaths.IsLocal(path, allowQuery: false));
        Assert.True(OidcReturnPaths.IsLocal(path, allowQuery: true));
    }

    [Theory]
    [InlineData("/settings?q=caf%C3%A9", "/settings?q=caf%C3%A9")]
    [InlineData("/caff\u00e8", "/caff%C3%A8")]
    [InlineData("/\U0001F600/x", "/%F0%9F%98%80/x")]
    public void A_location_has_only_ascii(string path, string location) =>
        Assert.Equal(location, OidcReturnPaths.ToLocation(path));

    [Theory]
    [InlineData("/settings?next=x")]
    [InlineData("/orders/42?tab=billing&step=2")]
    [InlineData("/search?q=caf%C3%A9+bar&from=%2Bhome")]
    [InlineData("/a?b=c:d@e/f?g")]
    public void A_query_is_local_only_where_the_flow_allows_it(string path)
    {
        Assert.False(OidcReturnPaths.IsLocal(path, allowQuery: false));
        Assert.True(OidcReturnPaths.IsLocal(path, allowQuery: true));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("settings")]
    [InlineData("https://attacker.example/")]
    [InlineData("//attacker.example/")]
    [InlineData("/\\attacker.example/")]
    [InlineData("/a\\b")]
    [InlineData("/a#b")]
    [InlineData("/a%2F")]
    [InlineData("/%2F/attacker.example")]
    [InlineData("/a?next=//attacker.example")]
    [InlineData("/a?next=%2F%2Fattacker.example")]
    [InlineData("/a?next=%2f")]
    [InlineData("/a?next=%5C")]
    [InlineData("/a?next=%5c")]
    [InlineData("/a?next=%25")]
    [InlineData("/a?next=%00")]
    [InlineData("/a?next=%0D%0A")]
    [InlineData("/a?next=%1f")]
    [InlineData("/a?next=%7F")]
    [InlineData("/a?next=%")]
    [InlineData("/a?next=%4")]
    [InlineData("/a?next=%G0")]
    [InlineData("/a?next=a b")]
    [InlineData("/a?next=<b>")]
    [InlineData("/a?next=\"")]
    [InlineData("/a?next=café")]
    [InlineData("/a?next=\u0000")]
    [InlineData("/a?next=\u0085")]
    [InlineData("/a\u0007?b")]
    public void A_path_that_could_leave_the_site_is_never_local(string? path)
    {
        Assert.False(OidcReturnPaths.IsLocal(path, allowQuery: true));
        Assert.False(OidcReturnPaths.IsLocal(path, allowQuery: false));
    }

    [Fact]
    public void The_length_cap_is_512()
    {
        string longest = "/a?b=" + new string('c', 507);
        Assert.Equal(512, longest.Length);
        Assert.True(OidcReturnPaths.IsLocal(longest, allowQuery: true));
        Assert.False(OidcReturnPaths.IsLocal(longest + "c", allowQuery: true));
    }

    [Theory]
    [InlineData("accounts.google.com", "https://accounts.google.com")]
    [InlineData("https://accounts.google.com", "https://accounts.google.com")]
    [InlineData("https://accounts.google.com/", "https://accounts.google.com/")]
    [InlineData("http://accounts.google.com", "http://accounts.google.com")]
    [InlineData("ACCOUNTS.GOOGLE.COM", "ACCOUNTS.GOOGLE.COM")]
    [InlineData(
        "accounts.google.com.attacker.example",
        "accounts.google.com.attacker.example"
    )]
    [InlineData(" accounts.google.com", " accounts.google.com")]
    [InlineData("accounts.google.com/", "accounts.google.com/")]
    [InlineData("https://appleid.apple.com", "https://appleid.apple.com")]
    public void Only_googles_bare_issuer_takes_the_https_spelling(
        string issuer,
        string canonical
    ) => Assert.Equal(canonical, OidcIssuers.Canonical(issuer));
}
