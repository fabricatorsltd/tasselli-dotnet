using System.Net;
using Fabricators.Application.Security.OpenIdConnect;
using Fabricators.Authentication.OpenIdConnect;

namespace Fabricators.Integrations.Tests;

public sealed class RuntimeOAuthEndpointPolicyTests
{
    [Theory]
    [InlineData("profile")]
    [InlineData("token")]
    [InlineData("authorize")]
    public async Task RuntimeCannotSubstituteAnotherSameOriginEndpoint(
        string role
    )
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalProviderDefinition definition = fixture.OAuth(
            "tenant-a",
            "oauth"
        );
        var attackerPath = new Uri(fixture.Origin, "users/victim");
        definition = role switch
        {
            "profile" => definition with { UserInfoEndpoint = attackerPath },
            "token" => definition with { TokenEndpoint = attackerPath },
            _ => definition with { AuthorizationEndpoint = attackerPath },
        };
        fixture.Source.Set(definition);
        using HttpResponseMessage response = await fixture.BeginRequestAsync(
            "tenant-a",
            "oauth"
        );
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, fixture.TokenRequests);
        Assert.Empty(fixture.Completion.Logins);
    }

    [Fact]
    public async Task ApprovedSelfProfileRequiresTheServerExchangedBearerToken()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        using HttpResponseMessage anonymous =
            await fixture.IssuerClient.GetAsync(
                new Uri(fixture.Origin, "profile")
            );
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        ExternalStart start = await fixture.BeginAsync("tenant-a", "oauth");
        using HttpResponseMessage completed = await fixture.CompleteAsync(
            start
        );
        Assert.Equal(HttpStatusCode.Redirect, completed.StatusCode);
        ValidatedExternalLogin login = Assert.Single(fixture.Completion.Logins);
        Assert.Equal("oauth", login.Intent.Provider.DriverId);
        Assert.Equal("oauth-subject", login.Identity.Subject);
    }
}
