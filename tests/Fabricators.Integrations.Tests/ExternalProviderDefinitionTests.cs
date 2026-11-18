using Fabricators.Application.Security.OpenIdConnect;
using Fabricators.Authentication.OpenIdConnect;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Integrations.Tests;

public sealed class ExternalProviderDefinitionTests
{
    [Fact]
    public void TrustedDriverRegistrationAcceptsSeparateOrigins()
    {
        IServiceCollection services = new ServiceCollection();

        services.AddFoundationExternalProviders(
            new(new Uri("https://login.example.test")),
            OidcDriver("generic-oidc"),
            OAuthDriver("github")
        );

        Assert.Single(services, value =>
            value.ServiceType == typeof(ExternalLoginHost)
        );
    }

    [Theory]
    [InlineData("https://metadata.example.test/extra")]
    [InlineData("http://metadata.example.test")]
    [InlineData("https://metadata.example.test?q=1")]
    public void DriverRejectsNonOriginMetadataDestination(string address)
    {
        ExternalProviderDriver driver = OidcDriver("generic-oidc") with
        {
            MetadataOrigins = [new Uri(address)],
        };

        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddFoundationExternalProviders(
                new(new Uri("https://login.example.test")),
                driver
            )
        );
    }

    [Fact]
    public void DriverRejectsMissingRoleSpecificOrigins()
    {
        ExternalProviderDriver driver = OAuthDriver("github") with
        {
            UserInfoOrigins = [],
        };

        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddFoundationExternalProviders(
                new(new Uri("https://login.example.test")),
                driver
            )
        );
    }

    [Fact]
    public async Task StaticSourceSeparatesSameProviderIdAcrossTenants()
    {
        ExternalProviderDefinition first = OidcDefinition("tenant-a", "google");
        ExternalProviderDefinition second = OidcDefinition(
            "tenant-b",
            "google"
        );
        var source = new StaticExternalProviderSource(first, second);

        Assert.Same(
            first,
            await source.GetAsync(first.Key, CancellationToken.None)
        );
        Assert.Same(
            second,
            await source.GetAsync(second.Key, CancellationToken.None)
        );
    }

    [Fact]
    public void StaticSourceRejectsDuplicateTenantProviderBinding()
    {
        ExternalProviderDefinition provider = OidcDefinition(
            "tenant",
            "google"
        );

        Assert.Throws<ArgumentException>(() =>
            new StaticExternalProviderSource(provider, provider)
        );
    }

    [Fact]
    public void DefinitionRetainsRevisionClientNamespaceAndProtocol()
    {
        ExternalProviderDefinition provider = OidcDefinition(
            "tenant",
            "linkedin"
        ) with
        {
            ClientNamespace = "web-client-2026",
            Revision = "42",
            Scopes = ["openid", "profile", "email"],
        };

        Assert.Equal("tenant", provider.Key.TenantId);
        Assert.Equal("linkedin", provider.Key.ProviderId);
        Assert.Equal("web-client-2026", provider.ClientNamespace);
        Assert.Equal("42", provider.Revision);
        Assert.Contains("openid", provider.Scopes);
    }

    private static ExternalProviderDriver OidcDriver(string id) =>
        new(id, ExternalLoginProtocol.OpenIdConnect)
        {
            AuthorizationOrigins =
            [
                new Uri("https://authorization.example.test"),
            ],
            MetadataOrigins = [new Uri("https://metadata.example.test")],
            KeyOrigins = [new Uri("https://keys.example.test")],
            TokenOrigins = [new Uri("https://token.example.test")],
            UserInfoOrigins = [],
        };

    private static ExternalProviderDriver OAuthDriver(string id) =>
        new(id, ExternalLoginProtocol.OAuth2)
        {
            AuthorizationEndpoints =
            [
                new Uri("https://authorization.example.test/authorize"),
            ],
            TokenEndpoints = [new Uri("https://token.example.test/token")],
            UserInfoEndpoints = [new Uri("https://profile.example.test/user")],
            AuthorizationOrigins =
            [
                new Uri("https://authorization.example.test"),
            ],
            MetadataOrigins = [],
            KeyOrigins = [],
            TokenOrigins = [new Uri("https://token.example.test")],
            UserInfoOrigins = [new Uri("https://profile.example.test")],
        };

    private static ExternalProviderDefinition OidcDefinition(
        string tenant,
        string provider
    ) =>
        new(
            new(tenant, provider),
            "generic-oidc",
            "client-namespace",
            "1",
            "client-id",
            new Uri("https://issuer.example.test")
        )
        {
            MetadataAddress = new Uri(
                "https://metadata.example.test/.well-known/openid-configuration"
            ),
            Scopes = ["openid", "email"],
        };
}
